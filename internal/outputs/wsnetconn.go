// wsNetConn — адаптер gorilla-соединения под net.Conn (для релея):
// Write = binary-сообщение, Read = чтение с учётом ping/pong и дедлайнов.
// Каждые wssPingInterval шлёт ping; тишина дольше wssIdleTimeout = разрыв.
package outputs

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wsNetConn struct {
	ws       *websocket.Conn
	log      loggerish
	name     string
	done     chan struct{}
	closeOne sync.Once // Close идемпотентен (relay + defer владельца)
	rbuf     []byte    // остаток недочитанного WS-сообщения (Read обязан его сохранить)
}

// loggerish — минимальный интерфейс логгера (упрощает тесты).
type loggerish interface {
	Debugf(format string, args ...any)
	Errorf(format string, args ...any)
}

func newWSNetConn(ws *websocket.Conn, log loggerish, name string) *wsNetConn {
	c := &wsNetConn{ws: ws, log: log, name: name, done: make(chan struct{})}
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(wssIdleTimeout))
	})
	go func() {
		tick := time.NewTicker(wssPingInterval)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
					_ = ws.Close()
					return
				}
			case <-c.done:
				return
			}
		}
	}()
	return c
}

// errFrame — кадр-ошибка протокола: 0x00 + текст.
func errFrame(text string) []byte {
	return append([]byte{0x00}, []byte(fmt.Sprintf("%.300s", text))...)
}

// isErrFrame разбирает первый кадр: false = это не ошибка (обычные данные).
func isErrFrame(msg []byte) (string, bool) {
	if len(msg) > 0 && msg[0] == 0x00 {
		return string(msg[1:]), true
	}
	return "", false
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	for {
		// сначала докладываем остаток предыдущего сообщения: Read возвращает
		// данные порциями, а NextReader при недочитанном сообщении ВЫБРАСЫВАЕТ
		// его хвост — без буферизации рвутся TLS-потоки (баг 13.12: туннели
		// устанавливались, данные умирали в середине)
		if len(c.rbuf) > 0 {
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		}
		if err := c.ws.SetReadDeadline(time.Now().Add(wssIdleTimeout)); err != nil {
			return 0, err
		}
		t, r, err := c.ws.NextReader()
		if err != nil {
			switch {
			case websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway):
				c.log.Debugf("wss %q: закрыто штатно", c.name)
			case errors.Is(err, net.ErrClosed):
				c.log.Debugf("wss %q: соединение закрыто (утилизация)", c.name)
			case isTimeout(err):
				c.log.Debugf("wss %q: idle-таймаут (пул браузера)", c.name)
			default:
				c.log.Errorf("wss %q: read: %v", c.name, err)
			}
			return 0, err
		}
		switch t {
		case websocket.BinaryMessage, websocket.TextMessage:
			// дочитываем СООБЩЕНИЕ целиком (лимит кадра — wssFrameLimit),
			// иначе gorilla молча теряет остаток при следующем NextReader
			data, rerr := io.ReadAll(io.LimitReader(r, wssFrameLimit))
			if rerr != nil {
				return 0, rerr
			}
			if len(data) == 0 {
				continue // пустое сообщение — дальше
			}
			// первый кадр может быть кадром-ошибкой сервера
			if text, isErr := isErrFrame(data); isErr {
				return 0, fmt.Errorf("wss %q: сервер: %s", c.name, text)
			}
			c.rbuf = data
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		default: // ping/pong/close — gorilla обработает служебные сам
			continue
		}
	}
}

// isTimeout — сетевой таймаут (idle-утилизация туннеля).
func isTimeout(err error) bool {
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	if err := c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, err
	}
	// NextWriter/Close = одно WS-сообщение на Write
	w, err := c.ws.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(p)
	if err != nil {
		_ = w.Close()
		return n, err
	}
	return n, w.Close()
}

func (c *wsNetConn) Close() error {
	c.closeOne.Do(func() { close(c.done) })
	_ = c.ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(2*time.Second))
	return c.ws.Close()
}

func (c *wsNetConn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *wsNetConn) RemoteAddr() net.Addr { return c.ws.RemoteAddr() }

func (c *wsNetConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}
func (c *wsNetConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsNetConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
