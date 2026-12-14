// wsNetConn — an adapter of the gorilla connection to net.Conn (for relaying):
// Write = a binary message, Read = reading with ping/pong and deadlines handled.
// Every wssPingInterval it sends a ping; silence longer than wssIdleTimeout = disconnect.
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
	closeOne sync.Once // Close is idempotent (relay + the owner's defer)
	rbuf     []byte    // the remainder of an unread WS message (Read must preserve it)
}

// loggerish — a minimal logger interface (simplifies tests).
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

// errFrame — a protocol error frame: 0x00 + text.
func errFrame(text string) []byte {
	return append([]byte{0x00}, []byte(fmt.Sprintf("%.300s", text))...)
}

// isErrFrame parses the first frame: false = not an error (regular data).
func isErrFrame(msg []byte) (string, bool) {
	if len(msg) > 0 && msg[0] == 0x00 {
		return string(msg[1:]), true
	}
	return "", false
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	for {
		// first, hand out the remainder of the previous message: Read returns
		// data in portions, and NextReader with a partially unread message
		// DISCARDS its tail — without buffering, TLS streams break (bug 13.12:
		// tunnels were established, data died mid-stream)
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
				c.log.Debugf("wss %q: closed gracefully", c.name)
			case errors.Is(err, net.ErrClosed):
				c.log.Debugf("wss %q: connection closed (recycling)", c.name)
			case isTimeout(err):
				c.log.Debugf("wss %q: idle timeout (browser pool)", c.name)
			default:
				c.log.Errorf("wss %q: read: %v", c.name, err)
			}
			return 0, err
		}
		switch t {
		case websocket.BinaryMessage, websocket.TextMessage:
			// read the MESSAGE to the end (the frame limit is wssFrameLimit),
			// otherwise gorilla silently loses the remainder on the next NextReader
			data, rerr := io.ReadAll(io.LimitReader(r, wssFrameLimit))
			if rerr != nil {
				return 0, rerr
			}
			if len(data) == 0 {
				continue // empty message — move on
			}
			// the first frame may be a server error frame
			if text, isErr := isErrFrame(data); isErr {
				return 0, fmt.Errorf("wss %q: server: %s", c.name, text)
			}
			c.rbuf = data
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		default: // ping/pong/close — gorilla handles the control frames itself
			continue
		}
	}
}

// isTimeout — a network timeout (idle teardown of the tunnel).
func isTimeout(err error) bool {
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	if err := c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, err
	}
	// NextWriter/Close = one WS message per Write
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
