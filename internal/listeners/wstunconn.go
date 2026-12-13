// wstunconn adapts a gorilla connection to net.Conn on the server side
// (a mirror of outputs.wsNetConn): Write = a binary message, Read = reading with
// ping/pong; keepalive = a ping every wstunPingInterval, silence longer than
// wstunIdleTimeout = disconnect.
package listeners

import (
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wstunConn struct {
	ws        *websocket.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newWSTunConn(ws *websocket.Conn) *wstunConn {
	c := &wstunConn{ws: ws, done: make(chan struct{})}
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(wstunIdleTimeout))
	})
	go func() {
		tick := time.NewTicker(wstunPingInterval)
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

func (c *wstunConn) Read(p []byte) (int, error) {
	for {
		if err := c.ws.SetReadDeadline(time.Now().Add(wstunIdleTimeout)); err != nil {
			return 0, err
		}
		t, r, err := c.ws.NextReader()
		if err != nil {
			return 0, err
		}
		if t != websocket.BinaryMessage && t != websocket.TextMessage {
			continue
		}
		total := 0
		for total < len(p) {
			n, rerr := r.Read(p[total:])
			total += n
			if rerr != nil || n == 0 {
				if total > 0 {
					return total, nil
				}
				if rerr != nil {
					return 0, rerr
				}
				break
			}
		}
		if total == 0 {
			continue
		}
		return total, nil
	}
}

func (c *wstunConn) Write(p []byte) (int, error) {
	if err := c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, err
	}
	w, err := c.ws.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return 0, err
	}
	n, werr := w.Write(p)
	if werr != nil {
		_ = w.Close()
		return n, werr
	}
	return n, w.Close()
}

func (c *wstunConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	_ = c.ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(2*time.Second))
	return c.ws.Close()
}

func (c *wstunConn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *wstunConn) RemoteAddr() net.Addr { return c.ws.RemoteAddr() }

func (c *wstunConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}
func (c *wstunConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wstunConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
