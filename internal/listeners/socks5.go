package listeners

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// socks5Listener is SOCKS5 (RFC 1928), CONNECT, optional Basic authentication.
// Domains are passed to the output as is (remote DNS — bypasses local poisoning).
type socks5Listener struct {
	common
}

func newSocks5(cfg config.ListenerConfig, r *router.Router, log *logx.Logger) *socks5Listener {
	return &socks5Listener{common{cfg: cfg, router: r, log: log}}
}

func (s *socks5Listener) Kind() string { return "socks5" }

func (s *socks5Listener) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.log.Infof("SOCKS5 listening on %s", s.cfg.Listen)
	s.up.Store(true)
	defer s.up.Store(false)
	serveLoop(ctx, ln, s.log, s.handle)
	return nil
}

const (
	authNone     = 0x00
	authUserPass = 0x02
	authNoMethod = 0xff
)

func (s *socks5Listener) handle(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// --- greeting / method selection ---
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != 0x05 {
		return // not SOCKS5
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	wantAuth := s.cfg.Username != "" // a password is configured
	chosen := byte(authNoMethod)
	for _, m := range methods {
		if wantAuth && m == authUserPass {
			chosen = m
			break
		}
		if !wantAuth && m == authNone {
			chosen = m
			break
		}
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil {
		return
	}
	if chosen == authNoMethod {
		return
	}

	if wantAuth {
		// RFC 1929: username/password
		ulen := make([]byte, 1)
		if _, err := io.ReadFull(conn, ulen); err != nil {
			return
		}
		user := make([]byte, ulen[0])
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		plen := make([]byte, 1)
		if _, err := io.ReadFull(conn, plen); err != nil {
			return
		}
		pass := make([]byte, plen[0])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		if string(user) != s.cfg.Username || string(pass) != s.cfg.Password {
			conn.Write([]byte{0x01, 0x01})
			return
		}
		conn.Write([]byte{0x01, 0x00})
	}

	// --- CONNECT request ---
	reqHead := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHead); err != nil {
		return
	}
	if reqHead[0] != 0x05 {
		return
	}
	if reqHead[1] != 0x01 { // CONNECT only
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHead[3] {
	case 0x01: // IPv4
		raw := make([]byte, 4)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		host = net.IP(raw).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		raw := make([]byte, l[0])
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		host = string(raw)
	case 0x04: // IPv6
		raw := make([]byte, 16)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		host = net.IP(raw).String()
	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portRaw := make([]byte, 2)
	if _, err := io.ReadFull(conn, portRaw); err != nil {
		return
	}
	port := fmt.Sprintf("%d", binary.BigEndian.Uint16(portRaw))

	reply := func(code byte) {
		conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}

	up, _, outName, err := dialTarget(context.Background(), s.router, host, port, s.cfg.AllowPrivate)
	if err != nil {
		s.log.Warnf("CONNECT %s:%s: %v", host, port, err)
		reply(0x05) // connection refused
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	s.log.Infof("CONNECT %s:%s -> %s", host, port, outName)
	reply(0x00)
	relay(conn, up)
	up.Close()
}
