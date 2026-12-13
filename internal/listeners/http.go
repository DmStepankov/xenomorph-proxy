// Package listeners — входные интерфейсы hub'а: http, socks5, mtproto, tgweb.
package listeners

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// Listener — входной интерфейс.
type Listener interface {
	Name() string
	Addr() string
	Kind() string
	Healthy() bool
	Run(ctx context.Context) error
}

// common — общие поля слушателей.
type common struct {
	cfg    config.ListenerConfig
	router *router.Router
	log    *logx.Logger
	up     atomic.Bool
}

func (c *common) Name() string  { return c.cfg.Name }
func (c *common) Addr() string  { return c.cfg.Listen }
func (c *common) Healthy() bool { return c.up.Load() }

// serveLoop — стандартный accept-цикл с восстановлением после паники.
func serveLoop(ctx context.Context, ln net.Listener, log *logx.Logger, handle func(net.Conn)) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			log.Errorf("accept: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Errorf("паника на соединении: %v", r)
				}
				conn.Close()
			}()
			handle(conn)
		}()
	}
}

// checkPrivate — защита от пивота в приватные сети через публично слушающий хаб.
func checkPrivate(host string) bool {
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		// домен — не запрещаем (маршрутизация по правилам); запрещать приватные
		// DNS-имена здесь нельзя (в корпоративной сети есть внутренние домены)
		return false
	}
	private := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fe80::/10", "fc00::/7",
	}
	for _, p := range private {
		prefix := netip.MustParsePrefix(p)
		addr, ok := netip.AddrFromSlice(ips[0].To16())
		if !ok {
			continue
		}
		if ips[0].To4() != nil {
			addr = addr.Unmap()
		}
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// dialTarget — общая логика CONNECT/цели: resolve output → dial.
// Возвращает upstream-коннект, сам плагин и его имя, либо ошибку
// (листенер сам решает, как ответить клиенту).
func dialTarget(ctx context.Context, r *router.Router, host, port string, allowPrivate bool) (net.Conn, router.Output, string, error) {
	if port == "" {
		port = "80"
	}
	target := net.JoinHostPort(host, port)
	if !allowPrivate && checkPrivate(host) {
		return nil, nil, "", fmt.Errorf("цель в приватной сети запрещена (allow_private=false)")
	}
	ip := net.ParseIP(host)
	out := r.Resolve(host, ip)
	conn, err := out.DialContext(ctx, "tcp", target)
	return conn, out, out.Name(), err
}

// relay — двусторонняя перекачка до закрытия любой из сторон.
// По завершении первой стороны обе закрываются — это разблокирует вторую копию.
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
}

// httpListener — HTTP-прокси (CONNECT + абсолютный URI).
type httpListener struct {
	common
}

func newHTTP(cfg config.ListenerConfig, r *router.Router, log *logx.Logger) *httpListener {
	return &httpListener{common{cfg: cfg, router: r, log: log}}
}

func (h *httpListener) Kind() string { return "http" }

func (h *httpListener) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", h.cfg.Listen)
	if err != nil {
		return err
	}
	h.log.Infof("HTTP-прокси слушает %s", h.cfg.Listen)
	h.up.Store(true)
	defer h.up.Store(false)
	serveLoop(ctx, ln, h.log, h.handle)
	return nil
}

func (h *httpListener) handle(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(reqLine)
	if len(fields) < 3 {
		return
	}
	method, target := fields[0], fields[1]
	proto := "HTTP/1.1"
	if len(fields) >= 3 {
		proto = fields[2]
	}

	// заголовки запроса читаем ОДИН раз (нужны для пересылки в plain-HTTP)
	var headers strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "" {
			break
		}
		headers.WriteString(line)
		if line == "\r\n" {
			break
		}
	}

	ctx := context.Background()
	switch method {
	case "CONNECT":
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		up, _, outName, err := dialTarget(ctx, h.router, host, port, h.cfg.AllowPrivate)
		if err != nil {
			h.log.Warnf("CONNECT %s: %v", target, err)
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		_ = conn.SetDeadline(time.Time{})
		h.log.Infof("CONNECT %s -> %s", target, outName)
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relay(conn, up)
		up.Close()
	default:
		// plain HTTP: абсолютный URI вида http://host:port/path.
		// Плагину-HTTP-прокси (bearer/kerberos) уходим absolute-form как есть;
		// прозрачному плагину (direct/vless/awg — цель получит байты как есть)
		// переписываем в origin-form («POST /api»): абсолютный URI валиден
		// только клиент→прокси, серверы целей на него отвечают 414.
		if !strings.HasPrefix(target, "http://") {
			fmt.Fprintf(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		rest := strings.TrimPrefix(target, "http://")
		slash := strings.IndexByte(rest, '/')
		hostPart := rest
		originPath := "/"
		if slash >= 0 {
			hostPart = rest[:slash]
			originPath = rest[slash:]
		}
		host, port, err := net.SplitHostPort(hostPart)
		if err != nil {
			host, port = hostPart, "80"
		}
		up, out, outName, err := dialTarget(ctx, h.router, host, port, h.cfg.AllowPrivate)
		if err != nil {
			h.log.Warnf("%s %s: %v", method, target, err)
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		_ = conn.SetDeadline(time.Time{})
		h.log.Infof("%s %s -> %s", method, target, outName)
		reqTarget := target
		switch out.Kind() {
		case "bearer", "kerberos": // апстрим — HTTP-прокси: absolute-form обязателен
		default:
			reqTarget = originPath
		}
		if _, err := up.Write([]byte(method + " " + reqTarget + " " + proto + "\r\n" + headers.String())); err != nil {
			up.Close()
			return
		}
		go func() { _, _ = io.Copy(up, br); io.Copy(up, conn) }()
		io.Copy(conn, up)
		up.Close()
	}
}
