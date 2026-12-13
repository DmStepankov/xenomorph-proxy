// wsprobe-loopback — зонд wstun-релея БЕЗ Cloudflare: коннект к origin-порту
// wstun напрямую (по умолчанию 127.0.0.1:2096 на самом сервере), TLS с
// InsecureSkipVerify (серт self-signed), затем кадр-адрес и TLS-до-цели
// сквозь туннель. Обёртка loggingConn печатает каждый Write/Read с
// таймстампом и размером — видно, на каком сообщении встаёт поток.
//
// Изоляция звеньев (кейс 13.12.2026):
//   - зонд с клиента через CDN — клиент↔CDN↔origin
//   - зонд с сервера через CDN — исключает клиента и национальный фильтр
//   - ЗДЕСЬ (loopback)      — исключает и CF: остаётся только wstun-релей
//
// Переменные окружения:
//   TOKEN   — секрет wstun (файл wss.token на сервере); обязателен
//   TARGET  — цель "host:port" (по умолчанию www.cloudflare.com:443)
//   ORIGIN  — адрес wstun (по умолчанию 127.0.0.1:2096)
//   SOCKS   — socks5-прокси для диала до ORIGIN, "host:port" (напр. WARP
//             через wireproxy); пусто = прямой диал
//   PATHQ   — путь запроса к цели (по умолчанию "/"); для теста объёма
//             цельтесь в speed.cloudflare.com и "/__down?bytes=2000000" —
//             ответ дочитывается целиком и печатается объём (ДПИ-обрезка
//             видна как «+NБ тела» на порядке сотен байт вместо мегабайт)
//   SNI     — ServerName для TLS к wstun (по умолчанию t1.example.com)
//   N       — попыток (по умолчанию 3)
//
// Запуск на сервере (сборка на любой машине с Go: CGO_ENABLED=0 GOOS=linux GOARCH=amd64):
//   go build -o /tmp/loopprobe ./tools/wsprobe/loopback && scp … &&:
//   export TOKEN=$(tr -d '[:space:]' < wss.token); TARGET=duckduckgo.com:443 ./loopprobe
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
)

var t0 = time.Now()

func ms() string { return fmt.Sprintf("%6.0fms", float64(time.Since(t0).Microseconds())/1000.0) }

// loggingConn — трассировка каждого обмена по проводу wstun-туннеля.
type loggingConn struct {
	net.Conn
	tag string
	n   int
}

func (c *loggingConn) Write(p []byte) (int, error) {
	c.n++
	n, err := c.Conn.Write(p)
	fmt.Printf("%s [%s] W#%d %dБ err=%v\n", ms(), c.tag, c.n, n, err)
	return n, err
}

func (c *loggingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n++
	fmt.Printf("%s [%s] R#%d %dБ err=%v % x\n", ms(), c.tag, c.n, n, err, p[:minInt(n, 24)])
	return n, err
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// encodeAddr — первый кадр туннеля: порт BE + ATYP 2 (домен), как в
// outputs.encodeAddrVless.
func encodeAddr(host string, port int) []byte {
	out := make([]byte, 0, 2+1+1+len(host))
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	out = append(out, p[:]...)
	out = append(out, 2)
	out = append(out, byte(len(host)))
	out = append(out, host...)
	return out
}

// tunConn — минимальный net.Conn поверх WS. КРИТИЧНО: сообщение дочитывается
// до конца в буфер — ровно тот баг, ради которого зонд существует.
type tunConn struct {
	ws   *websocket.Conn
	rbuf []byte
}

func (c *tunConn) Read(p []byte) (int, error) {
	for {
		if len(c.rbuf) > 0 {
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		}
		c.ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		t, r, err := c.ws.NextReader()
		if err != nil {
			return 0, err
		}
		if t != websocket.BinaryMessage {
			continue
		}
		c.rbuf, err = io.ReadAll(io.LimitReader(r, 4<<20))
		if err != nil {
			return 0, err
		}
	}
}

func (c *tunConn) Write(p []byte) (int, error) {
	c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *tunConn) Close() error                       { return c.ws.Close() }
func (c *tunConn) LocalAddr() net.Addr                { return nil }
func (c *tunConn) RemoteAddr() net.Addr               { return nil }
func (c *tunConn) SetDeadline(t time.Time) error      { return nil }
func (c *tunConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *tunConn) SetWriteDeadline(t time.Time) error { return nil }

func main() {
	token := os.Getenv("TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "задай TOKEN=<секрет wstun>")
		os.Exit(2)
	}
	origin := os.Getenv("ORIGIN")
	if origin == "" {
		origin = "127.0.0.1:2096"
	}
	sni := os.Getenv("SNI")
	if sni == "" {
		sni = "t1.example.com"
	}
	target := os.Getenv("TARGET")
	if target == "" {
		target = "www.cloudflare.com:443"
	}
	socks := os.Getenv("SOCKS")
	pathq := os.Getenv("PATHQ")
	if pathq == "" {
		pathq = "/"
	}
	n := 3
	if v, err := strconv.Atoi(os.Getenv("N")); err == nil && v > 0 {
		n = v
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "TARGET должен быть host:port:", err)
		os.Exit(2)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	ok, fail := 0, 0
	for i := 0; i < n; i++ {
		t0 = time.Now()
		fmt.Printf("=== попытка %d: цель %s ===\n", i, target)
		ws, err := dialWSTun(origin, sni, token, socks)
		if err != nil {
			fail++
			fmt.Printf("UPGRADE-FAIL %v\n", err)
			continue
		}
		ws.SetReadLimit(1 << 20)
		ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := ws.WriteMessage(websocket.BinaryMessage, encodeAddr(host, port)); err != nil {
			fail++
			fmt.Printf("ADDR-FAIL %v\n", err)
			ws.Close()
			continue
		}
		fmt.Printf("%s кадр-адрес отправлен (%s:%d)\n", ms(), host, port)

		tc := tls.Client(&tunConn{ws: ws}, &tls.Config{ServerName: host})
		hs0 := time.Now()
		if err := tc.HandshakeContext(context.Background()); err != nil {
			fail++
			fmt.Printf("TLS-ДО-ЦЕЛИ FAIL %v (прошло %v)\n", err, time.Since(hs0))
			ws.Close()
			continue
		}
		fmt.Printf("%s tls-до-цели ok (%v)\n", ms(), time.Since(hs0))
		fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: wsprobe\r\nConnection: close\r\n\r\n", pathq, host)
		rd := bufio.NewReader(tc)
		tc.SetReadDeadline(time.Now().Add(20 * time.Second))
		line, rerr := rd.ReadString('\n')
		if line == "" {
			fail++
			fmt.Printf("HS-OK-BUT-NO-DATA err=%v\n", rerr)
			tc.Close()
			continue
		}
		// докачиваем тело и считаем объём — тест на ДПИ-обрезку данных
		total, _ := io.Copy(io.Discard, rd)
		ok++
		fmt.Printf("%s ответ цели: %q (+%dБ тела, всего %dБ)\n", ms(), line, total, total + int64(len(line)))
		tc.Close()
	}
	fmt.Printf("=== ИТОГ: ok=%d fail=%d ===\n", ok, fail)
	if fail > 0 {
		os.Exit(1)
	}
}

// socksDial — минимальный socks5-CONNECT (без аутентификации), чтобы не
// тянуть зависимость: приветствие, CONNECT на host:port, чтение ответа.
func socksDial(socksAddr, target string) (net.Conn, error) {
	d, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	d.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := d.Write([]byte{5, 1, 0}); err != nil {
		d.Close()
		return nil, err
	}
	hello := make([]byte, 2)
	if _, err := io.ReadFull(d, hello); err != nil {
		d.Close()
		return nil, err
	}
	if hello[0] != 5 || hello[1] != 0 {
		d.Close()
		return nil, fmt.Errorf("socks5: неожиданное приветствие % x", hello)
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		d.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		d.Close()
		return nil, err
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	req = append(req, p[:]...)
	if _, err := d.Write(req); err != nil {
		d.Close()
		return nil, err
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(d, reply); err != nil {
		d.Close()
		return nil, err
	}
	if reply[1] != 0 {
		d.Close()
		return nil, fmt.Errorf("socks5: CONNECT отклонён, код %d", reply[1])
	}
	skip := map[byte]int{1: 4, 4: 16, 3: int(reply[3])}[reply[3]]
	if skip == 0 {
		d.Close()
		return nil, fmt.Errorf("socks5: неизвестный ATYP %d", reply[3])
	}
	if _, err := io.ReadFull(d, make([]byte, skip+2)); err != nil {
		d.Close()
		return nil, err
	}
	d.SetDeadline(time.Time{})
	return d, nil
}

// dialWSTun — TCP → TLS (InsecureSkipVerify) → WS-upgrade, с трассировкой фаз.
func dialWSTun(origin, sni, token, socks string) (*websocket.Conn, error) {
	var lc *loggingConn
	var tlsConn *tls.Conn
	if socks != "" {
		rc, err := socksDial(socks, origin)
		if err != nil {
			return nil, fmt.Errorf("socks: %w", err)
		}
		lc = &loggingConn{Conn: rc, tag: "warp"}
	} else {
		raw, err := net.DialTimeout("tcp", origin, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("tcp: %w", err)
		}
		lc = &loggingConn{Conn: raw, tag: "ws"}
	}
	fmt.Printf("%s tcp ok (через %s)\n", ms(), map[bool]string{true: "socks " + socks, false: "direct"}[socks != ""])
	tlsConn = tls.Client(lc, &tls.Config{InsecureSkipVerify: true, ServerName: sni}) // self-signed origin-серт
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		lc.Conn.Close()
		return nil, fmt.Errorf("tls: %w", err)
	}
	fmt.Printf("%s tls-to-wstun ok\n", ms())
	d := websocket.Dialer{
		NetDialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tlsConn, nil // TLS уже поднят выше
		},
		HandshakeTimeout: 10 * time.Second,
	}
	ws, resp, err := d.DialContext(context.Background(), "wss://"+origin+"/"+token, nil)
	if err != nil {
		lc.Conn.Close()
		st := "-"
		if resp != nil {
			st = resp.Status
		}
		return nil, fmt.Errorf("upgrade: %w (ответ: %s)", err, st)
	}
	fmt.Printf("%s upgrade ok\n", ms())
	return ws, nil
}
