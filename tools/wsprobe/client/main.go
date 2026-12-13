// wsprobe-client — сквозной зонд wss-фронта ЧЕРЕЗ СОБСТВЕННЫЙ КОД ХАБА
// (outputs.NewWSS → wsNetConn). Проверяет именно тот путь, которым ходит
// реальный хаб: dial tcp4 → TLS к CF → upgrade с токеном → кадр-адрес →
// TLS-до-цели сквозь туннель → HTTP-запрос.
//
// Случай 13.12.2026: туннели устанавливались, а данные умирали в середине
// (50%→0%) — корень: wsNetConn.Read читал WS-сообщение одним r.Read,
// недочитанный хвост gorilla выбрасывает при следующем NextReader. Фикс —
// дочитывать сообщение в буфер (wsnetconn.go). Этот зонд — регресс-тест.
//
// Переменные окружения:
//   WSS_URL  — wss://t1.example.net:2096/<токен>  (обязательно)
//   TARGET   — цель "host:port" (по умолчанию www.cloudflare.com:443)
//   N        — число попыток (по умолчанию 10)
//
// Пример (токен не светить в шелл-историю — читать из конфига):
//   WSS_URL=$(awk '/url: wss:/{print $2}' ~/.config/xenomorph-proxy/config.yaml | head -1) \
//   TARGET=duckduckgo.com:443 go run ./tools/wsprobe/client
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/outputs"
)

func main() {
	url := os.Getenv("WSS_URL")
	if url == "" {
		fmt.Fprintln(os.Stderr, "задай WSS_URL=wss://хост:порт/<токен>")
		os.Exit(2)
	}
	target := os.Getenv("TARGET")
	if target == "" {
		target = "www.cloudflare.com:443"
	}
	n := 10
	if v, err := strconv.Atoi(os.Getenv("N")); err == nil && v > 0 {
		n = v
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "TARGET должен быть host:port:", err)
		os.Exit(2)
	}

	log, err := logx.New("error", "")
	if err != nil {
		panic(err)
	}
	cfg := config.OutputConfig{Name: "probe", Type: "wss", WSSUrl: url, Fingerprint: "native"}
	out, err := outputs.NewWSS(cfg, log.Named("probe"))
	if err != nil {
		panic(err)
	}

	ok, fail := 0, 0
	for i := 0; i < n; i++ {
		t0 := time.Now()
		// дедлайн диала = бюджет попытки hopper'а (hopAttemptTimeout)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, derr := out.DialContext(ctx, "tcp", target)
		cancel()
		if derr != nil {
			fail++
			fmt.Printf("%d DIAL-FAIL %v (%v)\n", i, derr, time.Since(t0))
			continue
		}
		tc := tls.Client(conn, &tls.Config{ServerName: host})
		hs0 := time.Now()
		hctx, hcancel := context.WithTimeout(context.Background(), 5*time.Second)
		herr := tc.HandshakeContext(hctx)
		hcancel()
		if herr != nil {
			fail++
			fmt.Printf("%d TUNNEL-UP-BUT-HS-FAIL %v (dial %v, hs %v)\n", i, herr, time.Since(t0), time.Since(hs0))
			conn.Close()
			continue
		}
		fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: wsprobe\r\nConnection: close\r\n\r\n", host)
		buf := make([]byte, 300)
		tc.SetReadDeadline(time.Now().Add(5 * time.Second))
		nRead, rerr := tc.Read(buf)
		if nRead == 0 {
			fail++
			fmt.Printf("%d HS-OK-BUT-NO-DATA %v (dial %v)\n", i, rerr, time.Since(t0))
			tc.Close()
			continue
		}
		ok++
		fmt.Printf("%d OK (dial %v, hs %v) %q\n", i, time.Since(t0), time.Since(hs0), firstLine(buf[:nRead]))
		tc.Close()
	}
	fmt.Printf("=== ИТОГ: ok=%d fail=%d ===\n", ok, fail)
	if fail > 0 {
		os.Exit(1)
	}
}

func firstLine(b []byte) string {
	for i, c := range b {
		if c == '\r' || c == '\n' {
			return string(b[:i])
		}
	}
	return string(b)
}
