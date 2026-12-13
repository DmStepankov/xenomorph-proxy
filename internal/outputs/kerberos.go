package outputs

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// kerberosOutput — CONNECT к внешнему прокси с Kerberos SPNEGO
// (Proxy-Authorization: Negotiate <token>).
//
// Токен добывается запуском curl --proxy-negotiate: curl делает настоящий
// SPNEGO-обмен с системным кэшем билетов Kerberos, а мы извлекаем токен из его
// verbose-вывода по регэкспу. Хрупко, но проверено продакшеном (бывший
// proxy-negotiate.go). Требует действительный билет (kinit) — на самой машине
// hub'а в корпоративной сети.

var (
	// основной паттерн: "* Proxy-Authorization: negotiate <token>"
	negotiateRe = regexp.MustCompile(`(?i)^\*\s+Proxy-Authorization:\s+negotiate\s+(\S+)`)
	// запасной паттерн (для старых форматов curl): "> Proxy-Authorization: ..."
	negotiateReFallback = regexp.MustCompile(`(?i)>\s+Proxy-Authorization:\s+negotiate\s+(\S+)`)
)

type kerberosOutput struct {
	name      string
	upstream  string
	curl      string
	timeout   time.Duration
	log       *logx.Logger
	lastError atomic.Value // string
	stats
}

func newKerberos(cfg config.OutputConfig, log *logx.Logger) (*kerberosOutput, error) {
	return &kerberosOutput{
		name:     cfg.Name,
		upstream: cfg.Upstream,
		curl:     cfg.Curl,
		timeout:  cfg.ConnectTimeout,
		log:      log,
	}, nil
}

func (k *kerberosOutput) Name() string { return k.name }
func (k *kerberosOutput) Kind() string { return "kerberos" }
func (k *kerberosOutput) Healthy() bool {
	// curl+kerberos здоровы, если curl запускается; глубокую проверку не делаем
	// (каждая проверка — реальный SPNEGO-запрос в корпоративную сеть)
	return true
}
func (k *kerberosOutput) LastError() string {
	if v, ok := k.lastError.Load().(string); ok {
		return v
	}
	return ""
}
func (k *kerberosOutput) Dials() uint64  { return atomic.LoadUint64(&k.dials) }
func (k *kerberosOutput) Failed() uint64 { return atomic.LoadUint64(&k.failed) }

// getTokenViaCurl запускает curl --proxy-negotiate и извлекает SPNEGO-токен.
func (k *kerberosOutput) getTokenViaCurl(target string) ([]byte, error) {
	cmd := exec.CommandContext(context.Background(), k.curl,
		"--proxy-negotiate",
		"-x", fmt.Sprintf("http://%s", k.upstream),
		"-v", // verbose — источник токена
		"-s", // без прогресса
		"--max-time", "10",
		"-o", "/dev/null", // тело ответа не нужно
		fmt.Sprintf("https://%s/", target),
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run() // код выхода не важен — важен токен из вывода

	output := stderr.String()
	var tokens []string
	for _, line := range strings.Split(output, "\n") {
		if m := negotiateRe.FindStringSubmatch(line); m != nil {
			tokens = append(tokens, m[1])
		}
	}
	if len(tokens) == 0 {
		// запасной паттерн
		for _, line := range strings.Split(output, "\n") {
			if m := negotiateReFallback.FindStringSubmatch(line); m != nil {
				tokens = append(tokens, m[1])
			}
		}
	}
	if len(tokens) == 0 {
		k.log.Debugf("curl verbose (%d байт): %.300s", len(output), output)
		return nil, fmt.Errorf("SPNEGO-токен не найден в выводе curl (проверьте kinit и билет Kerberos)")
	}
	// последний токен — финальная попытка авторизации (первый — пустой challenge)
	return []byte(tokens[len(tokens)-1]), nil
}

func (k *kerberosOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	atomic.AddUint64(&k.dials, 1)
	token, err := k.getTokenViaCurl(addr)
	if err != nil {
		atomic.AddUint64(&k.failed, 1)
		k.lastError.Store(time.Now().Format("15:04:05") + " " + err.Error())
		return nil, err
	}

	pconn, err := net.DialTimeout("tcp", k.upstream, 5*time.Second)
	if err != nil {
		atomic.AddUint64(&k.failed, 1)
		k.lastError.Store(time.Now().Format("15:04:05") + " " + err.Error())
		return nil, fmt.Errorf("dial upstream %s: %w", k.upstream, err)
	}
	deadline := time.Now().Add(k.timeout)
	_ = pconn.SetDeadline(deadline)

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Negotiate %s\r\n\r\n",
		addr, addr, token)
	if _, err := pconn.Write([]byte(connectReq)); err != nil {
		pconn.Close()
		atomic.AddUint64(&k.failed, 1)
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}

	br := bufio.NewReader(pconn)
	status, err := readProxyStatus(br)
	if err != nil {
		pconn.Close()
		atomic.AddUint64(&k.failed, 1)
		return nil, fmt.Errorf("read proxy response: %w", err)
	}

	// сервер требует полный SPNEGO-обмен: повторяем тот же токен (одну попытку —
	// в оригинале proxy-negotiate так же; настоящий challenge-response curl уже
	// отработал при добыче токена)
	if !strings.Contains(status.Status, "200") &&
		strings.Contains(status.Headers["Proxy-Authenticate"], "Negotiate") {
		if _, err := pconn.Write([]byte(connectReq)); err != nil {
			pconn.Close()
			atomic.AddUint64(&k.failed, 1)
			return nil, fmt.Errorf("retry write: %w", err)
		}
		status, err = readProxyStatus(br)
		if err != nil {
			pconn.Close()
			atomic.AddUint64(&k.failed, 1)
			return nil, fmt.Errorf("retry read: %w", err)
		}
	}
	_ = pconn.SetDeadline(time.Time{})

	if !strings.Contains(status.Status, "200") {
		pconn.Close()
		atomic.AddUint64(&k.failed, 1)
		k.lastError.Store(time.Now().Format("15:04:05") + " " + status.Status)
		return nil, fmt.Errorf("upstream отклонил: %s", status.Status)
	}
	k.log.Debugf("CONNECT %s: OK (%d-байт токен)", addr, len(token))
	// часть байт могла осесть в bufio — возвращаем обёртку, чтобы ничего не потерять
	return &bufferedConn{Conn: pconn, br: br}, nil
}

// proxyStatus — статусная строка и заголовки ответа прокси.
type proxyStatus struct {
	Status  string
	Headers map[string]string
}

func readProxyStatus(br *bufio.Reader) (*proxyStatus, error) {
	ps := &proxyStatus{Headers: make(map[string]string)}
	sl, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	ps.Status = strings.TrimSpace(sl)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if idx := strings.Index(trimmed, ":"); idx > 0 {
			key := strings.TrimSpace(trimmed[:idx])
			val := strings.TrimSpace(trimmed[idx+1:])
			ps.Headers[key] = val
		}
	}
	return ps, nil
}

// bufio может дочитать лишнего — возвращаем обёртку, если буфер не пуст.
// Для простоты: ответ прокси читается до пустой строки, остаток буфера
// терять нельзя → оборачиваем.
var _ router.Output = (*kerberosOutput)(nil)
