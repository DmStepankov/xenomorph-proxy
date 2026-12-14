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

// kerberosOutput — CONNECT to an external proxy with Kerberos SPNEGO
// (Proxy-Authorization: Negotiate <token>).
//
// The token is obtained by running curl --proxy-negotiate: curl performs a
// real SPNEGO exchange with the system Kerberos ticket cache, and we extract
// the token from its verbose output with a regex. Fragile, but proven in
// production (the former proxy-negotiate.go). Requires a valid ticket (kinit)
// on the hub's own machine, inside the corporate network.

var (
	// main pattern: "* Proxy-Authorization: negotiate <token>"
	negotiateRe = regexp.MustCompile(`(?i)^\*\s+Proxy-Authorization:\s+negotiate\s+(\S+)`)
	// fallback pattern (for older curl formats): "> Proxy-Authorization: ..."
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
	// curl+kerberos are healthy if curl runs; no deep check is done
	// (each check would be a real SPNEGO request into the corporate network)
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

// getTokenViaCurl runs curl --proxy-negotiate and extracts the SPNEGO token.
func (k *kerberosOutput) getTokenViaCurl(target string) ([]byte, error) {
	cmd := exec.CommandContext(context.Background(), k.curl,
		"--proxy-negotiate",
		"-x", fmt.Sprintf("http://%s", k.upstream),
		"-v", // verbose — the source of the token
		"-s", // no progress
		"--max-time", "10",
		"-o", "/dev/null", // the response body is not needed
		fmt.Sprintf("https://%s/", target),
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run() // the exit code does not matter — the token from the output does

	output := stderr.String()
	var tokens []string
	for _, line := range strings.Split(output, "\n") {
		if m := negotiateRe.FindStringSubmatch(line); m != nil {
			tokens = append(tokens, m[1])
		}
	}
	if len(tokens) == 0 {
		// fallback pattern
		for _, line := range strings.Split(output, "\n") {
			if m := negotiateReFallback.FindStringSubmatch(line); m != nil {
				tokens = append(tokens, m[1])
			}
		}
	}
	if len(tokens) == 0 {
		k.log.Debugf("curl verbose (%d bytes): %.300s", len(output), output)
		return nil, fmt.Errorf("SPNEGO token not found in curl output (check kinit and the Kerberos ticket)")
	}
	// the last token is the final authorization attempt (the first is an empty challenge)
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

	// the server demands a full SPNEGO exchange: we repeat the same token (one
	// attempt — same as in the original proxy-negotiate; the real challenge-response
	// curl already performed while obtaining the token)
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
		return nil, fmt.Errorf("upstream rejected: %s", status.Status)
	}
	k.log.Debugf("CONNECT %s: OK (%d-byte token)", addr, len(token))
	// some bytes may have settled in the bufio — return a wrapper so nothing is lost
	return &bufferedConn{Conn: pconn, br: br}, nil
}

// proxyStatus — the status line and headers of the proxy response.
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

// bufio may have read ahead — return a wrapper if the buffer is not empty.
// For simplicity: the proxy response is read up to the empty line, and the
// buffer remainder must not be lost → wrap it.
var _ router.Output = (*kerberosOutput)(nil)
