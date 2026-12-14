package outputs

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// bearerOutput — HTTP CONNECT to an external proxy with Bearer authorization
// (Proxy-Authorization: Bearer <token>). The proxy address and the token
// source are set in the config; nothing is hardcoded in the code.
type bearerOutput struct {
	name     string
	upstream string
	timeout  time.Duration
	log      *logx.Logger

	tokenCommand string
	tokenEnv     string
	tokenFile    string

	// token cache: running the command per connection is expensive and noisy.
	cachedToken atomic.Value // tokenCache
	lastError   atomic.Value // string
	stats
}

type tokenCache struct {
	val   string
	valid time.Time
}

func newBearer(cfg config.OutputConfig, log *logx.Logger) (*bearerOutput, error) {
	b := &bearerOutput{
		name:         cfg.Name,
		upstream:     cfg.Upstream,
		timeout:      cfg.ConnectTimeout,
		log:          log,
		tokenCommand: cfg.TokenCommand,
		tokenEnv:     cfg.TokenEnv,
		tokenFile:    cfg.TokenFile,
	}
	if b.tokenCommand == "" && b.tokenEnv == "" && b.tokenFile == "" {
		return nil, fmt.Errorf("no token source is set (token_command/token_env/token_file)")
	}
	return b, nil
}

// loadToken fetches the token (a 60-second cache; force — ignoring the cache).
func (b *bearerOutput) loadToken(force bool) (string, error) {
	if !force {
		if t, ok := b.cachedToken.Load().(tokenCache); ok && time.Now().Before(t.valid) {
			return t.val, nil
		}
	}
	var token string
	switch {
	case b.tokenCommand != "":
		out, err := exec.Command("/bin/sh", "-c", b.tokenCommand).Output()
		if err != nil {
			return "", fmt.Errorf("token_command: %w", err)
		}
		token = strings.TrimSpace(string(out))
	case b.tokenEnv != "":
		token = strings.TrimSpace(os.Getenv(b.tokenEnv))
	case b.tokenFile != "":
		data, err := os.ReadFile(b.tokenFile)
		if err != nil {
			return "", fmt.Errorf("token_file: %w", err)
		}
		token = strings.TrimSpace(string(data))
	}
	if token == "" {
		return "", fmt.Errorf("token is empty")
	}
	b.cachedToken.Store(tokenCache{val: token, valid: time.Now().Add(60 * time.Second)})
	return token, nil
}

// fingerprintToken — for logs: the first 8 bytes of the token's sha256 (the token itself is never logged).
func fingerprintToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return fmt.Sprintf("%x", sum[:4])
}

func (b *bearerOutput) Name() string { return b.name }
func (b *bearerOutput) Kind() string { return "bearer" }
func (b *bearerOutput) Healthy() bool {
	_, err := b.loadToken(false)
	return err == nil
}
func (b *bearerOutput) LastError() string {
	if v, ok := b.lastError.Load().(string); ok {
		return v
	}
	return ""
}
func (b *bearerOutput) Dials() uint64  { return atomic.LoadUint64(&b.dials) }
func (b *bearerOutput) Failed() uint64 { return atomic.LoadUint64(&b.failed) }

func (b *bearerOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	atomic.AddUint64(&b.dials, 1)
	conn, err := b.dialOnce(ctx, network, addr, false)
	if err != nil {
		// the token may have expired — one retry with a forced refresh
		if strings.Contains(err.Error(), "407") {
			conn, err = b.dialOnce(ctx, network, addr, true)
		}
	}
	if err != nil {
		atomic.AddUint64(&b.failed, 1)
		b.lastError.Store(time.Now().Format("15:04:05") + " " + err.Error())
		return nil, err
	}
	return conn, nil
}

func (b *bearerOutput) dialOnce(ctx context.Context, network, addr string, forceToken bool) (net.Conn, error) {
	token, err := b.loadToken(forceToken)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: b.timeout}
	pconn, err := d.DialContext(ctx, "tcp", b.upstream)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", b.upstream, err)
	}
	deadline := time.Now().Add(b.timeout)
	_ = pconn.SetDeadline(deadline)

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n", addr, addr, token)
	if _, err := pconn.Write([]byte(req)); err != nil {
		pconn.Close()
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}

	br := bufio.NewReader(pconn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		pconn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	// Drain the proxy response headers
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			pconn.Close()
			return nil, fmt.Errorf("drain headers: %w", err)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = pconn.SetDeadline(time.Time{})

	if !strings.Contains(statusLine, " 200") {
		pconn.Close()
		return nil, fmt.Errorf("upstream responded %s", strings.TrimSpace(statusLine))
	}
	b.log.Debugf("CONNECT %s: OK (token %s…)", addr, fingerprintToken(token)[:8])

	// bytes already consumed from the buffer must not be lost — wrap it
	return &bufferedConn{Conn: pconn, br: br}, nil
}

// bufferedConn — a conn with some bytes already sitting in a bufio.Reader.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.br.Read(p) }

var _ router.Output = (*bearerOutput)(nil)
