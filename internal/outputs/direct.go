package outputs

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/router"
)

// directOutput — a direct connection (no external proxy).
type directOutput struct {
	name      string
	dialer    net.Dialer
	lastError atomic.Value // string
	stats
}

func newDirect(cfg config.OutputConfig) *directOutput {
	return &directOutput{
		name:   cfg.Name,
		dialer: net.Dialer{Timeout: cfg.ConnectTimeout},
	}
}

func (d *directOutput) Name() string  { return d.name }
func (d *directOutput) Kind() string  { return "direct" }
func (d *directOutput) Healthy() bool { return true }
func (d *directOutput) LastError() string {
	if v, ok := d.lastError.Load().(string); ok {
		return v
	}
	return ""
}
func (d *directOutput) Dials() uint64  { return atomic.LoadUint64(&d.dials) }
func (d *directOutput) Failed() uint64 { return atomic.LoadUint64(&d.failed) }

func (d *directOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	atomic.AddUint64(&d.dials, 1)
	conn, err := d.dialer.DialContext(ctx, network, addr)
	if err != nil {
		atomic.AddUint64(&d.failed, 1)
		d.lastError.Store(time.Now().Format("15:04:05") + " " + err.Error())
		return nil, err
	}
	return conn, nil
}

// the router.Output interface
var _ router.Output = (*directOutput)(nil)
