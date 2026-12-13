// Package outputs — the factory of the output plugins (external proxies).
package outputs

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// Build creates all output plugins from the configuration.
func Build(cfgs []config.OutputConfig, root *logx.Root) (map[string]router.Output, error) {
	out := make(map[string]router.Output, len(cfgs))
	for i := range cfgs {
		o, err := BuildOne(cfgs[i], root)
		if err != nil {
			return nil, err
		}
		out[cfgs[i].Name] = o
	}
	return out, nil
}

// BuildOne creates a single output plugin (plugin hot-reload, config validation).
func BuildOne(cfg config.OutputConfig, root *logx.Root) (router.Output, error) {
	log := root.Named("out." + cfg.Name)
	var o router.Output
	var err error
	switch cfg.Type {
	case "direct":
		o = newDirect(cfg)
	case "bearer":
		o, err = newBearer(cfg, log)
	case "kerberos":
		o, err = newKerberos(cfg, log)
	case "vless":
		o, err = newVless(cfg, log)
	case "amneziawg":
		o, err = newAmneziaWG(cfg, log)
	case "hopper":
		o, err = newHopper(cfg, log)
	case "wss":
		o, err = NewWSS(cfg, log)
	default:
		return nil, fmt.Errorf("output %q: неизвестный тип %q", cfg.Name, cfg.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("output %q: %w", cfg.Name, err)
	}
	e := &EnabledOutput{Output: o}
	on := true
	if cfg.Enabled != nil {
		on = *cfg.Enabled
	}
	e.enabled.Store(on)
	return e, nil
}

// EnabledOutput — the plugin's operational state (a runtime toggle):
// a retired plugin does not accept new connections (listeners return 502),
// active ones finish their work. Exported: the hub drives the toggle.
type EnabledOutput struct {
	router.Output
	enabled atomic.Bool
}

func (e *EnabledOutput) SetEnabled(on bool) { e.enabled.Store(on) }
func (e *EnabledOutput) Enabled() bool      { return e.enabled.Load() }

func (e *EnabledOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !e.enabled.Load() {
		return nil, fmt.Errorf("плагин %q выведен из эксплуатации", e.Name())
	}
	return e.Output.DialContext(ctx, network, addr)
}

// stats — shared connection statistics for the plugins.
type stats struct {
	dials  uint64
	failed uint64
}
