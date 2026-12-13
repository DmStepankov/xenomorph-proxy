// Package outputs — фабрика выходных плагинов (внешних прокси).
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

// Build создаёт все выходные плагины из конфигурации.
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

// BuildOne создаёт один выходной плагин (hot-reload плагина, валидация конфига).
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

// EnabledOutput — состояние эксплуатации плагина (тумблер в рантайме):
// выведенный плагин не принимает новые соединения (слушатели дают 502),
// активные дорабатывают. Экспортирован: hub управляет тумблером.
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

// stats — общая статистика соединений для плагинов.
type stats struct {
	dials  uint64
	failed uint64
}
