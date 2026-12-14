// Hopper — rotation of transport fronts (frequency-hopping schedule:
// pseudorandom retuning of the "carrier"). TSPU works with phase-based
// whitelist classification (measurements 10–11.12): in the dark phase, all
// TCP/UDP to a direct IP is throttled; in the light phase, it passes. The
// plugin holds N transports (vless/amneziawg/direct — "fronts") and picks the
// carrier per dial according to a deterministic schedule derived from a shared secret:
//
//	counter = unix time / slot;  idx = HMAC-SHA256(secret, counter) mod N
//
// The schedule is one-way — the fronts terminate on our server, no exchange
// with it is needed. An error on the active front means an immediate shift to
// the next in schedule order; a background probe returns rotation once the
// front's window has opened. Sticking to a successful front holds within a
// slot, not forever.
package outputs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

const (
	defaultHopSlot        = 10 * time.Minute // rotation period
	defaultHopProbeTarget = "example.com:80" // background probe target
	hopAttemptTimeout     = 2 * time.Second  // one attempt per front (like dialAttemptTimeout)
	hopProbeInterval      = time.Minute      // background probe period; the "freshness" horizon of an error
)

// hopperFront — a front: transport + name (for logs) + toggle + level.
type hopperFront struct {
	name     string
	priority int // 0 = the working level; higher = degradation fallback
	out      router.Output
	enabled  bool
}

type hopperOutput struct {
	name        string
	secret      string
	slot        time.Duration
	probeTarget string
	fronts      []hopperFront

	mu         sync.Mutex
	lastChoice int         // last selected front (for change reasons)
	errAt      []time.Time // timestamps of the fronts' last errors (zero = none)

	dials     atomic.Uint64
	failed    atomic.Uint64
	lastError atomic.Value // string — the last overall error
	lastErrAt atomic.Value // time.Time

	log       *logx.Logger
	probeOnce sync.Once
	nowFn     func() time.Time // for testability
}

// newHopper builds the children with the existing builders; validation of the
// secret/slot/front set is duplicated here (the builder is the second line of
// defense after config.Validate).
func newHopper(cfg config.OutputConfig, log *logx.Logger) (*hopperOutput, error) {
	if cfg.Hop.Secret == "" {
		return nil, fmt.Errorf("hop.secret is not set")
	}
	if len(cfg.Hop.Fronts) == 0 {
		return nil, fmt.Errorf("at least one hop.fronts is required")
	}
	slot := cfg.Hop.Slot
	if slot == 0 {
		slot = defaultHopSlot
	}
	if slot < 10*time.Second {
		return nil, fmt.Errorf("hop.slot %v is too small (minimum 10s)", slot)
	}
	probeTarget := cfg.Hop.ProbeTarget
	if probeTarget == "" {
		probeTarget = defaultHopProbeTarget
	}

	h := &hopperOutput{
		name: cfg.Name, secret: cfg.Hop.Secret, slot: slot,
		probeTarget: probeTarget,
		lastChoice:  -1,
		log:         log, nowFn: time.Now,
	}
	for i, fc := range cfg.Hop.Fronts {
		fname := fc.Name
		if fname == "" {
			fname = fmt.Sprintf("front%d", i)
			fc.Name = fname
		}
		if fc.Type == "hopper" {
			return nil, fmt.Errorf("front %q: nested hopper is not supported", fname)
		}
		var out router.Output
		var err error
		switch fc.Type {
		case "vless":
			out, err = newVless(fc.OutputConfig, log.Named(fname))
		case "amneziawg":
			out, err = newAmneziaWG(fc.OutputConfig, log.Named(fname))
		case "direct":
			out = newDirect(fc.OutputConfig)
		case "wss":
			out, err = NewWSS(fc.OutputConfig, log.Named(fname))
		default:
			return nil, fmt.Errorf("front %q: unknown type %q", fname, fc.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("front %q: %w", fname, err)
		}
		enabled := fc.Enabled == nil || *fc.Enabled
		h.fronts = append(h.fronts, hopperFront{name: fname, priority: fc.Priority, out: out, enabled: enabled})
	}
	h.errAt = make([]time.Time, len(h.fronts))
	return h, nil
}

func (h *hopperOutput) Name() string { return h.name }
func (h *hopperOutput) Kind() string { return "hopper" }

// hopIndex — the deterministic front index of a slot, from the secret and counter.
func hopIndex(secret string, counter uint64, n int) int {
	mac := hmac.New(sha256.New, []byte(secret))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	mac.Write(b[:])
	return int(binary.BigEndian.Uint32(mac.Sum(nil)[:4]) % uint32(n))
}

// slotCounter — the schedule's slot counter.
func (h *hopperOutput) slotCounter(now time.Time) int64 {
	return now.Unix() / int64(h.slot.Seconds())
}

// freshErr — the front has a fresh error (the probe has not yet confirmed liveness).
func (h *hopperOutput) freshErr(i int) bool {
	t := h.errAt[i]
	return !t.IsZero() && h.nowFn().Sub(t) < hopProbeInterval
}

// dialOrder — the order fronts are tried in: levels by ascending priority,
// within a level — rotation per the schedule (the slot's front first). Retired
// (disabled) fronts do not participate.
func (h *hopperOutput) dialOrder(counter int64) []int {
	var priorities []int
	seen := map[int]bool{}
	for _, f := range h.fronts {
		if f.enabled && !seen[f.priority] {
			seen[f.priority] = true
			priorities = append(priorities, f.priority)
		}
	}
	sort.Ints(priorities)
	order := make([]int, 0, len(h.fronts))
	for _, lvl := range priorities {
		var idxs []int
		for i, f := range h.fronts {
			if f.enabled && f.priority == lvl {
				idxs = append(idxs, i)
			}
		}
		start := hopIndex(h.secret, uint64(counter), len(idxs))
		for k := 0; k < len(idxs); k++ {
			order = append(order, idxs[(start+k)%len(idxs)])
		}
	}
	return order
}

// selectFront — the front to dial: the first live one (no fresh error) in
// dialOrder order. Sticking within a slot is automatic (the order is deterministic
// per slot). Returns: (index, whether it changed since the last dial, reason).
func (h *hopperOutput) selectFront(now time.Time) (int, bool, string) {
	order := h.dialOrder(h.slotCounter(now))
	idx := order[0]
	for _, i := range order {
		if !h.freshErr(i) {
			idx = i
			break
		}
	}
	h.mu.Lock()
	prev := h.lastChoice
	h.lastChoice = idx
	h.mu.Unlock()
	reason := ""
	if prev >= 0 && idx != prev {
		prevLvl, newLvl := h.fronts[prev].priority, h.fronts[idx].priority
		switch {
		case newLvl > prevLvl:
			reason = "front level degradation"
		case newLvl < prevLvl:
			reason = "back to top level"
		default:
			reason = "slot"
		}
	}
	return idx, reason != "", reason
}

func (h *hopperOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	h.startProbe()

	idx, rotated, reason := h.selectFront(h.nowFn())
	if rotated {
		h.log.Infof("hopper %q: front → %q (reason: %s)", h.name, h.fronts[idx].name, reason)
	}

	order := h.dialOrder(h.slotCounter(h.nowFn()))
	// live fronts first; those with fresh errors go last (we still try
	// them: an error mark is a hint, not a verdict)
	var fresh, stale []int
	for _, i := range order {
		if h.freshErr(i) {
			stale = append(stale, i)
		} else {
			fresh = append(fresh, i)
		}
	}
	attempts := append(append([]int{}, fresh...), stale...)

	var errs []string
	for _, fi := range attempts {
		f := h.fronts[fi]
		dctx, cancel := context.WithTimeout(ctx, hopAttemptTimeout)
		conn, err := f.out.DialContext(dctx, network, addr)
		cancel()
		if err != nil {
			h.errAt[fi] = h.nowFn()
			errs = append(errs, fmt.Sprintf("%s: %v", f.name, err))
			h.log.Infof("hopper %q: front %q did not respond (%v) — shifting to the next one", h.name, f.name, err)
			continue
		}
		h.dials.Add(1)
		h.mu.Lock()
		h.lastChoice = fi
		h.mu.Unlock()
		return conn, nil
	}

	h.failed.Add(1)
	msg := "all fronts are unavailable: " + strings.Join(errs, "; ")
	h.lastError.Store(msg)
	h.lastErrAt.Store(h.nowFn())
	return nil, fmt.Errorf("hopper %q: %s", h.name, strings.Join(errs, "; "))
}

// startProbe — the background probe scheduler (lazy, on the first dial).
func (h *hopperOutput) startProbe() {
	h.probeOnce.Do(func() {
		go func() {
			tick := time.NewTicker(hopProbeInterval)
			defer tick.Stop()
			for range tick.C {
				h.probeFronts()
			}
		}()
	})
}

// probeFronts — probes the fronts with fresh errors: dial+close to probe_target.
// Success clears the error mark — at the slot boundary rotation returns on its own.
func (h *hopperOutput) probeFronts() {
	for i, f := range h.fronts {
		if !f.enabled || !h.freshErr(i) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), hopAttemptTimeout)
		conn, err := f.out.DialContext(ctx, "tcp", h.probeTarget)
		cancel()
		if err != nil {
			continue
		}
		_ = conn.Close()
		h.errAt[i] = time.Time{}
		h.log.Infof("hopper %q: probe: front %q responds again — rotation will return to its slot", h.name, f.name)
	}
}

// Healthy — at least one enabled front without a fresh error is alive.
func (h *hopperOutput) Healthy() bool {
	for i := range h.fronts {
		if h.fronts[i].enabled && !h.freshErr(i) {
			return true
		}
	}
	return false
}

// LastError — the overall error + the fresh front errors (for /api/status).
func (h *hopperOutput) LastError() string {
	if msg, ok := h.lastError.Load().(string); ok {
		if t, _ := h.lastErrAt.Load().(time.Time); !t.IsZero() && h.nowFn().Sub(t) < hopProbeInterval {
			return msg
		}
	}
	var parts []string
	for i, f := range h.fronts {
		if h.fronts[i].enabled && h.freshErr(i) {
			parts = append(parts, fmt.Sprintf("%s: %s", f.name, f.out.LastError()))
		}
	}
	return strings.Join(parts, "; ")
}

func (h *hopperOutput) Dials() uint64  { return h.dials.Load() }
func (h *hopperOutput) Failed() uint64 { return h.failed.Load() }
