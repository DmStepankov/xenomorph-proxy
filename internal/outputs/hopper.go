// Hopper — ротация транспортных фронтов (ППРЧ: псевдослучайная перестройка
// «несущей»). ТСПУ работает фазовой whitelist-классификацией (замеры 10–11.12):
// в тёмной фазе задушен целиком TCP/UDP к прямому IP, в светлой — проходит.
// Плагин держит N транспортов (vless/amneziawg/direct — «фронты») и выбирает
// несущую на dial по детерминированному расписанию из общего секрета:
//
//	counter = unix-время / slot;  idx = HMAC-SHA256(secret, counter) mod N
//
// Расписание одностороннее — фронты терминируются на нашем сервере, обмена
// с ним не нужно. Ошибка активного фронта — немедленный сдвиг к следующему
// по порядку расписания; фоновая проба возвращает ротацию, когда окно фронта
// открылось. Прилипание к удачному фронту действует внутри слота, не навсегда.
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
	defaultHopSlot        = 10 * time.Minute // период ротации
	defaultHopProbeTarget = "example.com:80" // цель фоновой пробы
	hopAttemptTimeout     = 2 * time.Second  // попытка на фронт (как dialAttemptTimeout)
	hopProbeInterval      = time.Minute      // период фоновой пробы; горизонт «свежести» ошибки
)

// hopperFront — фронт: транспорт + имя (для логов) + тумблер + уровень.
type hopperFront struct {
	name     string
	priority int // 0 = рабочий уровень; больше = деградационный запас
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
	lastChoice int         // последний выбранный фронт (для причин смены)
	errAt      []time.Time // метки последних ошибок фронтов (zero = нет)

	dials     atomic.Uint64
	failed    atomic.Uint64
	lastError atomic.Value // string — последняя общая ошибка
	lastErrAt atomic.Value // time.Time

	log       *logx.Logger
	probeOnce sync.Once
	nowFn     func() time.Time // тестируемость
}

// newHopper строит детей существующими builder'ами; валидация секрета/слота/
// состава фронтов продублирована здесь (builder = вторая линия после config.Validate).
func newHopper(cfg config.OutputConfig, log *logx.Logger) (*hopperOutput, error) {
	if cfg.Hop.Secret == "" {
		return nil, fmt.Errorf("не задан hop.secret")
	}
	if len(cfg.Hop.Fronts) == 0 {
		return nil, fmt.Errorf("нужен хотя бы один hop.fronts")
	}
	slot := cfg.Hop.Slot
	if slot == 0 {
		slot = defaultHopSlot
	}
	if slot < 10*time.Second {
		return nil, fmt.Errorf("hop.slot %v слишком мал (минимум 10s)", slot)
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
			return nil, fmt.Errorf("фронт %q: вложенный hopper не поддерживается", fname)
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
			return nil, fmt.Errorf("фронт %q: неизвестный тип %q", fname, fc.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("фронт %q: %w", fname, err)
		}
		enabled := fc.Enabled == nil || *fc.Enabled
		h.fronts = append(h.fronts, hopperFront{name: fname, priority: fc.Priority, out: out, enabled: enabled})
	}
	h.errAt = make([]time.Time, len(h.fronts))
	return h, nil
}

func (h *hopperOutput) Name() string { return h.name }
func (h *hopperOutput) Kind() string { return "hopper" }

// hopIndex — детерминированный индекс фронта слота из секрета и счётчика.
func hopIndex(secret string, counter uint64, n int) int {
	mac := hmac.New(sha256.New, []byte(secret))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	mac.Write(b[:])
	return int(binary.BigEndian.Uint32(mac.Sum(nil)[:4]) % uint32(n))
}

// slotCounter — счётчик слотов расписания.
func (h *hopperOutput) slotCounter(now time.Time) int64 {
	return now.Unix() / int64(h.slot.Seconds())
}

// freshErr — у фронта свежая ошибка (проба ещё не подтвердила жизнь).
func (h *hopperOutput) freshErr(i int) bool {
	t := h.errAt[i]
	return !t.IsZero() && h.nowFn().Sub(t) < hopProbeInterval
}

// dialOrder — порядок перебора фронтов: уровни по возрастанию priority,
// внутри уровня — вращение по расписанию (фронт слота первым). Выведенные
// (disabled) фронты не участвуют.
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

// selectFront — фронт для dial: первый живой (без свежей ошибки) в порядке
// dialOrder. Прилипание внутри слота — автоматически (порядок детерминирован
// слотом). Возврат: (индекс, сменился ли относительно прошлого dial'а, причина).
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
			reason = "деградация уровня"
		case newLvl < prevLvl:
			reason = "возврат на верхний уровень"
		default:
			reason = "слот"
		}
	}
	return idx, reason != "", reason
}

func (h *hopperOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	h.startProbe()

	idx, rotated, reason := h.selectFront(h.nowFn())
	if rotated {
		h.log.Infof("hopper %q: фронт → %q (причина: %s)", h.name, h.fronts[idx].name, reason)
	}

	order := h.dialOrder(h.slotCounter(h.nowFn()))
	// живые фронты — первыми; со свежими ошибками — в конце (всё равно
	// попробуем: метка ошибки = подсказка, не приговор)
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
			h.log.Infof("hopper %q: фронт %q не ответил (%v) — сдвиг к следующему", h.name, f.name, err)
			continue
		}
		h.dials.Add(1)
		h.mu.Lock()
		h.lastChoice = fi
		h.mu.Unlock()
		return conn, nil
	}

	h.failed.Add(1)
	msg := "все фронты недоступны: " + strings.Join(errs, "; ")
	h.lastError.Store(msg)
	h.lastErrAt.Store(h.nowFn())
	return nil, fmt.Errorf("hopper %q: %s", h.name, strings.Join(errs, "; "))
}

// startProbe — планировщик фоновой пробы (лениво при первом dial'е).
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

// probeFronts — проба фронтов со свежими ошибками: dial+close к probe_target.
// Успех сбрасывает метку ошибки — на границе слота ротация вернётся сама.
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
		h.log.Infof("hopper %q: проба: фронт %q снова отвечает — ротация вернётся в его слот", h.name, f.name)
	}
}

// Healthy — жив хотя бы один включённый фронт без свежей ошибки.
func (h *hopperOutput) Healthy() bool {
	for i := range h.fronts {
		if h.fronts[i].enabled && !h.freshErr(i) {
			return true
		}
	}
	return false
}

// LastError — общая ошибка + свежие ошибки фронтов (для /api/status).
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
