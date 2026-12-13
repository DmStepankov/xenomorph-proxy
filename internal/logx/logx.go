// Package logx — centralized logging: stdout + optional file + ring buffer
// for the web UI + streaming fan-out to subscribers (SSE).
package logx

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Level — a message severity level.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	default:
		return "ERROR"
	}
}

// Line — a single log record.
type Line struct {
	Time      time.Time `json:"time"`
	Level     Level     `json:"level"`
	Component string    `json:"component"`
	Message   string    `json:"message"`
}

// Root — the root logger. Holds the level, the ring buffer, the file and
// the subscribers.
type Root struct {
	mu      sync.Mutex
	level   Level
	ring    []Line
	pos     int
	full    bool
	subs    map[chan Line]struct{}
	file    io.WriteCloser
	clockFn func() time.Time
}

// Rotation — file log rotation parameters.
type Rotation struct {
	MaxMB int // rotation size, MB
	Keep  int // number of gzip archives kept
}

// New creates the root logger. level — debug|info|warn|error, filePath — an
// optional file (empty string — no file). Rotation: once the file reaches
// MaxMB it is archived (gzip), at most Keep archives are kept (defaults
// 10MB × 5); rotation may be omitted.
// NOTE: does `tail -f` survive rotation? NO — the file is renamed, tail must
// be reattached.
func New(level, filePath string, rotation ...Rotation) (*Root, error) {
	maxMB, keep := 10, 5
	if len(rotation) > 0 {
		if rotation[0].MaxMB > 0 {
			maxMB = rotation[0].MaxMB
		}
		if rotation[0].Keep > 0 {
			keep = rotation[0].Keep
		}
	}
	r := &Root{
		level:   parseLevel(level),
		ring:    make([]Line, 4096),
		subs:    make(map[chan Line]struct{}),
		clockFn: time.Now,
	}
	if filePath != "" {
		r.file = &lumberjack.Logger{
			Filename:   filePath,
			MaxSize:    maxMB,
			MaxBackups: keep,
			Compress:   true,
		}
	}
	return r, nil
}

func parseLevel(s string) Level {
	switch s {
	case "debug":
		return LevelDebug
	case "warn", "warning":
		return LevelWarn
	case "error":
		return LevelError
	default:
		return LevelInfo
	}
}

// Named returns a logger with the component name set.
func (r *Root) Named(component string) *Logger {
	return &Logger{root: r, comp: component}
}

// Subscribe returns a live-stream channel and an unsubscribe function.
// Delivery is non-blocking: on channel overflow messages are dropped.
func (r *Root) Subscribe() (<-chan Line, func()) {
	ch := make(chan Line, 256)
	r.mu.Lock()
	r.subs[ch] = struct{}{}
	r.mu.Unlock()
	return ch, func() {
		r.mu.Lock()
		delete(r.subs, ch)
		r.mu.Unlock()
	}
}

// Snapshot returns the last n records from the ring buffer (chronological).
func (r *Root) Snapshot(n int) []Line {
	r.mu.Lock()
	defer r.mu.Unlock()
	size := len(r.ring)
	if r.full {
		if n > size {
			n = size
		}
		out := make([]Line, 0, n)
		for i := size - n; i < size; i++ {
			out = append(out, r.ring[(r.pos+i)%size])
		}
		return out
	}
	if n > r.pos {
		n = r.pos
	}
	out := make([]Line, 0, n)
	for i := r.pos - n; i < r.pos; i++ {
		out = append(out, r.ring[i])
	}
	return out
}

func (r *Root) write(l Level, comp, msg string) {
	if l < r.level {
		return
	}
	line := Line{Time: r.clockFn(), Level: l, Component: comp, Message: msg}
	out := fmt.Sprintf("%s %s [%s] %s\n",
		line.Time.Format("2006-01-02 15:04:05.000"), l.String(), comp, msg)

	// stdout — OUTSIDE the lock: a slow pipe must not slow down loggers
	fmt.Fprint(os.Stdout, out)

	r.mu.Lock()
	r.ring[r.pos] = line
	r.pos++
	if r.pos == len(r.ring) {
		r.pos = 0
		r.full = true
	}
	if r.file != nil {
		fmt.Fprint(r.file, out)
	}
	for ch := range r.subs {
		select {
		case ch <- line:
		default: // slow subscriber — skip
		}
	}
	r.mu.Unlock()
}

// Close closes the log file.
func (r *Root) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}

// Logger — a named component logger.
type Logger struct {
	root *Root
	comp string
}

// Named returns a child logger (component.name).
func (l *Logger) Named(name string) *Logger {
	return &Logger{root: l.root, comp: l.comp + "." + name}
}

func (l *Logger) Debugf(format string, args ...any) {
	l.root.write(LevelDebug, l.comp, fmt.Sprintf(format, args...))
}
func (l *Logger) Infof(format string, args ...any) {
	l.root.write(LevelInfo, l.comp, fmt.Sprintf(format, args...))
}
func (l *Logger) Warnf(format string, args ...any) {
	l.root.write(LevelWarn, l.comp, fmt.Sprintf(format, args...))
}
func (l *Logger) Errorf(format string, args ...any) {
	l.root.write(LevelError, l.comp, fmt.Sprintf(format, args...))
}
