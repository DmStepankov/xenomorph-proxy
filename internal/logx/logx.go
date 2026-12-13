// Package logx — централизованное логирование: stdout + опциональный файл +
// кольцевой буфер для веб-интерфейса + потоковая рассылка подписчикам (SSE).
package logx

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Level — уровень важности сообщения.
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

// Line — одна запись лога.
type Line struct {
	Time      time.Time `json:"time"`
	Level     Level     `json:"level"`
	Component string    `json:"component"`
	Message   string    `json:"message"`
}

// Root — корневой логгер. Хранит уровень, кольцевой буфер, файл и подписчиков.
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

// Rotation — параметры ротации файлового лога.
type Rotation struct {
	MaxMB int // размер ротации, МБ
	Keep  int // число хранимых gzip-архивов
}

// New создаёт корневой логгер. level — debug|info|warn|error,
// filePath — опциональный файл (пустая строка — без файла).
// Ротация: файл при достижении MaxMB архивируется (gzip), хранится не
// более Keep архивов (дефолты 10МБ × 5); rotation может не передаваться.
// ВНИМАНИЕ: `tail -f` лог-файла переживает ротацию? НЕТ — файл
// переименовывается, tail надо переподключить.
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

// Named возвращает логгер с именем компонента.
func (r *Root) Named(component string) *Logger {
	return &Logger{root: r, comp: component}
}

// Subscribe возвращает канал живого потока и функцию отписки.
// Доставка неблокирующая: при переполнении канала сообщения пропускаются.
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

// Snapshot возвращает последние n записей из кольцевого буфера (в хронологическом порядке).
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

	// stdout — ВНЕ блокировки: медленный пайп не должен задерживать логирующих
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
		default: // медленный подписчик — пропускаем
		}
	}
	r.mu.Unlock()
}

// Close закрывает лог-файл.
func (r *Root) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}

// Logger — именованный логгер компонента.
type Logger struct {
	root *Root
	comp string
}

// Named возвращает дочерний логгер (компонент.name).
func (l *Logger) Named(name string) *Logger {
	return &Logger{root: l.root, comp: l.comp + "." + name}
}

func (l *Logger) Debugf(format string, args ...any)  { l.root.write(LevelDebug, l.comp, fmt.Sprintf(format, args...)) }
func (l *Logger) Infof(format string, args ...any)   { l.root.write(LevelInfo, l.comp, fmt.Sprintf(format, args...)) }
func (l *Logger) Warnf(format string, args ...any)   { l.root.write(LevelWarn, l.comp, fmt.Sprintf(format, args...)) }
func (l *Logger) Errorf(format string, args ...any)  { l.root.write(LevelError, l.comp, fmt.Sprintf(format, args...)) }
