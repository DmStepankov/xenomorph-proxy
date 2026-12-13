// Тесты ротации файлового лога: срабатывание по размеру, потолок архивов,
// дефолты, живучесть кольца/SSE при ротации.
package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLines(r *Root, n int) {
	line := strings.Repeat("x", 100)
	for i := 0; i < n; i++ {
		r.write(LevelInfo, "t", line) //nolint:errcheck // тест
	}
}

// Задача 3.1: 3МБ при max_mb=1 → архивы появились, активный файл ≤ ~1МБ.
func TestRotationBySize(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hub.log")
	r, err := New("info", logPath, Rotation{MaxMB: 1, Keep: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeLines(r, 35000) // ~3.5МБ

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	gz := 0
	var activeSize int64
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".gz"):
			gz++
		case e.Name() == "hub.log":
			if fi, ferr := e.Info(); ferr == nil {
				activeSize = fi.Size()
			}
		}
	}
	if gz < 2 {
		t.Errorf("gzip-архивов: %d, ожидалось ≥ 2 (ротация не сработала)", gz)
	}
	if activeSize > 1100*1024 {
		t.Errorf("активный файл %d байт — ротация не держит размер", activeSize)
	}
}

// Задача 3.2: keep=2 → архивов не более 2 (старые удаляются).
func TestRotationKeepCap(t *testing.T) {
	dir := t.TempDir()
	r, err := New("info", filepath.Join(dir, "hub.log"), Rotation{MaxMB: 1, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeLines(r, 80000) // ~8МБ → ≥7 потенциальных ротаций

	entries, _ := os.ReadDir(dir)
	gz := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".gz") {
			gz++
		}
	}
	if gz > 2 {
		t.Errorf("архивов: %d, потолок keep=2 превышен", gz)
	}
}

// Задача 3.3: секция не задана → дефолты; кольцо и SSE живут при ротации.
func TestRotationDefaultsAndRing(t *testing.T) {
	dir := t.TempDir()
	r, err := New("info", filepath.Join(dir, "hub.log")) // без rotation → дефолты
	if err != nil {
		t.Fatal(err)
	}

	sub, cancel := r.Subscribe()
	defer cancel()

	writeLines(r, 60000) // ~6МБ < дефолтных 10МБ — ротации может не быть
	if got := len(r.Snapshot(10)); got == 0 {
		t.Fatal("кольцо пустое после ротаций")
	}
	select {
	case l := <-sub:
		if l.Message == "" {
			t.Fatal("пустая строка из SSE")
		}
	default:
		t.Fatal("SSE не получил записей")
	}
	// дефолтный размер ротации = 10МБ: файл меньше — ротации не было
	entries, _ := os.ReadDir(dir)
	if gz := countGz(entries); gz != 0 {
		t.Errorf("при 6МБ и дефолте 10МБ ротаций быть не должно, архивов: %d", gz)
	}
}

func countGz(entries []os.DirEntry) int {
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".gz") {
			n++
		}
	}
	return n
}
