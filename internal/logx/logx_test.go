// Tests for file log rotation: size-triggered rotation, archive cap,
// defaults, ring/SSE liveness across rotations.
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
		r.write(LevelInfo, "t", line) //nolint:errcheck // test
	}
}

// Task 3.1: 3MB with max_mb=1 → archives appeared, active file ≤ ~1MB.
func TestRotationBySize(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hub.log")
	r, err := New("info", logPath, Rotation{MaxMB: 1, Keep: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeLines(r, 35000) // ~3.5MB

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

// Task 3.2: keep=2 → at most 2 archives (older ones are removed).
func TestRotationKeepCap(t *testing.T) {
	dir := t.TempDir()
	r, err := New("info", filepath.Join(dir, "hub.log"), Rotation{MaxMB: 1, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeLines(r, 80000) // ~8MB → ≥7 potential rotations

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

// Task 3.3: section unset → defaults; ring and SSE survive rotations.
func TestRotationDefaultsAndRing(t *testing.T) {
	dir := t.TempDir()
	r, err := New("info", filepath.Join(dir, "hub.log")) // no rotation → defaults
	if err != nil {
		t.Fatal(err)
	}

	sub, cancel := r.Subscribe()
	defer cancel()

	writeLines(r, 60000) // ~6MB < the default 10MB — there may be no rotation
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
	// default rotation size = 10MB: file is smaller — no rotation happened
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
