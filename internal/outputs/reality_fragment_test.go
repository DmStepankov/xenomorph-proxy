// Тесты дробления ClientHello: дефолты из пустой секции fragment,
// кастомные size/delay, сегментация и паузы на записе-обёртке.
package outputs

import (
	"io"
	"net"
	"testing"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

func newTestVlessWithFragment(t *testing.T, frag config.FragmentConfig) *vlessOutput {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	log := root.Named("out.t")
	cfg := config.OutputConfig{
		Name: "t", Type: "vless", Server: "192.0.2.1:443",
		UUID: "00000000-0000-0000-0000-000000000001", ServerName: "x",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ShortID: "ab",
		Fragment: frag,
	}
	v, err := newVless(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Task 3.1: секция fragment не задана — дефолты 256B/15ms (прежнее поведение).
func TestFragmentDefaults(t *testing.T) {
	v := newTestVlessWithFragment(t, config.FragmentConfig{})
	if v.rc.FragmentSize != defaultFragmentSize {
		t.Errorf("FragmentSize = %d, хочу дефолт %d", v.rc.FragmentSize, defaultFragmentSize)
	}
	if v.rc.FragmentDelay != defaultFragmentDelay {
		t.Errorf("FragmentDelay = %v, хочу дефолт %v", v.rc.FragmentDelay, defaultFragmentDelay)
	}
	// Явный ноль/минус тоже даёт дефолт (нормализация).
	v0 := newTestVlessWithFragment(t, config.FragmentConfig{Size: 0, Delay: -1 * time.Second})
	if v0.rc.FragmentSize != defaultFragmentSize || v0.rc.FragmentDelay != defaultFragmentDelay {
		t.Errorf("нормализация нулей: size=%d delay=%v, хочу %d/%v",
			v0.rc.FragmentSize, v0.rc.FragmentDelay, defaultFragmentSize, defaultFragmentDelay)
	}
}

// Task 3.2: кастомные size/delay доезжают до realityConfig.
func TestFragmentCustom(t *testing.T) {
	v := newTestVlessWithFragment(t, config.FragmentConfig{Size: 100, Delay: time.Millisecond})
	if v.rc.FragmentSize != 100 || v.rc.FragmentDelay != time.Millisecond {
		t.Errorf("кастомные параметры потеряны: size=%d delay=%v", v.rc.FragmentSize, v.rc.FragmentDelay)
	}
}

// countingConn — сетка-обёртка над net.Pipe, считающая записи и копящая время.
type countingConn struct {
	net.Conn
	writes int
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes++
	return c.Conn.Write(p)
}

// Task 3.2: CH дробится по кастомным size/delay — число сегментов и пауз
// проверяются на записе-обёртке (дробление только первой записи).
func TestFragmentFirstWriteSegments(t *testing.T) {
	pipeR, pipeW := net.Pipe()
	go io.Copy(io.Discard, pipeR) // дренируем, чтобы Write не блокировался
	defer pipeW.Close()

	under := &countingConn{Conn: pipeW}
	fw := &fragmentFirstWrite{Conn: under, size: 100, delay: 10 * time.Millisecond}

	payload := make([]byte, 350) // 4 куска: 100+100+100+50 → 3 паузы
	start := time.Now()
	if n, err := fw.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; хочу %d, nil", n, err, len(payload))
	}
	elapsed := time.Since(start)

	if under.writes != 4 {
		t.Errorf("под-записей = %d, хочу 4 (350B куском по 100)", under.writes)
	}
	if min := 3 * 10 * time.Millisecond; elapsed < min {
		t.Errorf("elapsed = %v, хочу ≥ %v (3 паузы по 10ms)", elapsed, min)
	}

	// Последующие записи дробятся НЕ должны (splitDone).
	before := under.writes
	if _, err := fw.Write(make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	if under.writes != before+1 {
		t.Errorf("второй recording дробиться не должен: +%d записей", under.writes-before)
	}
}

// Task 3.1: поведение при дефолтах — куски по 256B и паузы 15ms (как раньше).
func TestFragmentFirstWriteDefaultBehavior(t *testing.T) {
	pipeR, pipeW := net.Pipe()
	go io.Copy(io.Discard, pipeR)
	defer pipeW.Close()

	under := &countingConn{Conn: pipeW}
	fw := &fragmentFirstWrite{Conn: under, size: defaultFragmentSize, delay: defaultFragmentDelay}

	payload := make([]byte, 600) // 3 куска: 256+256+88 → 2 паузы
	start := time.Now()
	if n, err := fw.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; хочу %d, nil", n, err, len(payload))
	}

	if under.writes != 3 {
		t.Errorf("под-записей = %d, хочу 3 (600B куском по 256)", under.writes)
	}
	if min := 2 * defaultFragmentDelay; time.Since(start) < min {
		t.Errorf("паузы не соблюдаются: elapsed < %v", min)
	}
}
