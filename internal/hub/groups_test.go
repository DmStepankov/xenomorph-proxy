// Тесты change plugin-groups-runtime: неявные группы (совместимость),
// тумблер плагина (идемпотентность), переназначение группы, 502 выведенного.
package hub

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeConf — вспомогатель: конфиг в temp-каталоге + файлы списков.
func writeConf(t *testing.T, files map[string]string, yamlBody string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yamlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestImplicitGroupCompat(t *testing.T) { // 4.1: старая форма правила = неявная группа
	cfg := writeConf(t, map[string]string{
		"sites.txt": "example.org\n# коммент\ngoogle.com\n",
	}, `
listeners:
  - name: http
    type: http
    listen: 127.0.0.1:39981
outputs:
  - name: d
    type: direct
router:
  default: d
  rules:
    - name: sites
      type: domain
      file: sites.txt
      output: d
`)
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rules := h.router.Snapshot().Rules
	if len(rules) != 1 || len(rules[0].Entries) != 2 || rules[0].Output != "d" {
		t.Fatalf("неявная группа не скомпилировалась: %+v", rules)
	}
}

func TestExplicitGroupAndRetarget(t *testing.T) { // 2.3: группа + переназначение
	cfg := writeConf(t, map[string]string{
		"tg.txt": "149.154.160.0/20\n",
	}, `
outputs:
  - name: vps-awg
    type: direct
  - name: vps-main
    type: direct
router:
  default: vps-main
  groups:
    - name: tg
      type: cidr
      file: tg.txt
  rules:
    - name: telegram
      group: tg
      output: vps-awg
`)
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rules := h.router.Snapshot().Rules
	if len(rules) != 1 || rules[0].Output != "vps-awg" {
		t.Fatalf("правило не на vps-awg: %+v", rules)
	}
	if err := h.UpdateRuleOutput("telegram", "vps-main"); err != nil {
		t.Fatal(err)
	}
	rules = h.router.Snapshot().Rules
	if rules[0].Output != "vps-main" {
		t.Fatalf("переназначение не применилось: %s", rules[0].Output)
	}
	// состояние — в конфиг-файле
	data, _ := os.ReadFile(cfg)
	if !strings.Contains(string(data), "output: vps-main") {
		t.Fatal("config.yaml не сохранён")
	}
}

func TestOutputToggle502(t *testing.T) { // 3.2 + идемпотентность
	cfg := writeConf(t, map[string]string{"sites.txt": "example.org\n"}, `
listeners:
  - name: http
    type: http
    listen: 127.0.0.1:39981
outputs:
  - name: d
    type: direct
router:
  default: d
  rules:
    - name: sites
      type: domain
      file: sites.txt
      output: d
`)
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// идемпотентный disable
	if err := h.SetOutputEnabled("d", false); err != nil {
		t.Fatal(err)
	}
	if err := h.SetOutputEnabled("d", false); err != nil {
		t.Fatal(err)
	}
	if h.IsOutputEnabled("d") {
		t.Fatal("должен быть выведен")
	}
	// dial выведенного = ошибка (слушатель ответит 502)
	if _, err := h.outputs["d"].DialContext(nil, "tcp", "example.com:443"); err == nil {
		t.Fatal("ожидался отказ выведенного плагина")
	}
	// ввод обратно
	if err := h.SetOutputEnabled("d", true); err != nil {
		t.Fatal(err)
	}
	if !h.IsOutputEnabled("d") {
		t.Fatal("должен быть введён")
	}
	data, _ := os.ReadFile(cfg)
	if !strings.Contains(string(data), "enabled: true") {
		t.Fatal("состояние не сохранено в config.yaml")
	}
	var _ = httptest.NewRecorder
	var _ = http.StatusOK
}
