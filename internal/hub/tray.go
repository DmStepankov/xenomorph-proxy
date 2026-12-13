// tray — семафор в системной панели (NSStatusItem в шапке мака, трей у
// часов в Windows, AppIndicator в Linux). Часть самого хаба: состояние
// берётся из процесса, без опроса по HTTP. На headless-серверах (Linux
// без графической сессии) семафор отключается автоматически.
package hub

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"fyne.io/systray"
)

// RunTray поднимает семафор (блокирует поток до выхода). Вызывать на
// главном потоке (macOS требует main thread для NSStatusItem).
func (h *Hub) RunTray(ctx context.Context, cancel context.CancelFunc) {
	if !traySupported() {
		h.root.Named("tray").Infof("графическая сессия не обнаружена — семафор в трее отключён")
		<-ctx.Done()
		return
	}
	go func() {
		<-ctx.Done()
		systray.Quit()
	}()
	systray.Run(func() { h.trayOnReady(ctx, cancel) }, nil)
}

func traySupported() bool {
	switch runtime.GOOS {
	case "darwin", "windows":
		return true
	case "linux":
		return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
	return false
}

func (h *Hub) trayOnReady(ctx context.Context, cancel context.CancelFunc) {
	// в шапке — только огонёк (иконка), без текстового тайтла
	systray.SetTitle("") // сброс возможного тайтла: ячейка айтема — только иконка
	systray.SetTooltip("xenomorph-proxy")
	h.traySetIcon(h.trayIcon())

	h.trayMux.Lock()
	h.trayPlugins = make(map[string]*systray.MenuItem)
	h.trayMux.Unlock()
	mVersion := systray.AddMenuItem(fmt.Sprintf("xenomorph-proxy v.%s", version), "версия")
	mVersion.Disable()
	mStatus := systray.AddMenuItem("", "")
	mStatus.Disable()
	systray.AddSeparator()

	// тумблеры плагинов (создаются по конфигу старта; клик = вкл/выкл)
	h.trayMux.Lock()
	for name := range h.outputs {
		it := systray.AddMenuItem("⚙ "+name, "тумблер плагина «"+name+"»")
		h.trayPlugins[name] = it
	}
	h.trayMux.Unlock()
	systray.AddSeparator()

	mUI := systray.AddMenuItem("Открыть UI", "веб-админка")
	mLog := systray.AddMenuItem("Логи", "живые логи в веб-админке")
	mLogFile := systray.AddMenuItem("Файл лога", "открыть каталог с логом")
	systray.AddSeparator()
	mRestart := systray.AddMenuItem("Перезапустить сервис", "graceful выход, супервизор поднимет")
	mQuit := systray.AddMenuItem("Выход", "остановить хаб")

	openUI := func() {
		url := adminUIURL(h.cfg.Admin.Listen, h.cfg.Admin.Token)
		switch runtime.GOOS {
		case "darwin":
			_ = exec.Command("open", url).Start()
		case "windows":
			_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		default:
			_ = exec.Command("xdg-open", url).Start()
		}
	}
	go func() {
		for range mUI.ClickedCh {
			openUI()
		}
	}()
	go func() {
		for range mLog.ClickedCh {
			openUI()
		}
	}()
	go func() {
		for range mLogFile.ClickedCh {
			revealLogFile(h.cfg.Log.File)
		}
	}()
	go func() {
		for range mRestart.ClickedCh {
			systray.Quit()
			h.RestartService()
		}
	}()
	go func() {
		for range mQuit.ClickedCh {
			h.root.Named("tray").Infof("выход по запросу из трея")
			cancel()
			systray.Quit()
		}
	}()
	for name, it := range h.trayPlugins {
		name, it := name, it
		go func() {
			for range it.ClickedCh {
				if err := h.SetOutputEnabled(name, !h.IsOutputEnabled(name)); err != nil {
					h.root.Named("tray").Errorf("тумблер %s: %v", name, err)
				}
				h.trayRefresh(mStatus)
			}
		}()
	}

	h.trayRefresh(mStatus)
	tick := time.NewTicker(5 * time.Second)
	go func() {
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				h.trayRefresh(mStatus)
			case <-ctx.Done():
				return
			}
		}
	}()
}

// trayRefresh обновляет иконку и строку статуса (+ пометки плагинов).
func (h *Hub) trayRefresh(mStatus *systray.MenuItem) {
	down := 0
	for _, l := range h.listeners {
		if !l.Healthy() {
			down++
		}
	}
	if gaps := h.TelegramGaps(); down == 0 && len(gaps) > 0 {
		mStatus.SetTitle(fmt.Sprintf("🟡 телеграм-список неполон: %s", strings.Join(gaps, ", ")))
		h.traySetIcon(h.trayIconColor(color.RGBA{210, 153, 34, 255}))
		systray.SetTooltip("xenomorph-proxy: заявленные TG-подсети не покрыты CIDR-списком")
	} else if down > 0 {
		mStatus.SetTitle(fmt.Sprintf("🔴 слушателей down: %d", down))
		h.traySetIcon(h.trayIconColor(color.RGBA{248, 81, 73, 255}))
		systray.SetTooltip(fmt.Sprintf("xenomorph-proxy: слушателей down: %d", down))
	} else {
		mStatus.SetTitle("🟢 все слушатели подняты")
		h.traySetIcon(h.trayIconColor(color.RGBA{63, 185, 80, 255}))
		systray.SetTooltip("xenomorph-proxy: все слушатели подняты")
	}
	// пометки плагинов тумблерами
	for name := range h.outputs {
		state := "включен"
		if !h.IsOutputEnabled(name) {
			state = "ВЫВЕДЕН"
		}
		if h.trayMux.Lock(); h.trayPlugins != nil {
			if it, ok := h.trayPlugins[name]; ok {
				it.SetTitle("⚙ " + name + " — " + state)
			}
		}
		h.trayMux.Unlock()
	}
}

// revealLogFile открывает каталог с логом в файловом менеджере.
func revealLogFile(path string) {
	if path == "" {
		return
	}
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", "-R", path).Start()
	case "windows":
		_ = exec.Command("explorer", "/select,", path).Start()
	default:
		_ = exec.Command("xdg-open", path).Start()
	}
}

// adminUIURL — адрес админки для браузера на ЭТОЙ машине: бинд 0.0.0.0/::
// не коннектится, локальному браузеру всегда подходит loopback.
func adminUIURL(listen, token string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		host, port = listen, "31780"
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return fmt.Sprintf("http://%s/?token=%s", net.JoinHostPort(host, port), token)
}

// traySetIcon ставит иконку семафора. На Windows systray скармливает байты
// LoadImageW (LR_LOADFROMFILE), а тот понимает только ICO — PNG оборачиваем
// в ICO-контейнер (PNG-запись допустима на Vista+).
func (h *Hub) traySetIcon(png []byte) {
	if runtime.GOOS == "windows" {
		png = pngAsICO(png)
	}
	systray.SetIcon(png)
}

// pngAsICO упаковывает один PNG в ICO-контейнер (ICONDIR + ICONDIRENTRY +
// PNG-данные). Запись PNG в ICO официально поддержана начиная с Vista.
func pngAsICO(png []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint16(0)) // reserved
	binary.Write(&b, binary.LittleEndian, uint16(1)) // type: icon
	binary.Write(&b, binary.LittleEndian, uint16(1)) // count
	// ICONDIRENTRY: канвас 32×32 (0 означал бы 256)
	b.WriteByte(32)                                   // width
	b.WriteByte(32)                                   // height
	b.WriteByte(0)                                    // палитра
	b.WriteByte(0)                                    // reserved
	binary.Write(&b, binary.LittleEndian, uint16(1))  // planes
	binary.Write(&b, binary.LittleEndian, uint16(32)) // bpp
	binary.Write(&b, binary.LittleEndian, uint32(len(png)))
	binary.Write(&b, binary.LittleEndian, uint32(22)) // смещение данных
	b.Write(png)
	return b.Bytes()
}

// trayIconColor рисует круг-семафор 32×32 в PNG (без файлов-ассетов).
func (h *Hub) trayIcon() []byte {
	down := 0
	for _, l := range h.listeners {
		if !l.Healthy() {
			down++
		}
	}
	if down > 0 {
		return h.trayIconColor(color.RGBA{248, 81, 73, 255})
	}
	return h.trayIconColor(color.RGBA{63, 185, 80, 255})
}

func (h *Hub) trayIconColor(c color.RGBA) []byte {
	// Круг занимает ВЕСЬ канвас (диаметр = сторона) — иначе прозрачные поля
	// канваса становятся пустым местом в ячейке NSStatusItem. Канвас 32 =
	// ретина 2x для ячейки 16pt, которую библиотека задаёт жёстко.
	const s = 32
	img := image.NewRGBA(image.Rect(0, 0, s, s))
	center := float64(s) / 2
	radius := center - 0.5 // впритык, пол-пикселя на сглаживание краёв
	for x := 0; x < s; x++ {
		for y := 0; y < s; y++ {
			dx, dy := float64(x)+0.5-center, float64(y)+0.5-center
			if dx*dx+dy*dy <= radius*radius {
				img.Set(x, y, c)
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}
