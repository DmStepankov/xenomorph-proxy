// tray — the semaphore in the system tray (NSStatusItem in the macOS menu
// bar, a tray icon next to the clock in Windows, AppIndicator in Linux).
// Part of the hub itself: the state is taken from the process, with no HTTP
// polling. On headless servers (Linux without a graphical session) the
// tray semaphore disables itself automatically.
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

// RunTray brings up the tray semaphore (blocks the thread until exit).
// Call on the main thread (macOS requires the main thread for NSStatusItem).
func (h *Hub) RunTray(ctx context.Context, cancel context.CancelFunc) {
	if !traySupported() {
		h.root.Named("tray").Infof("no graphical session detected — tray semaphore disabled")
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
	// menu bar shows only the light (icon), no text title
	systray.SetTitle("") // reset a possible title: the item's cell is icon-only
	systray.SetTooltip("xenomorph-proxy")
	h.traySetIcon(h.trayIcon())

	h.trayMux.Lock()
	h.trayPlugins = make(map[string]*systray.MenuItem)
	h.trayMux.Unlock()
	mVersion := systray.AddMenuItem(fmt.Sprintf("xenomorph-proxy v.%s", version), "version")
	mVersion.Disable()
	mStatus := systray.AddMenuItem("", "")
	mStatus.Disable()
	systray.AddSeparator()

	// plugin toggles (created from the startup config; click = on/off)
	h.trayMux.Lock()
	for name := range h.outputs {
		it := systray.AddMenuItem("⚙ "+name, "plugin toggle \""+name+"\"")
		h.trayPlugins[name] = it
	}
	h.trayMux.Unlock()
	systray.AddSeparator()

	mUI := systray.AddMenuItem("Open UI", "web admin panel")
	mLog := systray.AddMenuItem("Logs", "live logs in the web admin panel")
	mLogFile := systray.AddMenuItem("Log file", "open the log directory")
	systray.AddSeparator()
	mRestart := systray.AddMenuItem("Restart service", "graceful exit, the supervisor will restart it")
	mQuit := systray.AddMenuItem("Quit", "stop the hub")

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
			h.root.Named("tray").Infof("quit requested from the tray")
			cancel()
			systray.Quit()
		}
	}()
	for name, it := range h.trayPlugins {
		name, it := name, it
		go func() {
			for range it.ClickedCh {
				if err := h.SetOutputEnabled(name, !h.IsOutputEnabled(name)); err != nil {
					h.root.Named("tray").Errorf("toggle %s: %v", name, err)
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

// trayRefresh updates the icon and the status line (+ plugin markers).
func (h *Hub) trayRefresh(mStatus *systray.MenuItem) {
	down := 0
	for _, l := range h.listeners {
		if !l.Healthy() {
			down++
		}
	}
	if gaps := h.TelegramGaps(); down == 0 && len(gaps) > 0 {
		mStatus.SetTitle(fmt.Sprintf("🟡 telegram list incomplete: %s", strings.Join(gaps, ", ")))
		h.traySetIcon(h.trayIconColor(color.RGBA{210, 153, 34, 255}))
		systray.SetTooltip("xenomorph-proxy: declared TG subnets are not covered by the CIDR list")
	} else if down > 0 {
		mStatus.SetTitle(fmt.Sprintf("🔴 listeners down: %d", down))
		h.traySetIcon(h.trayIconColor(color.RGBA{248, 81, 73, 255}))
		systray.SetTooltip(fmt.Sprintf("xenomorph-proxy: listeners down: %d", down))
	} else {
		mStatus.SetTitle("🟢 all listeners up")
		h.traySetIcon(h.trayIconColor(color.RGBA{63, 185, 80, 255}))
		systray.SetTooltip("xenomorph-proxy: all listeners up")
	}
	// plugin markers via toggles
	for name := range h.outputs {
		state := "enabled"
		if !h.IsOutputEnabled(name) {
			state = "DISABLED"
		}
		if h.trayMux.Lock(); h.trayPlugins != nil {
			if it, ok := h.trayPlugins[name]; ok {
				it.SetTitle("⚙ " + name + " — " + state)
			}
		}
		h.trayMux.Unlock()
	}
}

// revealLogFile opens the log directory in the file manager.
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

// adminUIURL — the admin UI address for a browser on THIS machine: a
// 0.0.0.0/:: bind is not connectable; the loopback always works for the
// local browser.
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

// traySetIcon sets the semaphore icon. On Windows systray feeds the bytes to
// LoadImageW (LR_LOADFROMFILE), which understands only ICO — so the PNG is
// wrapped into an ICO container (PNG entries are supported since Vista+).
func (h *Hub) traySetIcon(png []byte) {
	if runtime.GOOS == "windows" {
		png = pngAsICO(png)
	}
	systray.SetIcon(png)
}

// pngAsICO packs a single PNG into an ICO container (ICONDIR + ICONDIRENTRY +
// PNG data). PNG entries in ICO are officially supported starting with Vista.
func pngAsICO(png []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint16(0)) // reserved
	binary.Write(&b, binary.LittleEndian, uint16(1)) // type: icon
	binary.Write(&b, binary.LittleEndian, uint16(1)) // count
	// ICONDIRENTRY: 32×32 canvas (0 would mean 256)
	b.WriteByte(32)                                   // width
	b.WriteByte(32)                                   // height
	b.WriteByte(0)                                    // palette
	b.WriteByte(0)                                    // reserved
	binary.Write(&b, binary.LittleEndian, uint16(1))  // planes
	binary.Write(&b, binary.LittleEndian, uint16(32)) // bpp
	binary.Write(&b, binary.LittleEndian, uint32(len(png)))
	binary.Write(&b, binary.LittleEndian, uint32(22)) // data offset
	b.Write(png)
	return b.Bytes()
}

// trayIconColor draws a 32×32 semaphore circle into a PNG (no asset files).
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
	// The circle occupies the ENTIRE canvas (diameter = side) — otherwise the
	// transparent margins become dead space in the NSStatusItem cell.
	// Canvas 32 = 2x retina for the 16pt cell the library hardcodes.
	const s = 32
	img := image.NewRGBA(image.Rect(0, 0, s, s))
	center := float64(s) / 2
	radius := center - 0.5 // snug fit, half a pixel for edge antialiasing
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
