// traySetIcon/pngAsICO: on Windows SetIcon hands the bytes to LoadImageW,
// which understands only ICO. We verify the container structure (ICONDIR +
// ICONDIRENTRY + PNG data) that the tray draws at runtime.
package hub

import (
	"encoding/binary"
	"image/color"
	"testing"
)

func TestPngAsICO(t *testing.T) {
	png := (&Hub{}).trayIconColor(color.RGBA{63, 185, 80, 255})
	ico := pngAsICO(png)

	if len(ico) != 22+len(png) {
		t.Fatalf("размер ICO = %d, ожидался %d (22 + PNG)", len(ico), 22+len(png))
	}
	if reserved := binary.LittleEndian.Uint16(ico[0:2]); reserved != 0 {
		t.Errorf("reserved = %d, ожидался 0", reserved)
	}
	if typ := binary.LittleEndian.Uint16(ico[2:4]); typ != 1 {
		t.Errorf("type = %d, ожидался 1 (icon)", typ)
	}
	if count := binary.LittleEndian.Uint16(ico[4:6]); count != 1 {
		t.Errorf("count = %d, ожидался 1", count)
	}
	w, h := ico[6], ico[7]
	if w != 32 || h != 32 {
		t.Errorf("размер записи %dx%d, ожидался 32x32", w, h)
	}
	if planes := binary.LittleEndian.Uint16(ico[10:12]); planes != 1 {
		t.Errorf("planes = %d, ожидался 1", planes)
	}
	if bpp := binary.LittleEndian.Uint16(ico[12:14]); bpp != 32 {
		t.Errorf("bpp = %d, ожидался 32", bpp)
	}
	if size := binary.LittleEndian.Uint32(ico[14:18]); size != uint32(len(png)) {
		t.Errorf("bytesInRes = %d, ожидался %d", size, len(png))
	}
	if off := binary.LittleEndian.Uint32(ico[18:22]); off != 22 {
		t.Errorf("offset = %d, ожидался 22", off)
	}
	// PNG signature in the data entry
	sig := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	for i, b := range sig {
		if ico[22+i] != b {
			t.Fatalf("в записи данных нет PNG-подписи (байт %d)", i)
		}
	}
}

func TestAdminUIURL(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:31780":   "http://127.0.0.1:31780/?token=t",
		"127.0.0.1:31780": "http://127.0.0.1:31780/?token=t",
		"192.168.1.5:9":   "http://192.168.1.5:9/?token=t",
		":31780":          "http://127.0.0.1:31780/?token=t",
		"[::]:31780":      "http://127.0.0.1:31780/?token=t",
	}
	for listen, want := range cases {
		if got := adminUIURL(listen, "t"); got != want {
			t.Errorf("adminUIURL(%q) = %q, ожидалось %q", listen, got, want)
		}
	}
}
