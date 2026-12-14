package outputs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const awgV31Conf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.50/32, fd00::50/128
DNS = 1.1.1.1
Jc = 5
Jmin = 10
Jmax = 50
S1 = 12
H1 = 1
HeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
RekeyAfterTime = 100-120
RandomTrailers = on
DisableCookies = off
FutureParam = 1
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.1:47491
PersistentKeepalive = 25
`

func TestParseAWGConfV31(t *testing.T) {
	p := filepath.Join(t.TempDir(), "awg0.conf")
	if err := os.WriteFile(p, []byte(awgV31Conf), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseAWGConf(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.addresses) != 2 {
		t.Errorf("addresses = %v, want 2", c.addresses)
	}
	if len(c.unknown) != 1 || c.unknown[0] != "futureparam" {
		t.Errorf("unknown = %v, want [futureparam]", c.unknown)
	}
	u := c.uapi()
	zeroHex := strings.Repeat("0", 64)
	for _, want := range []string{
		"jc=5", "s1=12", "h1=1",
		"header_protection_key=" + zeroHex,
		"rekey_after_time=100-120",
		"random_trailers=true",
		"disable_cookies=false",
		"persistent_keepalive_interval=25",
		"allowed_ip=::/0",
	} {
		if !strings.Contains(u, want+"\n") {
			t.Errorf("uapi without %q:\n%s", want, u)
		}
	}
}
