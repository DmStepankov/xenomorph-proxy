package listeners

import (
	"github.com/9seconds/mtg/v2/mtglib"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// Exported listener factories (used by the hub).

func NewHTTP(cfg config.ListenerConfig, r *router.Router, root *logx.Root) Listener {
	return newHTTP(cfg, r, root.Named("http"))
}

func NewSocks5(cfg config.ListenerConfig, r *router.Router, root *logx.Root) Listener {
	return newSocks5(cfg, r, root.Named("socks5"))
}

func NewMTProto(cfg config.ListenerConfig, r *router.Router, root *logx.Root) (Listener, error) {
	return newMTProto(cfg, r, root)
}

func NewTGWeb(cfg config.ListenerConfig, root *logx.Root, mtgRef func() Listener) (Listener, error) {
	return newTGWeb(cfg, root, mtgRef)
}

func NewWSTun(cfg config.ListenerConfig, r *router.Router, root *logx.Root) Listener {
	return newWSTun(cfg, r, root.Named("wstun"))
}

// GenMTSecret generates the MTProto ee-secret (faketls) for the camouflage domain.
func GenMTSecret(hostname string) string {
	return mtglib.GenerateSecret(hostname).Hex()
}

// ServeConnNet hands a raw connection to mtglib (used by the tgweb relay).
func ServeConnNet(m Listener, conn netConn) {
	if mp, ok := m.(*mtprotoListener); ok {
		mp.proxy.ServeConn(wrapEssentials(conn))
	}
}

// TgLink returns the tg:// link for the client.
func TgLink(m Listener, host string) string {
	if mp, ok := m.(*mtprotoListener); ok {
		return mp.tgLink(host)
	}
	return ""
}
