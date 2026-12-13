package listeners

import (
	"github.com/9seconds/mtg/v2/mtglib"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// Экспортируемые фабрики слушателей (используются hub'ом).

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

// GenMTSecret — генерация ee-секрета MTProto (faketls) для домена-маскировки.
func GenMTSecret(hostname string) string {
	return mtglib.GenerateSecret(hostname).Hex()
}

// ServeConnNet отдаёт сырой коннект в mtglib (используется tgweb-релеем).
func ServeConnNet(m Listener, conn netConn) {
	if mp, ok := m.(*mtprotoListener); ok {
		mp.proxy.ServeConn(wrapEssentials(conn))
	}
}

// TgLink возвращает tg://-ссылку для клиента.
func TgLink(m Listener, host string) string {
	if mp, ok := m.(*mtprotoListener); ok {
		return mp.tgLink(host)
	}
	return ""
}
