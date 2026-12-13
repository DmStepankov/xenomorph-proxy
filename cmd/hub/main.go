// xenomorph-proxy: селективная маршрутизация через набор внешних прокси.
//
// Входные интерфейсы: HTTP-прокси, SOCKS5, MTProto (Telegram), Telegram WEB proxy.
// Выходные плагины: direct, bearer (HTTP-прокси с Bearer), kerberos (SPNEGO),
// vless (+reality), amneziawg.
//
// Сборка: go build -o hub ./cmd/hub
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"proxyhub/internal/hub"
	"proxyhub/internal/listeners"
)

var (
	configPath = flag.String("c", "config.yaml", "путь к конфигурации")
	checkOnly  = flag.Bool("check", false, "проверить конфигурацию и выйти")
	genWebSec  = flag.Bool("gen-websecret", false, "сгенерировать секрет Telegram WEB proxy (hex 16 байт)")
	genMTSec   = flag.Bool("gen-mtsecret", false, "сгенерировать секрет MTProto proxy")
	showVer    = flag.Bool("v", false, "версия")
)

func main() {
	flag.Parse()

	switch {
	case *showVer:
		fmt.Println("xenomorph-proxy", hub.Version())
		return
	case *genWebSec:
		// секрет Telegram WEB proxy: plain hex 16 байт
		key := make([]byte, 16)
		_, _ = rand.Read(key)
		fmt.Printf("%x\n", key)
		return
	case *genMTSec:
		// ee-секрет MTProto (faketls); домен — первый позиционный аргумент
		domain := "proxy.example.com"
		if flag.Args() != nil && len(flag.Args()) > 0 {
			domain = flag.Args()[0]
		}
		fmt.Println(listeners.GenMTSecret(domain))
		return
	}

	if *checkOnly {
		if _, err := hub.New(*configPath); err != nil {
			fmt.Fprintf(os.Stderr, "ошибка конфигурации: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("конфигурация корректна")
		return
	}

	h, err := hub.New(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "запуск невозможен: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Семафор в системной панели: на главном потоке (требование macOS),
	// хаб — в горутине. На headless-серверах семафор отключается сам.
	if h.TraySupported() {
		runtime.LockOSThread()
		hubErr := make(chan error, 1)
		go func() { hubErr <- h.Run(ctx) }()
		go func() {
			if err := <-hubErr; err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
		}()
		h.RunTray(ctx, stop)
		return
	}

	if err := h.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
