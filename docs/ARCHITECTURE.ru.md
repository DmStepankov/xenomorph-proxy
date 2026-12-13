# Архитектура proxy hub

**Русская версия** | [English](ARCHITECTURE.md)

Единый бинарник, который:

- принимает локальный трафик через несколько **входных интерфейсов**;
- по **правилам селективной маршрутизации** (домены + IP/CIDR) направляет
  каждое соединение в один из **выходных плагинов** (внешних прокси);
- обновляет списки сайтов на ходу (hot reload, без перезапуска);
- даёт минималистичный веб-интерфейс: индикаторы состояния, централизованные
  логи, редактирование списков, генерация PAC.

Работает на macOS/Windows/Linux — локально (личная машина) и на сервере
(Linux, «в составе сайта»: Telegram WEB proxy для телефона).

```
                       ┌────────────────────────────────────────────┐
 telegram (Android) ───┤ mtproto (:31783)  ──┐                      │
 Telegram Desktop WEB ─┤ tgweb (:31880) ─────┤                      │
 браузер/CLI ──────────┤ http (:31781)       │  ROUTER              │──┐
 браузер/CLI ──────────┤ socks5 (:31782)     │  ┌──────────────┐    │  │
                       │                     │  │ домены        │    │  ▼
 админка ──────────────┤ admin (:31780)      │  │ CIDR (telegram)│   │ выходные плагины
                       └─────────────────────┘  └──────────────┘    │  ├─ direct
                                                                │    │  ├─ bearer     (HTTP-прокси с Bearer)
                                                                │    │  ├─ kerberos   (SPNEGO через curl)
                                                                │    │  ├─ vless      (+Reality)
                                                                └────┤  └─ amneziawg  (userspace, без tun)
                                                                     └──> интернет
```

## Входные интерфейсы

| Тип | Назначение | Особенности |
|---|---|---|
| `http` | HTTP-прокси (CONNECT + абсолютный URI) | обычный браузерный прокси |
| `socks5` | SOCKS5 (RFC 1928), опц. авторизация | домены передаются на выход как есть (**remote DNS** — локальный DNS не участвует) |
| `mtproto` | MTProto proxy для Telegram (библиотека mtglib) | ee-секрет (faketls); DC-трафик маршрутизируется правилами по IP |
| `tgweb` | Telegram WEB proxy (Desktop 7.1+/Android) | MTProto внутри настоящего HTTPS/WSS-сайта; нужен домен + TLS; релей в `mtproto`-слушатель |

### Telegram WEB proxy — почему отдельный слушатель

Telegram добавил тип прокси `WEB`: клиент открывает **настоящий сайт в
WebView** (обычный браузерный TLS — цензору нечего фингерпринтить), а
MTProxy-трафик мультиплексируется внутри WebSocket-носителя. Протокол
(`PROTOCOL.md` проекта telegramdesktop/tproxy-server, v1):

- `bridge = base64url(HMAC-SHA256(key=секрет, "tdesktop-web-proxy-bridge-v1\n" + host))`
- `GET /?bridge=<capability>` → одноразовая bridge-страница (CSP по спеке)
- `POST /api/v1/session` (Bearer bootstrap, тело = HELLO) → WELCOME + session token
- `WSS /api/v1/ws` (`Sec-WebSocket-Protocol: tproxy-v1.<token>`) → кадры
  `type:u8 | stream:u24 | len:u32` (OPEN/DATA/CLOSE/WINDOW/PING/PONG/HELLO/WELCOME/BYE)
- релей разводит логические потоки в mtproto-слушатель (`ServeConn`)

TLS — три режима (`tls.mode`): `external` (nginx/caddy снаружи), `acme`
(встроенный Let's Encrypt, нужен :80), `cert` (свои PEM-файлы). Переключается
в конфиге без смены кода.

## Выходные плагины

Общий интерфейс: `DialContext(ctx, network, host:port)`. Домены передаются
удалённой стороне на резолв (кроме amneziawg — резолвит через туннель,
DNS-сервер из конфига, чтобы не зависеть от «отравленного» локального DNS).

| Плагин | Что делает |
|---|---|
| `direct` | прямое соединение |
| `bearer` | CONNECT к HTTP-прокси + `Proxy-Authorization: Bearer <token>`. Токен из `token_command`/`token_env`/`token_file` (в конфиге НЕ хранится). Кэш 60с, при 407 — обновление и ретрай |
| `kerberos` | SPNEGO: токен добывается `curl --proxy-negotiate` (парсинг verbose-вывода регэкспом), затем сырой CONNECT с `Proxy-Authorization: Negotiate`. На challenge — повтор той же попытки. Нужен `kinit`/доменная сессия |
| `vless` | VLESS-фрейминг + REALITY-рукопожатие (uTLS-отпечаток, authKey = HKDF-SHA256(X25519), AES-GCM в session_id). **flow не реализован** — сознательно: vision-flow несовместим с MTProto |
| `amneziawg` | AmneziaWG (обфусцированный WireGuard) через amneziawg-go/v3 **в userspace** (gVisor netstack). Системных tun-интерфейсов и маршрутов НЕ создаёт — совместимо с tailscale |

## Роутер

- Правила: `type: domain` (суффиксное совпадение: правило ловит домен и все его поддомены) и
  `type: cidr` (для Telegram-клиентов — они ходят в DC **по IP**, доменные
  правила их не ловят).
- Каждому правилу назначен свой output; непопавшее — `router.default`.
- **Hot reload**: файлы правил опрашиваются раз в `poll_interval`, таблица
  заменяется атомарно (`atomic.Pointer`). Также: кнопка в админке
  (`POST /api/reload`) и сохранение через `POST /api/rules/save`.
- Telegram CIDR скачивается с `core.telegram.org/resources/cidr.txt`
  (`auto_fetch: true`) и обновляется ежедневно.

## Админка

Одна страница, встроенная в бинарник (строковая константа в
`internal/hub/web.go`), без зависимостей:

- индикатор: все слушатели подняты? (зелёный/красный);
- таблицы слушателей и выходных плагинов (здоров, дозвоны, ошибки);
- правила маршрутизации и редактор файлов списков (сохранение = hot reload);
- живые логи через SSE (+кольцевой буфер 4096 записей при открытии);
- tg-ссылки (`tg://proxy…`, `https://t.me/webproxy…`) и генерация PAC
  (домены массивом + CIDR через `dnsResolve/isInNet`).

Авторизация: `admin.token` (Bearer или `?token=`). Токен проверяется ВСЕГДА,
в том числе с 127.0.0.1 (за реверс-прокси на той же машине все запросы
приходят с loopback — исключение обнулило бы защиту); сравнение constant-time.
Не-loopback `admin.listen` без токена (≥16 символов) — хаб не стартует;
пустой токен допустим только при loopback-listen.

## Безопасность

- Токены/ключи НЕ хранятся в конфиге-файле репозитория: bearer — через
  Keychain/Credential Manager (`token_command`), mtproto/tgweb секреты — в
  локальном `config.yaml` (в `.gitignore`).
- Authorization-заголовки никогда не логируются; токен в логах — только
  sha256-отпечаток.
- `allow_private: false` (по умолчанию) запрещает целям в приватных сетях —
  защита от пивота, когда hub слушает `0.0.0.0` на сервере (важно: 100.64/10 —
  CGNAT-диапазон, из которого выдаются Tailscale-адреса, — заблокирован
  наравне с остальными).

## Уроки, учтённые в архитектуре (из практики эксплуатации)

1. **Не совмещать tun-стеки** — AWG-плагин работает в userspace netstack,
   маршруты не трогает.
2. **vision-flow ≠ MTProto** — vless-плагин без flow, для Telegram годится.
3. **DNS 1.1.1.1 отравлен локальным провайдером** — remote DNS для socks5,
   туннельный DNS для amneziawg.
4. **Reality minClientVer** — клиент шлёт версию 1.0.1 в session_id (сервер
   пользователя имеет minClientVer="1.0.0").
