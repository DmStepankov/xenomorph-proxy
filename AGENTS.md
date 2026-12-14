# PROJECT KNOWLEDGE BASE

## OVERVIEW

Proxy hub — единый Go-бинарник: селективная маршрутизация через внешние
прокси. Входы: HTTP proxy, SOCKS5, MTProto (Telegram), Telegram WEB proxy.
Выходные плагины: direct, bearer (HTTP-прокси с Bearer), kerberos (SPNEGO),
vless (+Reality), amneziawg (userspace), wss (туннель через CDN), hopper
(ротация фронтов с приоритетами). Веб-админка встроена в бинарник.
Go 1.26; прямые зависимости (go.mod): mtg/v2, amneziawg-go/v3,
gorilla/websocket, utls, x/crypto, yaml.v3. Язык доков/комментариев/пользовательских строк — английский
(русские версии доков — в `*.ru.md`), идентификаторы — английский.

Локальные операционные детали развёртывания (хосты, адреса, токены) — в
`AGENTS.local.md`; он не коммитится (`.gitignore`) и каждому оператору
заводится свой.

## STRUCTURE

```
cmd/hub/            # точка входа: флаги -c/-check/-gen-mtsecret/-gen-websecret/-v
internal/config/    # YAML-конфиг (вся валидация здесь; дефолты применяются при загрузке)
internal/logx/      # логгер: stdout + файл + кольцо 4096 + SSE-подписчики
internal/router/    # правила domain/cidr, атомарная замена таблицы (hot reload)
internal/outputs/   # выходные плагины (все реализуют router.Output)
internal/listeners/ # входные интерфейсы: http, socks5, mtproto, tgweb
internal/hub/       # сборка, жизненный цикл, hot-reload watch, админка (+web.go HTML)
openspec/           # спецификации: specs/<capability>/spec.md; изменения в changes/
configs/            # примеры конфигов (реальные config.yaml в .gitignore)
deploy/             # systemd, launchd, windows.md
docs/               # ARCHITECTURE.md, README.ru.md
tools/wsprobe/      # зонды WSS-туннеля: client (код хаба) + loopback (wstun-релей)
scripts/build.sh    # кросс-сборка → dist/ (единственный скрипт)
```

## COMMANDS

```bash
go build -o xenomorph-proxy ./cmd/hub        # сборка
go vet ./... && go test ./...    # проверки; тесты в config, hub, listeners, outputs, router
./scripts/build.sh               # кросс-сборка darwin/linux/windows → dist/
./xenomorph-proxy -c config.yaml -check      # валидация конфига
./xenomorph-proxy -gen-mtsecret [домен]      # ee-секрет MTProto (faketls); домен — маскировка
./xenomorph-proxy -gen-websecret             # hex 16 байт для Telegram WEB proxy
```

Смоук-тест локально: поднять хаб с direct-плагином, затем
`curl -x http://127.0.0.1:31781 https://example.org/ -o /dev/null -w "%{http_code}"`
и `curl --socks5-hostname 127.0.0.1:31782 ...`. Админка: `/api/status`,
`/api/logs` (SSE), `/api/rules`, `/api/rules/save`, `/api/reload`, `/pac`.

## NON-OBVIOUS BEHAVIOR / GOTCHAS

- **Каждый .go-файл плагина — часть пакета `outputs`**, но бинарник один
  (`cmd/hub`). Ничего не собирается по одному файлу.
- **amneziawg — userspace** (gVisor netstack из amneziawg-go/v3): НЕ создаёт
  tun-интерфейсов и маршрутов — совместим с Tailscale и VPN-слотами
  устройств. Это осознанное решение — не «починить» на kernel/utun.
  DNS для hostname-целей — через туннель (netstack LookupContextHost).
  **DNS НЕ берётся из conf** — параметр `dns` в output ОБЯЗАТЕЛЕН, иначе
  netstack падает: «lookup …: cannot marshal DNS message».
- **AmneziaWG v3.1: параметры должны совпадать с сервером** (кроме
  Jc/Jmin/Jmax). Расхождение (например HeaderProtectionKey только на сервере)
  = молчаливая глухота: сервер дропает инициации без ответа и без ошибок.
  Плагин пробрасывает ВСЕ поля демона (`awgIfaceKeys` в awg.go), неизвестные
  ключи — warning. `Healthy()` и `LastError()` смотрят на last_handshake
  (UAPI get), а не на «устройство поднято». **MTU по умолчанию 1200**
  (1420 давал многократную деградацию throughput в узких туннелях).
- **vless — без flow** (нет XTLS vision). Сознательно: vision-flow ломает
  MTProto (Telegram висит). **VLESS-ответ сервера вычитывается ЛЕНИВО**
  (vlessConn.Read): xray отвечает ver+addons только после первых данных
  клиента — блокирующий read при dial = дедлок (сервер держит
  read-deadline ~10с и рвёт сессию: dial 10с → EOF).
  **ClientHello дробится на куски** (fragmentFirstWrite в reality.go) —
  монолитный CH режется DPI-устройствами и IP-фрагментируется в узких
  туннелях; **параметры дробилки — в конфиге плагина**
  (`fragment.size`/`fragment.delay`, дефолты 256B/15ms).
- **Reality-клиент** — своя реализация (internal/outputs/reality.go): uTLS
  chrome-отпечаток, session_id = версия(1.0.1)+unix-время+shortId, AES-GCM от
  HKDF-SHA256(x25519). На настоящий сертификат цели (MITM/редирект) — разрыв
  с ошибкой (не spider-режим). Версия 1.0.1 подобрана под Xray
  (minClientVer="1.0.0" — иначе новые Xray требуют клиента новее).
- **wss-tunnel (плагин `type: wss` + слушатель `type: wstun`)**: фронт через
  CDN (Cloudflare). Токен в пути upgrade (constant-time), первый кадр =
  адрес цели (ATYP-кодер vless, зеркальный декодер в wstun), ping 25с/
  таймаут 90с, лимит кадра 1MiB, ≤256 туннелей. **Нюансы CDN: порт маппится
  порт-в-порт**; **ALPN = http/1.1 жёстко** (uTLS-фингерпринты тянут h2 и
  ломают upgrade); **камуфляж = сам CDN — uTLS для wss не нужен**;
  **IPv4 форсирован** (v6-путь к CDN флапает: первая связь ок, следующие
  виснут). **wsNetConn.Read обязан дочитывать WS-сообщение целиком** (буфер
  rbuf): gorilla выбрасывает недочитанный остаток при следующем NextReader →
  потеря байт посреди релея и «tls: error decoding message»; симптоматика
  флапает (зависит от нарезки TCP-сегментов). Pre-dial в DialContext не
  нужен (двойной хендшейк + утечка сокета до GC).
- **Hopper с уровнями фронтов**: fronts = FrontConfig {OutputConfig inline;
  priority} — расписание вращает уровень с минимальным приоритетом среди
  живых; нижние = деградационная лестница; проба возвращает наверх.
  Причины смены в логе: «деградация уровня» / «возврат на верхний уровень» /
  «слот». **Проба мелким GET'ом не показательна для здоровья фронта** —
  объёмная проверка: `tools/wsprobe` (README с методикой локализации).
- **kerberos-плагин** добывает SPNEGO-токен парсингом `/usr/bin/curl -v`
  stderr регэкспом — хрупко, зависит от формата curl. Нужен живой kinit.
  Больше нуля соединений — не кэширует токен (каждый dial — новый curl).
- **bearer-плагин** кэширует токен на 60с; при 407 — один ретрай с
  принудительным обновлением. Токен в логах — только sha256-префикс.
- **Telegram-клиенты ходят в DC по IP** — доменные правила их не ловят;
  поэтому есть CIDR-правило с `auto_fetch` (URL — конфиг
  `telegram_cidr_url`, в примере core.telegram.org/resources/cidr.txt;
  обновление ежедневно).
- **tgweb** (Telegram WEB proxy, протокол v1 tproxy): bridge =
  HMAC-SHA256(secret, "tdesktop-web-proxy-bridge-v1\n"+host); кадры
  `type:u8|stream:u24|len:u32`; релей — в mtproto-слушателе по имени
  (`mtproto: <name>`), через `mtglib.ServeConn` (net.Pipe). Поддержан только
  carrier `websocket`. Лимиты: ≤256 потоков/сессию, ≤128 сессий, кадр
  ≤1 MiB, ≤4096 кадров в WS-сообщении.
- **tgweb flow control** (протокол v1): по 4 MiB кредита на поток в каждом
  направлении. Relay→клиент: pump читает бэкенд только в пределах кредита,
  выданного клиентом через WINDOW; relay→клиент DATA ≤64 KiB. Клиент→relay:
  WINDOW возвращается ТОЛЬКО после записи в бэкенд (net.Pipe блокирует
  Write — это и есть backpressure); превышение окна — abort потока, не
  носителя. Нарушения протокола (OPEN id=0, WINDOW=0, неизвестный тип,
  текстовое WS-сообщение) закрывают носитель. Stream id не переиспользуется
  (надгробия, 4096). Сессия = жизнь её WS-носителя; второй носитель на
  сессию — 404. WS ping каждые 25с, 60с тишины — разрыв. Subprotocol в
  ответе — ТОЧНЫЙ `tproxy-v1.<token>` (статический Upgrader.Subprotocols
  не подходит). CSP-nonce генерируется на КАЖДЫЙ ответ моста.
- **Админка (admin.listen)**: не-loopback без `admin.token` (≥16 символов) —
  хаб НЕ СТАРТУЕТ (config.validateAdmin). Токен проверяется ВСЕГДА, без
  исключения для loopback-источника (за реверс-прокси на той же машине все
  запросы приходят с 127.0.0.1 — исключение обнулило бы защиту). Сравнение —
  constant-time. Пустой токен допустим только при loopback-listen.
- **allow_private: false** (дефолт) запрещает цели в 127/8, 10/8, 172.16/12,
  192.168/16, 169.254/16, 100.64/10, ::1, fe80::/10, fc00::/7 — защита от
  пивота, когда хаб слушает 0.0.0.0 на сервере. Не снимать бездумно.
- **mtglib обязательные опции**: AntiReplayCache, IPBlocklist (nop),
  IPAllowlist (allowAll — содержит все IP!), EventStream, Logger — иначе
  NewProxy вернёт ошибку "… is not defined".
- **logx.Root.write** пишет stdout ВНЕ mu (медленный пайп не должен
  стопорить логирующих); подписчикам — неблокирующая доставка.
- Hot reload перечитывает ТОЛЬКО файлы правил; остальной конфиг — рестарт.
  Watcher — mtime-опрос (poll_interval), без fsnotify.
- **HTTP-режим Telegram Desktop (MTProto-over-HTTP, POST /api :80)**: хаб
  прозрачен (ответ DC байт-в-байт идентичен прямому), но клиент сессию не
  поднимает — квирк клиента, не лечится с нашей стороны. Рабочий вход ТГ —
  MTProto-слушатель.
- auto_fetch (CIDR телеграма): если файла списка нет, старт блокируется
  скачиванием до 30с (таймаут в fetchToFile), затем хаб поднимается с пустым
  правилом и докачивает по дневному тикеру.
- **Ротация логов (lumberjack)**: hub.log при 10МБ архивируется в gzip
  (рядом, hub-*.log.gz), хранится 5 архивов — потолок ~25МБ на диск
  (дефолты; секция `log: rotation: {max_mb, keep}` в конфиге).
  `tail -f` лога НЕ переживает ротацию — файл переименовывается, tail
  переподключать. Кольцо 4096/SSE не зависят от ротации.
- **Рестарт хаба: убивать по порту (`lsof -iTCP:31780 -sTCP:LISTEN`) или
  `killall`, не по фрагменту имени** — старый процесс `./hub` переживает
  `pkill -f xenomorph-proxy`, а новый молча падает на «bind: address already
  in use» (stdout уходит в nohup). Внимание: `pkill -f "a\|b"` в ERE НЕ
  работает (`\|` = литерал) — только `pkill -f "a|b"`.
- **Семафор в системной панели — часть хаба** (internal/hub/tray.go,
  fyne.io/systray): macOS NSStatusItem / Windows-трей / Linux AppIndicator.
  **systray.Run — на главном потоке** (macOS): хаб в горутине (main.go).
  Headless (Linux без DISPLAY/WAYLAND) — семафор отключается сам. Перезапуск
  плагина = BuildOne + подмена в карте + reloadRules (правила держат ссылки
  на плагины — перелинковка обязательна). Перезапуск сервиса = os.Exit(0) —
  супервизор (Restart=always/KeepAlive) поднимает; PUT конфига плагина
  перезаписывает config.yaml БЕЗ комментариев.
- **Версия = major.minor.build**: major/minor — константы в
  `scripts/build.sh` (пока 0.0), build — автоинкремент = число коммитов
  (`git rev-list --count HEAD`); инъекция через `-X
  proxyhub/internal/hub.version`. Локальная сборка без ldflags даёт «dev».
  В трее в шапке только огонёк; версия — первым пунктом меню
  («xenomorph-proxy v.0.0.N», задизейблен).
- **Кросс-сборка с треем**: systray на darwin требует cgo — в build.sh
  `CGO_ENABLED=1` только для darwin-целей; linux/windows — чистый Go
  (CGO off), иначе линкер сыплет «undefined: registerSystray».

## ANTI-PATTERNS (THIS PROJECT)

- **NEVER коммитить** config.yaml, awg-конфиги, секреты, токены (в .gitignore;
  в репо только *.example* и AGENTS.local.md-подобные локальные файлы)
- **NEVER логировать** Authorization/Proxy-Authorization заголовки и секреты
- proxy-ntlm/маршруты через curl-stderr — legacy; kerberos-плагин — порт
  проверенной логики, не «улучшать» без тестового upstream
