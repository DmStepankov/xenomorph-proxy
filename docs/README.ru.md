# xenomorph-proxy

[English](../README.md) | **Русская версия**

Селективная маршрутизация трафика через набор внешних прокси. **Один
статичный бинарник** на Go, минималистичный веб-интерфейс,
кроссплатформенность (macOS/Linux/Windows), работа локально и на сервере
«в составе сайта».

## Для чего это

- **Поместное проксирование** — только выбранные сайты идут через внешний
  прокси, всё остальное — напрямую.
- **Telegram на заблокированных сетях** — MTProto-прокси плюс Telegram
  WEB-прокси (MTProto внутри настоящего HTTPS-сайта) для устройств, где
  прокси настроить нельзя (телефон).
- **Корпоративные сети** — внешние HTTP-прокси с Bearer- или Kerberos
  (SPNEGO)-авторизацией; токены не хранятся в конфиге (Keychain /
  Credential Manager / env / token-команда).
- **Устойчивость к блокировкам** — VLESS+REALITY с uTLS-отпечатками,
  AmneziaWG (обфусцированный WireGuard) в userspace, WSS-туннель,
  маскирующийся под трафик Cloudflare.

## Возможности

**Входные интерфейсы** (локальный доступ):

| Слушатель | Назначение |
|---|---|
| HTTP proxy | браузер и CLI (`https_proxy=...`) |
| SOCKS5 | Telegram Desktop, браузер, `ALL_PROXY` (remote DNS) |
| MTProto proxy | Telegram-приложения (телефон/десктоп), камуфляж faketls |
| Telegram WEB proxy | MTProto внутри настоящего HTTPS-сайта (Telegram Desktop 7.1+, Android) |

**Выходные плагины** (внешние прокси):

| Плагин | Примечание |
|---|---|
| `direct` | без проксирования |
| `bearer` | HTTP-прокси с Bearer-авторизацией (токен из Keychain / Credential Manager / файла / env) |
| `kerberos` | HTTP-прокси с Kerberos SPNEGO (нужен `kinit`/доменная сессия) |
| `vless` | клиент VLESS + REALITY (uTLS-отпечатки, без flow — совместим с MTProto), настраиваемая фрагментация ClientHello |
| `amneziawg` | AmneziaWG (обфусцированный WireGuard) **в userspace** — tun-интерфейсов не создаёт, совместим с Tailscale |
| `wss` | туннель WebSocket-over-TLS (дружит с Cloudflare: ALPN http/1.1, IPv4) |
| `hopper` | ротация фронтов по расписанию HMAC с **приоритетными уровнями**: быстрый основной, устойчивые запасные при деградации, автоматический возврат по пробе |

**Маршрутизация**:

- список сайтов (домены, суффиксное совпадение) → выбранный выход;
- IP-диапазоны DC Telegram (CIDR-правило, авто-скачивание с
  `core.telegram.org/resources/cidr.txt`) → выбранный выход — Telegram-клиенты
  ходят в DC по IP, доменными правилами их не поймать;
- всё остальное — в default-выход;
- **hot reload**: правки файлов списков применяются на ходу, без перезапуска.

**Управление**: встроенная веб-страница — индикатор состояния, таблицы
слушателей/плагинов, живые логи (SSE), редактор списков, PAC-генератор.

**Эксплуатация**: режим валидации конфига, ротация логов по размеру
(gzip-архивы), юниты systemd/launchd в комплекте, иконка в системной панели
на macOS.

## Сборка

Требуется Go 1.26+.

```bash
go build -o xenomorph-proxy ./cmd/hub      # текущая платформа
./scripts/build.sh                         # кросс-сборка → dist/
```

## Быстрый старт (локально)

```bash
mkdir -p ~/.xenomorph-proxy && cd ~/.xenomorph-proxy
cp <repo>/configs/config.example.yaml config.yaml
cp <repo>/configs/sites.example.txt sites.txt
# минимальный конфиг: уберите лишних слушателей/плагины, оставьте direct
~/bin/xenomorph-proxy -c config.yaml
```

Открыть админку: `http://127.0.0.1:31780`.

Использование:

- **браузер**: PAC `http://127.0.0.1:31780/pac?host=127.0.0.1&port=31782&type=socks5`
  или вручную SOCKS5/HTTP на `127.0.0.1:31782`/`:31781`;
- **CLI**: `export ALL_PROXY=socks5://127.0.0.1:31782`;
- **Telegram Desktop**: SOCKS5 `127.0.0.1:31782` или MTProto-прокси с
  секретом из `xenomorph-proxy -gen-mtsecret`.

## Telegram

- **MTProto proxy** (приложение → Настройки → Данные → Прокси): секрет —
  `xenomorph-proxy -gen-mtsecret`, ссылка показывается в админке.
- **WEB proxy** (Telegram Desktop 7.1+/Android → тип прокси WEB): нужен
  домен с A-записью на сервер и TLS; секрет — `xenomorph-proxy -gen-websecret`;
  ссылка `https://t.me/webproxy?...` — в админке.
- **IP-правила**: Telegram-клиенты соединяются с DC по IP, поэтому
  telegram-трафик маршрутизируется CIDR-правилом (список
  `core.telegram.org/resources/cidr.txt` качается автоматически).

## Развёртывание на сервере (Linux, «в составе сайта»)

```bash
scp dist/xenomorph-proxy-linux-amd64 server:/usr/local/bin/xenomorph-proxy
# /etc/xenomorph-proxy/config.yaml — на базе configs/config.example.yaml
# tgweb: tls.mode: acme (порт 80/443 открыты) или mode: external (nginx/caddy)
cp deploy/xenomorph-proxy.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now xenomorph-proxy
```

Телефон в той же сети: MTProto proxy (IP сервера) — или WEB proxy (домен).

## Конфигурация

Полный пример с комментариями: [`configs/config.example.yaml`](../configs/config.example.yaml).
Локальный `config.yaml` в git не коммитится (`.gitignore`).

Важно:

- `router.rules[].output` — какой внешний прокси использует каждое правило;
- `router.default` — куда идёт трафик вне списков;
- hot reload работает для файлов правил; изменения остального конфига
  требуют перезапуска;
- админ-слушатель не стартует не на loopback без токена (≥16 символов) —
  защита от открытого прокси; `allow_private: false` по умолчанию запрещает
  пивот-цели (loopback, RFC1918, tailnet-CGNAT).

## Диагностика

```bash
xenomorph-proxy -c config.yaml -check      # валидация конфига
xenomorph-proxy -v                         # версия
curl -s http://127.0.0.1:31780/api/status | python3 -m json.tool
curl -N http://127.0.0.1:31780/api/logs   # поток логов (SSE)
```

## Сравнение с аналогами

| | xenomorph-proxy | sing-box / xray | outline |
|---|---|---|---|
| HTTP + SOCKS5 + MTProto + TG WEB в одном бинарнике | ✔ | частично | — |
| Telegram WEB proxy (там, где прокси настроить нельзя) | ✔ | ✖ | ✖ |
| AmneziaWG в userspace (без tun, совместим с Tailscale) | ✔ | ✖ | ✖ |
| Токены upstream вне конфига (Keychain/Credential Manager) | ✔ | ✖ | ✖ |
| Ротация фронтов с деградацией по приоритетам (hopper) | ✔ | ✖ | ✖ |
| Встроенная админка + редактор правил + PAC | ✔ | ✖ | ✔ |

## Документация

- [Обзор архитектуры](ARCHITECTURE.ru.md)
- [Справочник конфигурации](../configs/config.example.yaml)
- [Spec-driven development](../openspec/) — проект разрабатывается
  спека-first с ИИ-агентами: фича начинается с предложения
  (`openspec/changes/`), принятое поведение попадает в
  [спеки](../specs/) — см. архив изменений.

## Лицензия

[MIT](../LICENSE). Тексты лицензий зависимостей:
[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md).
