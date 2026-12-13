# wsprobe — зонды WSS-туннеля

Диагностика wss-фронта транспорт-хоппера (клиент `internal/outputs/wss.go` ↔
Cloudflare ↔ слушатель `internal/listeners/wstun.go`). Два зонда закрывают
разные звенья — деградацию локализуют, сравнивая их вывод:

| Зонд | Откуда | Путь | Что изолирует |
|---|---|---|---|
| `client` | мак (или любой хост с конфигом) | мак → CF → origin | проверяет **код клиента хаба** как есть |
| `loopback` | сервер vps-main | vps-main → origin без CF | исключает мак и CF: чистый **wstun-релей** |
| `loopback` через CF | vps-main | vps-main → CF → vps-main | чистый NL-vantage: **исключает ТСПУ** |

Логика локализации: если `loopback` (без CF) работает, а через CF — нет, вина
в CF-плече; если оба падают одинаково — wstun; если `client` падает, а
`loopback` жив — клиент хаба.

## wsprobe-client

Ходит через `outputs.NewWSS` — тот же код, что и боевой хаб (регресс-тест
`wsNetConn`).

```bash
WSS_URL=$(awk '/url: wss:/{print $2}' ~/.config/xenomorph-proxy/config.yaml | head -1) \
TARGET=duckduckgo.com:443 N=10 go run ./tools/wsprobe/client
```

- `WSS_URL` — wss://хост:порт/<токен> (обязательно; токен не печатать)
- `TARGET` — host:port (по умолчанию `www.cloudflare.com:443`)
- `N` — попыток (по умолчанию 10)

Коды исходов: `DIAL-FAIL` (не поднялся туннель), `TUNNEL-UP-BUT-HS-FAIL`
(туннель есть, TLS-до-цели не прошёл — данные умирают в середине),
`HS-OK-BUT-NO-DATA` (рукопожатие ок, ответ не пришёл), `OK`.

## wsprobe-loopback

Коннект к origin-порту wstun напрямую (self-signed серт → InsecureSkipVerify),
кадр-адрес, TLS до цели. `loggingConn` печатает каждый обмен по проводу с
таймстампами — видно, на каком WS-сообщении встаёт поток.

Сборка и запуск на vps-main (токен из `/home/proxy/xenomorph/wss.token`):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/loopprobe ./tools/wsprobe/loopback
scp /tmp/loopprobe proxy@100.64.0.10:/home/proxy/loopprobe
ssh proxy@100.64.0.10 -- \
  'export TOKEN=$(tr -d "[:space:]" < /home/proxy/xenomorph/wss.token); \
   TARGET=duckduckgo.com:443 /home/proxy/loopprobe'
```

- `TOKEN` — секрет wstun (обязательно; проверить экспорт перед запуском —
  14.12 зонд молча шёл с пустым токеном и ловил 403 «неверный токен»)
- `TARGET` — host:port (по умолчанию `www.cloudflare.com:443`)
- `ORIGIN` — адрес wstun (по умолчанию `127.0.0.1:2096`)
- `SOCKS` — socks5 для диала до ORIGIN (напр. `127.0.0.1:40000` у wireproxy);
  пусто = прямой
- `PATHQ` — путь запроса (по умолчанию `/`); тест объёма: TARGET=`
  speed.cloudflare.com:443`, PATHQ=`/__down?bytes=2000000` — зонд печатает
  суммарный объём ответа
- `SNI` — ServerName для TLS к wstun (по умолчанию `t1.example.com`)
- `N` — попыток (по умолчанию 3)

Вариант «через CF с чистого vantage» — тот же бинарник с vps-main, но
`ORIGIN` не используется: WSS_URL не поддержан здесь (loopback-зонд всегда
ходит на ORIGIN); для CF-прогона с vps-main используйте `client` (переменная
`WSS_URL=wss://t1.example.com:2096/<токен>` — валидация серта пройдёт,
CF отдаёт LE-серт).

## История: деградация wss 13.12.2026

Туннели устанавливались (CONNECT 200, на vps-main «туннель к … (через direct)»),
но данные в 50%→100% туннелей умирали в середине TLS-полёта, часть — с битыми
байтами (`tls: error decoding message`). Найдено и исправлено ДВА независимых
слоя:

**Слой 1 (баг клиента, исправлен в 0.0.54):** `wsNetConn.Read` делал один
`r.Read` на WS-сообщение; недочитанный остаток gorilla выбрасывает при
следующем `NextReader` → потеря байт посреди потока. Симптоматика флапала,
потому что зависела от нарезки TCP-сегментов. Фикс: дочитывать сообщение в
буфер (`rbuf`). Проверка фикса: `client`-зонд 10/10 там, где раньше 0/10
даже с чистого NL-vantage (loopback vps-main без CF).

**Слой 2 (ТСПУ, внешний, не лечится кодом):** WS-данные на SNI
`t1.example.com` режутся после ~2–4 КБ (рукопожатие и первые байты
проходят, сколь-либо объёмная передача — умирает). Замер 13.12, ~15:00:
прямой curl на `speed.cloudflare.com` (белый SNI) — 10 МБ на 13.7 МБ/с, тот
же объём через туннель хаба (SNI=t1) — получено 2784 Б и смерть; при этом
vps-main→CF→vps-main (NL, вне ТСПУ) — полный полёт без ограничений. Значит, душит
ТСПУ по SNI/поведению на RU-выходе, а не CF и не wstun. Малые ответы
(~300 Б, `/cdn-cgi/trace`) проходят и в этой фазе — **проба мелким GET'ом
не показательна для здоровья фронта**; для проверки объёма цельтесь в
`speed.cloudflare.com` и смотрите `size_download`.

Следствие для проб: «trace 200» ≠ фронт здоров. Рабочая проба —
`TARGET=speed.cloudflare.com` + запрос на мегабайт.

**Проверка «ДЦ-гипотезы» 13.12 (≈16:30):** WARP как вход не взлетел —
WireGuard-хендшейк к `engage.cloudflareclient.com:2408` (v4-эндпоинт
162.159.192.1) уходит без ответа: WARP-протокол с этой сети задушен ТСПУ
целиком (в отличие от AWG-обфускации — vps-awg жив). Сама гипотеза
подтверждена с другой стороны: vps-main→CF→vps-main (NL) гоняет полные полёты.
Вывод: entry-прокси на крупном ДЦ-хостере с «белым» SNI на первом хопе —
правильное направление, но IP-класс и SNI-белизну мерить зондами до закупки.

