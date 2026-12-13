# Listeners Specification

## Purpose

Входные интерфейсы, через которые локальные клиенты (браузер, CLI, Telegram)
отдают трафик хабу. Четыре типа: `http`, `socks5`, `mtproto`, `tgweb`
(последний вынесен в отдельную спецификацию `tg-web-proxy`).

## Requirements

### Requirement: HTTP-прокси

Слушатель `type: http` SHALL поддерживать CONNECT и запросы в форме
absolute-URI (обычный браузерный прокси для `http_proxy`/`https_proxy`).

Plain-HTTP запросы (не CONNECT) SHALL пересылаться цели в origin-form
(«POST /api») при работе через прозрачные плагины (direct/vless/amneziawg —
они доводят байты до самой цели); absolute-form сохраняется только для
плагинов-HTTP-прокси (bearer/kerberos). Нарушение даёт 414 от целей
(симптом: вечное «connecting…» у Telegram Desktop в HTTP-режиме).

#### Scenario: CLI работает через хаб

- **WHEN** клиент выполняет `curl -x http://127.0.0.1:31781 https://example.org/`
- **THEN** соединение проходит через хаб и маршрутизируется по правилам

#### Scenario: Telegram в HTTP-режиме через прозрачный плагин

- **WHEN** Telegram шлёт `POST http://149.154.167.41:80/api` через хаб с vless-выходом
- **THEN** цель получает origin-form и отвечает валидно (не 414)

### Requirement: SOCKS5 с remote DNS

Слушатель `type: socks5` SHALL реализовывать SOCKS5 (RFC 1928) с опциональной
авторизацией. Домены SHALL передаваться наружу как есть (remote DNS): локальный
DNS-резолв клиента не участвует.

#### Scenario: Домен резолвится на выходе

- **WHEN** клиент через SOCKS5 запрашивает `example.org`, не резолвя его локально
- **THEN** имя хоста передаётся выходному плагину, и резолв происходит на удалённой стороне

### Requirement: MTProto-прокси

Слушатель `type: mtproto` SHALL поднимать MTProto-прокси на библиотеке mtglib
с ee-секретом (faketls). При создании прокси SHALL быть задан полный набор
обязательных опций mtglib: AntiReplayCache, IPBlocklist (nop), IPAllowlist
(allowAll), EventStream, Logger — иначе конструктор возвращает ошибку
`… is not defined`.

#### Scenario: Генерация секрета

- **WHEN** пользователь запускает `./hub -gen-mtsecret <домен-маскировка>`
- **THEN** выводится ee-секрет для конфига и Telegram-ссылки

#### Scenario: MTProto-трафик маршрутизируется по IP

- **WHEN** приложение Telegram работает через MTProto-слушатель
- **THEN** исходящие соединения к DC маршрутизируются CIDR-правилами (см. router)

### Requirement: Реклама MTProto-адреса при неспецифичном бинде

При бинде MTProto-слушателя на неспецифичный (0.0.0.0, ::) или loopback
(127.0.0.1, localhost) адрес tg://-ссылка SHALL рекламировать реальный адрес
интерфейса с маршрутом наружу (определяется UDP-связкой без отправки пакета),
а не нули/loopback. При явном host-переопределении из админки — оно.

#### Scenario: Хаб слушает все интерфейсы

- **WHEN** слушатель забинден на 0.0.0.0:31783
- **THEN** tg://-ссылка содержит адрес интерфейса с маршрутом наружу (LAN/tailnet)

#### Scenario: Явное переопределение сильнее

- **WHEN** админка передаёт host явно
- **THEN** ссылка использует его, не обращаясь к автоопределению
