# Changelog

Формат — Keep a Changelog; версия = major.minor.build, build = число
коммитов (`git rev-list --count HEAD`).

## Unreleased

### Changed
- **i18n**: все пользовательские строки (ошибки валидации конфига, логи,
  меню/статусы трея, страница админки, bridge-страница tgweb) переведены
  на английский — единый язык публичного репо. Поведение, конфиги, API —
  без изменений; операторские grep-шаблоны по старым русским строкам
  («конфигурация корректна» → «configuration valid») требуют обновления.

## 0.0.5 — 2026-12-13

### Fixed
- **tray**: «Открыть UI» при бинде 0.0.0.0 ведёт на 127.0.0.1 вместо
  неконнектящегося 0.0.0.0.

## 0.0.4 — 2026-12-13

### Fixed
- **tray**: иконка семафора на Windows — PNG оборачивается в ICO-контейнер
  (LoadImageW понимает только ICO; раньше — пустая ячейка в трее и ошибки
  «unable to set icon» каждые 5 секунд).

### Added
- **admin**: tg://-ссылки MTProto-прокси кликабельны (якорь открывает
  Telegram-клиент) + кнопка копирования в буфер.
- **hub**: баннер версии — первым сообщением лога («xenomorph-proxy v.X
  стартует, конфиг: …»).
- **listeners**: TgLink при бинде 0.0.0.0/loopback рекламирует реальный
  адрес интерфейса с маршрутом наружу.
- **spec**: новая capability `tray` (иконка-семафор, меню, headless).

## 0.0.1 — 2026-12-13

### Added
- Initial public release: селективная маршрутизация в одном бинарнике —
  входы HTTP/SOCKS5/MTProto/Telegram-WEB, выходы direct/bearer/kerberos/
  vless+Reality/amneziawg(userspace)/wss/hopper с приоритетными уровнями
  фронтов; веб-админка; hot reload; spec-driven development (openspec).
