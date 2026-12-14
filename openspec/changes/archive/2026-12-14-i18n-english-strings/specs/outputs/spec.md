# outputs — delta: язык строк

## ADDED Requirements

### Requirement: Английский язык ошибок и логов плагинов

Сообщения об ошибках и логах выходных плагинов SHALL быть на английском;
причины ротации hopper — `front level degradation` / `back to top level` /
`slot`.

#### Scenario: Чтение причин ротации

- **WHEN** хоппер меняет фронт
- **THEN** причина в логе — на английском из трёх канонических форм
