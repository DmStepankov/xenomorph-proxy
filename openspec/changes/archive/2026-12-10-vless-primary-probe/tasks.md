# Tasks

## 1. Код

- [ ] 1.1 Планировщик проб: goroutine (sync.Once старт при первом dial), тик 60с, условие «sticky ≠ primary и fallbacks непусты», проба = dialServer(primary → primary), успех → lastGood=primary.

## 2. Тесты

- [ ] 2.1 Юнит-тест: sticky=fallback, первичный ожил → probePrimary() → lastGood=primary.
- [ ] 2.2 Юнит-тест: первичный мёртв → проба не меняет sticky.

## 3. Развёртка

- [ ] 3.1 Сборка 0.0.N + деплой на оба мака; смок фейловера (перестановка server/fallback).
- [ ] 3.2 Синхронизация specs/outputs + AGENTS.md (endpoint-политика: возврат первичного — автоматический).
