# Windows

## Установка

1. Соберите/скачайте `xenomorph-proxy-windows-amd64.exe`
   (см. `scripts/build.sh`; windows — чистый Go, CGO off).
2. Положите в `C:\xenomorph\`, рядом — `config.yaml` (на основе
   `configs/config.example.yaml`). В конфиге используйте пути с прямыми
   слэшами (`C:/xenomorph/hub.log`) — YAML с обратными слэшами придётся
   экранировать.
3. Пробный запуск в консоли:
   `C:\xenomorph\xenomorph-proxy-windows-amd64.exe -c C:\xenomorph\config.yaml`

## Автозапуск

**⚠️ `sc.exe create` для хаба НЕ работает**: это консольное приложение без
интеграции с SCM (`golang.org/x/sys/windows/svc`) — `sc start` висит (нет
отчёта `SERVICE_RUNNING`), управление службой недоступно. Сам процесс при
этом живёт и слушает, что маскирует проблему.

Два рабочих способа:

**NSSM** (настоящие service-семантики + stdout в журнал):

```powershell
nssm.exe install xenomorph-proxy C:\xenomorph\xenomorph-proxy-windows-amd64.exe -c C:\xenomorph\config.yaml
nssm.exe set xenomorph-proxy AppStdout C:\xenomorph\service.log
nssm.exe set xenomorph-proxy AppStderr C:\xenomorph\service.log
nssm.exe start xenomorph-proxy
```

**Планировщик** (нулевые зависимости, stdout не захватывается — лог пишите
в файл через `log.file` в конфиге):

```powershell
schtasks /Create /TN xenomorph-proxy /TR "C:\xenomorph\xenomorph-proxy-windows-amd64.exe -c C:\xenomorph\config.yaml" /SC ONSTART /RU SYSTEM /F
schtasks /Run /TN xenomorph-proxy
```

Если слушатели/админка на не-loopback адресе — не забудьте правило
файрвола (по возможности с ограничением источника):

```powershell
New-NetFirewallRule -DisplayName xenomorph -Direction Inbound -Protocol TCP -LocalPort 31780-31783 -RemoteAddress 100.64.0.0/10 -Action Allow
```

## Особенности

- **kerberos-плагин**: на Windows curl собран с SSPI — `--proxy-negotiate`
  работает от имени доменного пользователя, kinit не нужен. Проверьте:
  `curl --proxy-negotiate -x http://<upstream> -v https://<target>/ -o NUL`
- **bearer-плагин**: токен из Keychain недоступен; используйте
  `token_command` (PowerShell + Credential Manager / DPAPI) или `token_env`.
- **amneziawg-плагин**: userspace, wintun.dll НЕ нужен (gVisor netstack).
- **tgweb**: тот же, что на Linux; для mode: acme откройте TCP 80/443.
- **Систрей-иконка**: на windows-сборке CGO выключен — трея нет (headless).
