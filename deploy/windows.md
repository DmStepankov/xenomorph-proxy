# Windows

## Установка

1. Скачайте/соберите `proxyhub-windows-amd64.exe` (см. `scripts/build.sh`).
2. Положите, например, в `C:\proxyhub\`, рядом — `config.yaml` (на основе
   `configs/config.example.yaml`).
3. Запуск: `C:\proxyhub\proxyhub-windows-amd64.exe -c C:\proxyhub\config.yaml`

## Автозапуск (службой)

Встроенный механизм Windows (без внешних зависимостей):

```powershell
sc.exe create proxyhub binPath= "C:\proxyhub\proxyhub-windows-amd64.exe -c C:\proxyhub\config.yaml" start= auto
sc.exe start proxyhub
```

Для перезапуска/журнала удобнее NSSM (https://nssm.cc) — он же даёт stdout в журнал.

## Особенности

- **kerberos-плагин**: на Windows curl собран с SSPI — `--proxy-negotiate`
  работает от имени доменного пользователя, kinit не нужен. Проверьте:
  `curl --proxy-negotiate -x http://<upstream> -v https://<target>/ -o NUL`
- **bearer-плагин**: токен из Keychain недоступен; используйте
  `token_command` (PowerShell + Credential Manager / DPAPI) или `token_env`.
- **amneziawg-плагин**: userspace, wintun.dll НЕ нужен (gVisor netstack).
- **tgweb**: тот же, что на Linux; для mode: acme откройте TCP 80/443.
