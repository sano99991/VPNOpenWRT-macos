# VPNOpenWRT для macOS

Две сборки в формате DMG (UDZO/APFS, с ярлыком `/Applications` внутри образа):

| Файл | Архитектура | Размер | SHA-256 |
|---|---|---|---|
| `dist/VPNOpenWRT-1.0.0-macos-arm64.dmg` | Apple Silicon (arm64) | 57 264 266 байт | `494189b9a0de0dfbecc2a3202788bad1b74293028ba13092f99ea68dcfe3c355` |
| `dist/VPNOpenWRT-1.0.0-macos-x86_64.dmg` | Intel (x86_64) | 60 720 032 байт | `699634370021dfeeb51305c6d85e02ebbf9d3cf0558bf5330c782a405338a23b` |

Windows-сборка (`bin/VPNOpenWRT.exe`, `dist/VPNOpenWRT-1.0.0-setup.exe`) и Android TV не изменяются.

## Что перенесено

- **Ядро и UI** — тот же C++20 / Qt 6.8.3 код (`src/core/`, `src/app/`) с условной сборкой `Q_OS_MAC`; приложение собирается как `.app`-бандл (`Contents/MacOS/VPNOpenWRT` + `Contents/MacOS/core/sing-box`).
- **Секреты** — macOS Keychain (`Security.framework`, generic password `VPNOpenWRT secrets`), `secrets.bin` хранит только ссылку-маркер; секреты не лежат в файлах приложения в открытом виде.
- **Один экземпляр** — `flock` на lock-файле в пользовательском runtime-каталоге + локальный Unix-сокет для показа существующего окна (`src/core/platform/macos/singleinstance_macos.cpp`).
- **Автозапуск** — пользовательский LaunchAgent `~/Library/LaunchAgents/com.vpnopenwrt.VPNOpenWRT.plist` (`launchctl load/unload`).
- **Идентификация подписок** — `QSysInfo::machineUniqueId()` + имя хоста + `$USER`; Happ-заголовки с `X-Device-Os: macOS` и `User-Agent: Happ/4.5.3/macOS/2610130940609`.
- **Иконка и самодиагностика** — `packaging/macos/VPNOpenWRT.icns` (собирается из `packaging/sfx/app.ico` через `tools/make_icns.py`), `Info.plist`, отчёт через `getrusage`/`getifaddrs`.

## Права администратора и запуск

Перезапуск приложения от имени администратора на macOS **полностью убран**: `relaunchElevated()` — no-op, кнопки «Запустить от имени администратора» нет, автозапуск маршрутизации при старте программы отключён, а при ошибке ядра `routingEnabled` сбрасывается.

При нажатии «Включить маршрутизацию» права запрашиваются **только для ядра `sing-box`** (`src/app/coreprocess.cpp`):
- если доступен `sudo -n` (например, на CI-раннере), ядро запускается через него;
- иначе `osascript -e 'do shell script "..." with administrator privileges'` запрашивает пароль macOS, но не перезапускает GUI.

Окно приложение, его язык, `state.json` и Keychain пользователя остаются теми же, поэтому все уже добавленные подключения и ключи доступа сохраняются. Внутри привилегированного запуска работает watcher: он завершает ядро по user-writable stop-файлу при выключении маршрутизации или при завершении GUI (повторный запрос пароля при остановке не нужен). Отмена запроса пароля показывает понятное сообщение и не оставляет маршрутизацию включённой.

## Отличия от Windows

- Создание `utun`-интерфейса требует прав администратора macOS (запрашиваются для ядра при включении маршрутизации).
- Имя TUN-интерфейса в конфиге sing-box не задаётся принудительно (`vpnopenwrt` — имя только для Windows): macOS требует `utunN`, поэтому sing-box выбирает свободный `utun` сам.
- Нет служб Windows (LocalSystem, WFP fail-closed), HKCU Run и задачи Планировщика; в Настройках скрыта кнопка «При включении компьютера».
- Приложение подписано **ad-hoc** (`codesign --force --deep --sign -`), без сертификата Apple Developer и нотаризации: при первом запуске скачанного DMG Gatekeeper может потребовать подтвердить открытие через «Параметры» → «Открыть несмотря на…» или `xattr -dr com.apple.quarantine /Applications/VPNOpenWRT.app`.

## Проверка на macOS-раннере

`tools/test_macos.sh` (14 проверок, `FAILURES: 0` на arm64 и x86_64) подтвердил:
- данные хранятся в `/Users/runner/Library/Application Support/VPNOpenWRT/VPNOpenWRT`, а не в `/var/root`;
- Keychain сохраняет и возвращает ключ доступа к VPN;
- второй экземпляр приложения отклоняется без открытия нового окна;
- привилегированное ядро стартует, отвечает на Clash API и корректно останавливается без остаточных root-процессов;
- при запуске GUI с заранее выставленным русским языком и привязанным ключом исходный PID остаётся живым (перезапуска нет), язык `ru` и ключ сохраняются, работает один экземпляр.

Реальные VPN-подключения и маршрутизация трафика через живой сервер на macOS-стенде не проверялись.

## Сборка

На macOS с Xcode CLT и Qt 6.8.3 (`qmake`, `macdeployqt` в `PATH` или через `QT_BIN`):

```bash
bash tools/build_macos.sh
bash tools/test_macos.sh   # опционально
```

Скрипт скачивает `sing-box 1.14.12-darwin-arm64` (или `darwin-amd64` на Intel), запускает `qmake` + `make`, копирует ядро в бандл, выполняет `macdeployqt` и ad-hoc `codesign`, затем собирает DMG через `hdiutil create -format UDZO`.

Тот же сценарий автоматически выполняется в GitHub Actions (`.github/workflows/build-macos.yml`) на `macos-15` (arm64) и `macos-15-intel` (x86_64); сборка на Windows для macOS невозможна без macOS-хоста.
