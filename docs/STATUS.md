# VMVVPN — состояние заготовки (шаг 1)

Это рабочая заготовка на Go (только стандартная библиотека, без внешних модулей): служба Windows,
которая запускает Xray с TUN-входом, обновляет подписку и перезапускает/меняет сервер при сбоях.

## Что есть и проверено (на Linux, без Windows)
- internal/sub — разбор подписок (vless://, base64/plain/JSON). Юнит-тесты проходят.
- internal/xcfg — генератор конфига Xray (TUN, VLESS, xhttp/reality/tls/ws/grpc, маршруты). Тесты проходят.
- internal/settings — settings.json. Тесты проходят.
- internal/guard — надзиратель (проверка туннеля, ротация серверов, сон/смена сети, обновление подписки).
  Тестируются только чистые функции (Pick, ResolveHost, ParamsFrom и т.п.).
- cmd/vmvvpn — команды install, uninstall, status, check, config, run, service, version.
- Кросс-компиляция: GOOS=windows GOARCH=amd64 go build собирается, go vet чист для windows/darwin/linux.

## Что НЕ проверено (нужен Windows 11 x64)
- internal/winsvc: служба через прямые вызовы advapi32 (StartServiceCtrlDispatcherW и др.), установка через sc.exe,
  повышение прав (ShellExecute runas). Ни разу не запускалось на Windows.
- Реальный запуск Xray с TUN, wintun.dll, маршруты, autoSystemWfpBlockLeak.
- Поведение `xray run -test -c` (создаёт ли адаптер), ключ method вместо network в streamSettings,
  допущение, что geoip:private встроен в ядро и не требует geoip.dat.
- Файлов xray.exe, wintun.dll, geoip.dat, geosite.dat в архиве нет: их нужно скачать самому.
  Для TUN на Windows нужен Xray-core v26.4.17 или новее.

## Чего ещё нет
- build.sh, install.cmd/uninstall.cmd, README.
- Трей-приложения с кнопкой вкл/выкл и IPC со службой.
- Разбор конфигов в синтаксисе Shadowrocket (разделы [General], [Rule], [Host] и т.д.).
