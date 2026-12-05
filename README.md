# VMVVPN

VPN-клиент для Windows 11 x64 «в духе Shadowrocket»: системный туннель на Xray-core (TUN + Wintun), подписка VLESS,
правила в синтаксисе Shadowrocket, служба Windows и значок в трее. Всё ставится **одним файлом** `VMVVPN-Setup.exe`.

Родителям достаточно одного действия: вставить две ссылки (подписка и правила) и нажать большую кнопку.

## Как пользоваться (для тех, кто настраивает VPN на чужом компьютере)

1. Дважды щёлкните `VMVVPN-Setup.exe`. Windows предупредит, что файл не подписан (см. ниже): «Подробнее» → «Выполнить в любом случае».
2. Подтвердите **один** запрос UAC. Программа установится в `C:\Program Files\VMVVPN`, появится служба и значок в трее.
3. В окне «Настройки» вставьте ссылку на подписку и (по желанию) ссылку на правила, нажмите «Сохранить».
4. На главном экране нажмите большую кнопку. «Защита включена» значит, что всё работает.

Дальше VPN включается сам при загрузке Windows. Кнопка выключает туннель (пауза), службу она не удаляет.
Значок в трее: серый, жёлтый, зелёный, красный = выключено, подключается, включено, ошибка.
Левый щелчок по значку: маленькое окно с кнопкой. Правый: меню.

## Сборка (на Mac)

```bash
./build.sh            # → dist/VMVVPN-Setup.exe (+ .sha256)
SKIP_TESTS=1 ./build.sh   # то же без тестов
```

Нужны `go` ≥ 1.24, `git`, `jq`, `zip`, `unzip`, `curl` (Homebrew: `brew install go jq`). `build.sh` сам скачивает Xray-core и Wintun,
сверяет SHA256 с `deps.lock`, рисует значки из SVG, собирает ресурсы exe, прогоняет `go vet` и тесты, кросс-компилирует
(`CGO_ENABLED=0 GOOS=windows GOARCH=amd64`) и проверяет результат. Бинарники зависимостей в git не попадают.

**Перенос на Windows**: флешка, облачный диск или `scp dist/VMVVPN-Setup.exe user@pc:`. Сверьте хэш: `certutil -hashfile VMVVPN-Setup.exe SHA256`.
**Проверка**: пошагово в [docs/WINDOWS_TEST_CHECKLIST.md](docs/WINDOWS_TEST_CHECKLIST.md). Программа **не запускалась на Windows**, чек-лист нужен именно для этого.

## Предупреждения

- **SmartScreen**: exe не подписан сертификатом, поэтому Windows покажет «Windows защитила ваш компьютер». Это ожидаемо; «Подробнее» → «Выполнить в любом случае».
  Подпись кодом (сертификат подписи кода) убирает предупреждение, но стоит денег и в проект не входит.
- **Антивирус** может ругаться на `xray.exe`: это инструмент обхода блокировок, и его сигнатуры часто попадают в базы. Программа **не добавляет исключений в Defender** и ничего не скрывает.
  Проверить, что файл тот же, что у разработчиков, можно по хэшам в `deps.lock` (официальные релизы XTLS/Xray-core).
- Не используйте программу там, где такое ПО запрещено.

## Лицензии: проверьте перед публикацией релиза

| Компонент | Лицензия | Замечание |
|---|---|---|
| [Xray-core](https://github.com/XTLS/Xray-core) (`xray.exe`, `geoip.dat`, `geosite.dat`) | MPL-2.0 | Распространяется как есть, текст лицензии ставится рядом (`LICENSE-Xray.txt`). Если вы изменяете файлы Xray, нужно выложить исходники изменений |
| [Wintun](https://www.wintun.net/) (`wintun.dll`, готовая сборка 0.14.1) | «Prebuilt Binaries License» WireGuard LLC | **Условия особые**: распространять можно только вместе с ПО, которое использует DLL через публичный API (здесь это Xray). Нельзя изменять, перепродавать отдельно, использовать имя WireGuard для рекламы. Прочитайте `LICENSE-Wintun.txt` и убедитесь, что вас это устраивает |
| `golang.org/x/{sys,image,net,text}`, `srwiley/oksvg`, `srwiley/rasterx`, `godbus/dbus` | BSD-3-Clause | |
| `jchv/go-webview2`, `Microsoft/go-winio` | MIT | go-webview2 содержит встроенную копию `WebView2Loader.dll` из WebView2 SDK (разрешающая лицензия Microsoft, см. `webviewloader/sdk/LICENSE.txt` в модуле) |
| `jchv/go-winloader` | ISC | |
| `fyne.io/systray` | Apache-2.0 | |
| Список геоданных `geoip.dat`/`geosite.dat` | как у релиза Xray-core | |

Лицензия самого проекта VMVVPN не выбрана: выберите её до публикации в GitHub.

## Команды

```
vmvvpn.exe status                 состояние службы и туннеля (спрашивает службу)
vmvvpn.exe rules check <файл|URL> что применится из конфига Shadowrocket, что пропущено (с номерами строк), блок routing
                                  --all все замечания, --json весь routing, --test проверить настоящим «xray run -test»
vmvvpn.exe check                  проверить файлы, настройки и подписку, не меняя систему
vmvvpn.exe config [--server N]    вывести сгенерированный конфиг Xray
vmvvpn.exe install / uninstall    установка и удаление (обычно: двойной клик по Setup, «Параметры → Приложения»)
vmvvpn.exe ui [--show]            значок в трее и окно; ui --mock: вёрстка в браузере с заглушкой службы
vmvvpn.exe run                    запуск в окне консоли без службы (администратор)
```

Просмотр оформления без Windows: `go run ./cmd/vmvvpn ui --mock`, затем открыть выведенную ссылку.
Параметры страницы: `state=on|off|connecting|retry|error|unconfigured|udpfail`, `theme=dark|light`, `view=settings`.

## Возможности

- Режимы «По правилам / Всё через VPN / Всё напрямую» на главном экране.
- Скорость и трафик за сеанс, ваш IP через VPN, пинг до сервера и пинг каждого сервера в списке.
- Kill Switch, уведомления Windows (потеря связи, восстановление, смена сервера).
- Журнал маршрутов: какие сайты куда пошли (хранится не дольше недели, не более 1500 сайтов), проверка «куда пойдёт этот сайт», диагностика одним файлом.

## Проверка правил

В окне: Настройки → «Проверить сайт». В командной строке:

```
vmvvpn rules test https://example.com/proxy.conf yandex.ru 77.88.55.88 vk.com=87.240.137.164
```

Показывает, пойдёт ли домен или IP через VPN, напрямую или будет заблокирован, номер правила Xray и строку конфига.

## Где что лежит

| Что | Где |
|---|---|
| Программа, `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat` (встроенные) | `C:\Program Files\VMVVPN` (писать может только администратор) |
| Обновлённые `geoip.dat`/`geosite.dat` (скачиваются сами раз в сутки) | `C:\ProgramData\VMVVPN\geo` |
| Настройки (ссылки!), кэши подписки и правил, журналы | `C:\ProgramData\VMVVPN` (доступ только у SYSTEM и администраторов) |
| Журналы | `…\logs\vmvvpn.log` (служба), `xray.log`, `install.log`; ротация, полные ссылки не пишутся |
| Профиль окна, `ui.json` | `%LOCALAPPDATA%\VMVVPN` (личная папка пользователя) |
| Автозапуск значка | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, значение `VMVVPN` |

Пример настроек: `packaging/settings.example.json` (обычно всё задаётся в окне).

## Безопасность

- Окно и значок работают **без прав администратора** (`asInvoker`); права нужны только установщику и службе (LocalSystem).
- Окно ↔ служба: именованный канал `\\.\pipe\VMVVPN` с ACL (SYSTEM, администраторы, интерактивные пользователи; сеть запрещена).
  Страницу окна отдаёт локальный сервер на `127.0.0.1` с одноразовым токеном, проверкой `Host` и `Origin` и заголовком против CSRF.
- Секреты (ссылки) лежат только в `settings.json` в папке с ограниченным доступом; в журнал попадают лишь `https://хост/…`.
- Загрузка подписки и правил: только `http(s)`, лимит размера, таймауты, не более 5 перенаправлений, есть «прямой» путь мимо туннеля.
- Исключения в Defender не добавляются, скрытых действий нет.

Reality links follow the current Xray share-link rules. If `sni` is omitted and the host is a domain name, that host is used as `serverName`. An `fm` parameter is copied into `finalmask` and is not created when the link has none. For Reality, `fp` must be `chrome`, `firefox`, or `safari`; an empty `fp` stays `chrome`.

Ссылки Reality следуют текущим правилам Xray. Если `sni` нет, а хост — домен, в `serverName` попадает этот хост. Параметр `fm` переносится в `finalmask` и не создаётся, если его в ссылке нет. Для Reality `fp` может быть только `chrome`, `firefox` или `safari`; пустой `fp` остаётся `chrome`.

## Устройство и документы

| Документ | О чём |
|---|---|
| [docs/STATUS.md](docs/STATUS.md) | что сделано, что проверено запуском, что нет |
| [docs/SHADOWROCKET_SYNTAX.md](docs/SHADOWROCKET_SYNTAX.md) | поддерживаемое подмножество синтаксиса, источники |
| [docs/UI_DESIGN.md](docs/UI_DESIGN.md) | палитра, размеры, состояния, значки, доступность |
| [docs/DECISIONS.md](docs/DECISIONS.md) | принятые решения |
| [docs/WINDOWS_TEST_CHECKLIST.md](docs/WINDOWS_TEST_CHECKLIST.md) | пошаговая проверка на Windows |

Пакеты: `internal/guard` (надзиратель: Xray, проверка туннеля, ротация, обновления), `internal/rules` (Shadowrocket → Xray),
`internal/xcfg` (конфиг Xray), `internal/sub` (подписки), `internal/api` (управление службой), `internal/ui` (окно, трей),
`internal/installer`, `internal/payload` (встроенные файлы), `internal/winsvc` (служба), `internal/netfetch` (безопасная загрузка).
