# VMVVPN

Версия сборки записывается как ДДММГГЧЧММ по московскому времени (например, `2011261822` — 20.11.2026 18:22) и совпадает с названием релиза.

The build stamp is `DDMMYYHHmm` in Moscow time (for example, `2011261822` is 20 November 2026, 18:22) and matches the release name. Windows `FileVersion` and `ProductVersion` are four 16-bit fields from that same stamp: day, month, year, and `HHmm`. One field cannot hold all ten digits. The in-app label stays the full stamp.

Числовые `FileVersion` и `ProductVersion` в Windows — четыре 16-битных поля из той же метки: день, месяц, год и `ЧЧММ`. Одно поле не вмещает все десять цифр. Подпись в программе остаётся полной меткой.

## Что нового в этой сборке

If a Reality link omits `sni` and the host is a domain name, that host is used as `serverName`. An explicit `sni` is left unchanged. A host that is already an IP keeps the documented Client Hello without SNI. An `fm` parameter is passed through to `finalmask` and is not invented when absent. For Reality, a non-empty `fp` other than `chrome`, `firefox`, or `safari` is rejected; an empty `fp` stays `chrome`.

Если в ссылке Reality нет `sni`, а хост — домен, в `serverName` попадает этот хост. Явный `sni` не меняется. Если хост уже IP, остаётся задокументированный Client Hello без SNI. Параметр `fm` переносится в `finalmask` и не придумывается, если его нет. Для Reality непустой `fp`, кроме `chrome`, `firefox` и `safari`, отклоняется; пустой `fp` остаётся `chrome`.

VPN-клиент для Windows 11 x64: служба + значок в трее + окно. Один установочный файл `VMVVPN-Setup.exe`.

## Что внутри
- Системный VPN через Xray (TUN, Wintun), VLESS: raw, XHTTP (auto / packet-up / stream-up / stream-one), reality/tls, flow vision, UDP через XUDP.
- Подписка (base64, текст, JSON 3x-ui) и правила в синтаксисе Shadowrocket с автообновлением, проверкой и кэшем.
- Режимы «По правилам / Всё через VPN / Всё напрямую», проверка «куда пойдёт сайт», журнал маршрутов, диагностика одним файлом.
- Скорость и трафик, IP через VPN, пинг серверов, уведомления Windows, Kill Switch.
- Автообновление баз geoip/geosite, автозапуск службы и значка.

## Установка
1. Скопируйте `VMVVPN-Setup.exe` на компьютер с Windows 11 x64 и сверьте контрольную сумму:
   `certutil -hashfile VMVVPN-Setup.exe SHA256` (значение — в файле `VMVVPN-Setup.exe.sha256`).
2. Дважды щёлкните по файлу. Файл **не подписан**: SmartScreen покажет предупреждение — «Подробнее» → «Выполнить в любом случае».
3. Подтвердите один запрос UAC. В окне вставьте ссылку на подписку (и при желании на правила) и нажмите большую кнопку.

Установка поверх старой версии допустима: настройки сохраняются.

## Важно
- Антивирус может срабатывать на `xray.exe` (известная особенность Xray). Исключения в Defender программа не добавляет.
- Проверено на одном компьютере с Windows 11; пошаговая проверка остальных функций — `docs/WINDOWS_TEST_CHECKLIST.md`.
- Состав и лицензии: Xray-core (MPL-2.0), Wintun 0.14.1 (лицензия Wintun: распространяется вместе с программой, использующей его публичный API). Тексты лежат рядом с программой.
- Репозиторий закрытый и предназначен для личного использования, лицензия проекта не выбрана.
