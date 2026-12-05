#!/usr/bin/env bash
# Сборка единого установщика: ./build.sh  →  dist/VMVVPN-Setup.exe
#
# Что делает: проверяет инструменты, скачивает Xray и Wintun (с проверкой SHA256 из deps.lock),
# генерирует значки из SVG, ресурсы exe (манифест, значок), упаковывает встроенные файлы,
# прогоняет go vet и тесты, кросс-компилирует под Windows 11 x64 без CGO и проверяет результат.
#
# Переменные: SKIP_TESTS=1 — не запускать тесты; VERSION=ДДММГГЧЧММ — задать версию вручную (по умолчанию — текущее время по Москве).
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"

say() { printf '\n\033[1m▸ %s\033[0m\n' "$*"; }
die() { printf '\033[31mОшибка: %s\033[0m\n' "$*" >&2; exit 1; }

# ---------- 1. инструменты ----------
say "Проверяю инструменты"
for t in go git jq zip unzip curl shasum; do
  command -v "$t" >/dev/null 2>&1 || die "не найден «$t». Для Homebrew: brew install go git jq zip unzip"
done
GOVER="$(go env GOVERSION | sed 's/^go//')"
if [[ "$(printf '%s\n%s\n' 1.24 "$GOVER" | sort -V | head -1)" != "1.24" ]]; then
  die "нужен Go не ниже 1.24 (сейчас $GOVER): brew install go"
fi
echo "go $GOVER"

# Версия = ДДММГГЧЧММ по московскому времени (UTC+3), например 2011261822 — 20.11.2026 18:22.
# Уникальна для каждой сборки: установщик сам поймёт, что нужно обновление.
VERSION="${VERSION:-$(TZ=Europe/Moscow date +%d%m%y%H%M)}"
echo "версия $VERSION"

# ---------- 2. зависимости сборки ----------
say "Скачиваю Xray-core и Wintun (SHA256 по deps.lock)"
./scripts/fetch-deps.sh

C="$ROOT/deps/cache"
XRAY_VER="$(awk '$1=="xray-windows-64"{print $2}' deps.lock)"
WINTUN_VER="$(awk '$1=="wintun"{print $2}' deps.lock)"
# wintun.dll из wintun.net должна совпасть с копией в архиве Xray (проверка, что ничего не подменено)
if ! cmp -s "$C/wintun/wintun/bin/amd64/wintun.dll" "$C/xray-win/wintun.dll"; then
  die "wintun.dll из wintun.net не совпала с wintun.dll из архива Xray — проверьте deps.lock"
fi

# ---------- 3. значки и ресурсы ----------
say "Рисую значки из SVG (16, 20, 24, 32, 48, 256) и собираю ресурсы exe"
go run ./tools/mkicon
go run ./tools/mksyso -manifest packaging/windows/vmvvpn.manifest -ico assets/icons/vmvvpn-app.ico -version "$VERSION" -o cmd/vmvvpn/resource_windows_amd64.syso

# ---------- 4. встроенные файлы ----------
say "Упаковываю встроенные файлы (go:embed)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp "$C/xray-win/xray.exe" "$C/xray-win/geoip.dat" "$C/xray-win/geosite.dat" "$STAGE/"
cp "$C/wintun/wintun/bin/amd64/wintun.dll" "$STAGE/"
cp "$C/xray-win/LICENSE" "$STAGE/LICENSE-Xray.txt"
cp "$C/wintun/wintun/LICENSE.txt" "$STAGE/LICENSE-Wintun.txt"
go run ./tools/mkpayload -dir "$STAGE" -out internal/payload/files/payload.zip \
  -version "$VERSION" -xray "$XRAY_VER" -wintun "$WINTUN_VER"

# ---------- 5. проверки ----------
say "go vet (macOS и Windows)"
go vet ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...

if [[ "${SKIP_TESTS:-0}" != "1" ]]; then
  say "go test ./... (включая проверку конфигов настоящим «xray run -test»)"
  go test ./...
fi

# ---------- 6. сборка ----------
say "Кросс-компиляция: Windows x64, CGO_ENABLED=0"
mkdir -p dist
rm -f dist/VMVVPN-Setup.exe
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H=windowsgui -X main.version=${VERSION}" \
  -o dist/VMVVPN-Setup.exe ./cmd/vmvvpn

say "Проверяю exe (ресурсы, манифест, тип файла)"
go run ./tools/pecheck dist/VMVVPN-Setup.exe packaging/windows/vmvvpn.manifest
file dist/VMVVPN-Setup.exe
( cd dist && shasum -a 256 VMVVPN-Setup.exe | tee VMVVPN-Setup.exe.sha256 )

SIZE="$(du -h dist/VMVVPN-Setup.exe | cut -f1)"
say "Готово: dist/VMVVPN-Setup.exe ($SIZE), версия $VERSION"
cat <<MSG

Дальше:
  1. Перенесите dist/VMVVPN-Setup.exe на Windows 11 x64 (флешка, облако, scp).
  2. Дважды щёлкните по файлу. SmartScreen скажет «Windows защитила ваш компьютер»: файл не подписан.
     Нажмите «Подробнее» → «Выполнить в любом случае».
  3. Подтвердите один запрос UAC. Программа установится в %ProgramFiles%\\VMVVPN, в трее появится значок.
  4. Пошаговая проверка: docs/WINDOWS_TEST_CHECKLIST.md
MSG
