#!/usr/bin/env bash
# Скачивает зависимости сборки в deps/cache и проверяет SHA256 из deps.lock.
# Бинарники в git не попадают (см. .gitignore).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="$ROOT/deps/cache"
mkdir -p "$CACHE"

sha256() { shasum -a 256 "$1" | awk '{print $1}'; }

while read -r name ver sum url; do
  [[ -z "${name:-}" || "$name" == \#* ]] && continue
  file="$CACHE/$(basename "$url")"
  if [[ -f "$file" && "$(sha256 "$file")" == "$sum" ]]; then
    echo "✓ $name $ver (кэш)"
  else
    echo "↓ $name $ver"
    curl -fsSL --retry 3 -m 600 -o "$file.part" "$url"
    got="$(sha256 "$file.part")"
    if [[ "$got" != "$sum" ]]; then
      rm -f "$file.part"
      echo "✗ SHA256 для $name не совпал: ожидалось $sum, получено $got" >&2
      exit 1
    fi
    mv "$file.part" "$file"
    echo "✓ $name $ver"
  fi
done < "$ROOT/deps.lock"

# распаковка
rm -rf "$CACHE/xray-win" "$CACHE/xray-mac" "$CACHE/wintun"
mkdir -p "$CACHE/xray-win" "$CACHE/xray-mac" "$CACHE/wintun"
unzip -qo "$CACHE/Xray-windows-64.zip" -d "$CACHE/xray-win"
unzip -qo "$CACHE/Xray-macos-arm64-v8a.zip" -d "$CACHE/xray-mac"
unzip -qo "$CACHE/wintun-0.14.1.zip" -d "$CACHE/wintun"
chmod +x "$CACHE/xray-mac/xray"

# Версия Xray: для TUN на Windows нужна не ниже v26.4.17.
ver="$("$CACHE/xray-mac/xray" version | head -1 | awk '{print $2}')"
min="26.4.17"
if [[ "$(printf '%s\n%s\n' "$min" "$ver" | sort -V | head -1)" != "$min" ]]; then
  echo "✗ Xray $ver старше $min — TUN на Windows работать не будет" >&2
  exit 1
fi
echo "Xray $ver (минимум для TUN: $min) — ок"
