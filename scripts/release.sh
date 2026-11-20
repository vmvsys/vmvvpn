#!/usr/bin/env bash
# Публикует собранный установщик как релиз GitHub. Нужны: gh (brew install gh) и вход в аккаунт (gh auth login).
# Использование: scripts/release.sh v1.0.0
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:?укажите тег, например v1.0.0}"
EXE=dist/VMVVPN-Setup.exe
[ -f "$EXE" ] || { echo "нет $EXE: сначала ./build.sh"; exit 1; }
want=$(cut -d' ' -f1 "$EXE.sha256")
have=$(shasum -a 256 "$EXE" | cut -d' ' -f1)
[ "$want" = "$have" ] || { echo "контрольная сумма $EXE не совпадает с $EXE.sha256: пересоберите"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "нет входа в GitHub: выполните gh auth login"; exit 1; }
git tag -l "$TAG" | grep -q . || git tag -a "$TAG" -m "VMVVPN $TAG"
git push origin "$TAG"
gh release create "$TAG" "$EXE" "$EXE.sha256" --title "VMVVPN ${TAG#v}" --notes-file docs/RELEASE_NOTES.md
echo "Готово: $(gh release view "$TAG" --json url -q .url)"
