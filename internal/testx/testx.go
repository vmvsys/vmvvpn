// Package testx — вспомогательные функции для тестов, которым нужен настоящий Xray.
package testx

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// RepoRoot возвращает корень репозитория (по расположению этого файла).
func RepoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// Xray возвращает путь к xray для текущей ОС и каталог с geoip.dat/geosite.dat.
// Ищет XRAY_BIN, затем deps/cache/xray-mac/xray (его скачивает scripts/fetch-deps.sh).
// Если Xray нет, тест пропускается.
func Xray(t testing.TB) (bin, assets string) {
	t.Helper()
	bin = os.Getenv("XRAY_BIN")
	if bin == "" {
		bin = filepath.Join(RepoRoot(), "deps", "cache", "xray-mac", "xray")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skip("Xray не найден (запустите scripts/fetch-deps.sh): " + bin)
	}
	assets = os.Getenv("XRAY_ASSETS")
	if assets == "" {
		assets = filepath.Join(RepoRoot(), "deps", "cache", "xray-win")
	}
	return bin, assets
}

// CheckConfig пишет конфиг во временный файл и запускает `xray run -test -c`.
// Возвращает вывод Xray и ошибку.
func CheckConfig(t testing.TB, cfg []byte) (string, error) {
	t.Helper()
	bin, assets := Xray(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-test", "-c", path)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
