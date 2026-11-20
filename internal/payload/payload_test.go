package payload

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkFiles(t *testing.T) (string, []string) {
	dir := t.TempDir()
	names := append([]string{}, Required...)
	for i, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(strings.Repeat(n, 100+i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, names
}

func TestBuildExtractRoundTrip(t *testing.T) {
	src, names := mkFiles(t)
	arc, err := Build(src, names, "1.2.3", "v26.11.9", "0.14.1")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "Program Files", "VMVVPN")
	m, err := Extract(arc, dst, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.2.3" || m.Xray != "v26.11.9" || len(m.Files) != 4 {
		t.Fatalf("манифест: %+v", m)
	}
	for _, n := range names {
		a, _ := os.ReadFile(filepath.Join(src, n))
		b, err := os.ReadFile(filepath.Join(dst, n))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s не совпал: %v", n, err)
		}
	}
	// повторная установка поверх (обновление) работает
	if _, err := Extract(arc, dst, nil); err != nil {
		t.Fatalf("повторная распаковка: %v", err)
	}
}

func TestExtractDetectsCorruption(t *testing.T) {
	src, names := mkFiles(t)
	arc, _ := Build(src, names, "1", "x", "y")
	// портим байт внутри архива: либо zip откажется, либо сумма не совпадёт
	bad := append([]byte(nil), arc...)
	zr, _ := zip.NewReader(bytes.NewReader(bad), int64(len(bad)))
	off, _ := zr.File[0].DataOffset()
	bad[off+3] ^= 0xFF
	if _, err := Extract(bad, t.TempDir(), nil); err == nil {
		t.Fatal("повреждённый архив должен быть отклонён")
	}
}

func TestExtractRejectsPathTraversalAndMissing(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("manifest.json")
	w.Write([]byte(`{"files":[{"name":"../evil.exe","size":1,"sha256":"00"},{"name":"xray.exe","size":1,"sha256":"00"},{"name":"wintun.dll","size":1,"sha256":"00"},{"name":"geoip.dat","size":1,"sha256":"00"},{"name":"geosite.dat","size":1,"sha256":"00"}]}`))
	zw.Close()
	if _, err := Extract(buf.Bytes(), t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), "недопустимое имя") {
		t.Fatalf("ожидался отказ из-за пути: %v", err)
	}

	src, _ := mkFiles(t)
	arc, _ := Build(src, []string{"xray.exe"}, "1", "x", "y")
	if _, err := Extract(arc, t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), "обязательного") {
		t.Fatalf("ожидался отказ из-за отсутствия обязательных файлов: %v", err)
	}
}

func TestNoPayloadInDevBuild(t *testing.T) {
	if Available() {
		t.Skip("в этой сборке payload есть")
	}
	if _, err := Embedded(); err != ErrNoPayload {
		t.Fatalf("%v", err)
	}
}
