// Package payload — файлы, встроенные в установщик (go:embed): xray.exe, wintun.dll, geoip.dat, geosite.dat
// и тексты лицензий. build.sh кладёт сюда files/payload.zip; в git он не попадает.
package payload

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed all:files
var embedded embed.FS

// Manifest описывает содержимое архива. Лежит в архиве как manifest.json.
type Manifest struct {
	Version string          `json:"version"` // версия VMVVPN
	Xray    string          `json:"xray"`    // версия Xray-core
	Wintun  string          `json:"wintun"`
	Files   []ManifestEntry `json:"files"`
}

// ManifestEntry — один файл с контрольной суммой.
type ManifestEntry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Required — файлы, без которых VPN работать не будет.
var Required = []string{"xray.exe", "wintun.dll", "geoip.dat", "geosite.dat"}

// ErrNoPayload — в сборке нет встроенных файлов (обычная сборка для разработки).
var ErrNoPayload = errors.New("в этой сборке нет встроенных файлов Xray (соберите через build.sh)")

// Embedded возвращает встроенный архив.
func Embedded() ([]byte, error) {
	b, err := embedded.ReadFile("files/payload.zip")
	if err != nil {
		return nil, ErrNoPayload
	}
	return b, nil
}

// Available сообщает, есть ли встроенный архив.
func Available() bool {
	_, err := Embedded()
	return err == nil
}

// ReadManifest читает manifest.json из архива.
func ReadManifest(archive []byte) (*Manifest, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("архив повреждён: %w", err)
	}
	for _, f := range zr.File {
		if f.Name != "manifest.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		var m Manifest
		if err := json.NewDecoder(io.LimitReader(rc, 1<<20)).Decode(&m); err != nil {
			return nil, fmt.Errorf("manifest.json: %w", err)
		}
		return &m, nil
	}
	return nil, errors.New("в архиве нет manifest.json")
}

// Extract распаковывает файлы архива в dst, проверяя размер и SHA256 каждого файла по манифесту.
// Запись идёт во временный файл с последующей заменой: частично записанный файл не остаётся.
// replace вызывается для файла, который не удаётся заменить напрямую (занят): должен освободить имя.
func Extract(archive []byte, dst string, replace func(path string) error) (*Manifest, error) {
	m, err := ReadManifest(archive)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		byName[f.Name] = f
	}
	have := map[string]bool{}
	for _, e := range m.Files {
		have[e.Name] = true
	}
	for _, r := range Required {
		if !have[r] {
			return nil, fmt.Errorf("в архиве нет обязательного файла %s", r)
		}
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return nil, err
	}
	for _, e := range m.Files {
		if strings.ContainsAny(e.Name, `/\`) || e.Name == ".." || e.Name == "." {
			return nil, fmt.Errorf("недопустимое имя файла в архиве: %q", e.Name)
		}
		zf := byName[e.Name]
		if zf == nil {
			return nil, fmt.Errorf("в архиве нет файла %s из манифеста", e.Name)
		}
		if err := extractOne(zf, e, filepath.Join(dst, e.Name), replace); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name, err)
		}
	}
	return m, nil
}

func extractOne(zf *zip.File, e ManifestEntry, path string, replace func(string) error) error {
	rc, err := zf.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp := path + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, e.Size+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if n != e.Size || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		os.Remove(tmp)
		return errors.New("контрольная сумма не совпала: встроенный архив повреждён")
	}
	if err := os.Rename(tmp, path); err != nil {
		if replace != nil {
			if rerr := replace(path); rerr == nil {
				if err2 := os.Rename(tmp, path); err2 == nil {
					return nil
				}
			}
		}
		os.Remove(tmp)
		return err
	}
	return nil
}

// Build собирает архив из файлов каталога dir по списку имён (используется инструментом сборки и тестами).
func Build(dir string, names []string, version, xrayVer, wintunVer string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	m := Manifest{Version: version, Xray: xrayVer, Wintun: wintunVer}
	sort.Strings(names)
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		m.Files = append(m.Files, ManifestEntry{Name: n, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
	}
	mj, _ := json.MarshalIndent(m, "", "  ")
	w, err := zw.Create("manifest.json")
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(mj); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
