// Package geo — автообновление geoip.dat и geosite.dat.
//
// Файлы из установщика лежат в каталоге программы и устаревают. Служба раз в сутки скачивает свежие
// из релизов Loyalsoldier/v2ray-rules-dat (их же кладёт в архив сам Xray), проверяет SHA256 по файлу
// .sha256sum, разбирает geoip.dat и только потом подменяет файлы в %ProgramData%\VMVVPN\geo.
// Xray читает файлы оттуда, если они есть и целы; иначе — из каталога программы.
package geo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/settings"
)

// Files — имена файлов баз.
var Files = []string{"geoip.dat", "geosite.dat"}

// Sources — адреса, откуда берутся файлы (по порядку; второй — зеркало на случай недоступности GitHub).
var Sources = []string{
	"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/",
	"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/",
}

// Interval — как часто проверять обновления; RetryAfter — через сколько повторить после сбоя.
var (
	Interval   = 24 * time.Hour
	RetryAfter = 1 * time.Hour
)

const maxSize = 64 << 20

// Meta — что сохранено о последнем обновлении (geo/meta.json).
type Meta struct {
	Checked time.Time         `json:"checked"` // последняя попытка
	Updated time.Time         `json:"updated"` // когда файлы реально сменились
	SHA     map[string]string `json:"sha"`
	Source  string            `json:"source"`
	Error   string            `json:"error,omitempty"`
}

// Dir — каталог баз, в котором лежат оба файла обновления.
func Dir(dataDir string) string { return filepath.Join(dataDir, "geo") }

// AssetDir выбирает каталог для XRAY_LOCATION_ASSET: обновлённые файлы, если они целы, иначе каталог установки.
func AssetDir(dataDir, installDir string) string {
	d := Dir(dataDir)
	for _, f := range Files {
		if st, err := os.Stat(filepath.Join(d, f)); err != nil || st.Size() < 1024 {
			return installDir
		}
	}
	if _, err := rules.LoadGeoIPCodes(filepath.Join(d, "geoip.dat")); err != nil {
		return installDir
	}
	return d
}

// Reset удаляет обновлённые файлы (откат на встроенные), например если Xray не принял новые.
func Reset(dataDir string) error { return os.RemoveAll(Dir(dataDir)) }

// LoadMeta читает сведения о последнем обновлении.
func LoadMeta(dataDir string) Meta {
	var m Meta
	if b, err := os.ReadFile(filepath.Join(Dir(dataDir), "meta.json")); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	if m.SHA == nil {
		m.SHA = map[string]string{}
	}
	return m
}

func saveMeta(dataDir string, m Meta) {
	if b, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = settings.WriteFileAtomic(filepath.Join(Dir(dataDir), "meta.json"), b, 0o644)
	}
}

// Due — пора ли проверять обновления.
func Due(dataDir string, now time.Time) bool {
	m := LoadMeta(dataDir)
	if m.Checked.IsZero() {
		return true
	}
	wait := Interval
	if m.Error != "" {
		wait = RetryAfter
	}
	return now.Sub(m.Checked) >= wait
}

var updateMu sync.Mutex // одна загрузка за раз: параллельные нажатия «Обновить» не качают файлы дважды

// Update скачивает и устанавливает свежие базы. changed — файлы действительно сменились.
func Update(ctx context.Context, dataDir string, logf func(string, ...any)) (changed bool, err error) {
	updateMu.Lock()
	defer updateMu.Unlock()
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(Dir(dataDir), 0o755); err != nil {
		return false, err
	}
	meta := LoadMeta(dataDir)
	meta.Checked = time.Now()
	var lastErr error
	for _, base := range Sources {
		changed, err = updateFrom(ctx, dataDir, base, &meta, logf)
		if err == nil {
			meta.Error, meta.Source = "", netfetch.MaskURL(base)
			if changed {
				meta.Updated = time.Now()
			}
			saveMeta(dataDir, meta)
			return changed, nil
		}
		lastErr = err
		logf("базы geo: источник %s не подошёл: %v", netfetch.MaskURL(base), err)
		if ctx.Err() != nil {
			break
		}
	}
	meta.Error = lastErr.Error()
	saveMeta(dataDir, meta)
	return false, lastErr
}

func updateFrom(ctx context.Context, dataDir, base string, meta *Meta, logf func(string, ...any)) (bool, error) {
	type staged struct {
		name string
		data []byte
		sha  string
	}
	var todo []staged
	for _, name := range Files {
		sumBody, err := netfetch.Get(ctx, base+name+".sha256sum", netfetch.Options{MaxBytes: 4096, Timeout: 30 * time.Second})
		if err != nil {
			return false, fmt.Errorf("%s: контрольная сумма: %w", name, err)
		}
		want := strings.ToLower(strings.Fields(string(sumBody) + " ")[0])
		if len(want) != 64 {
			return false, fmt.Errorf("%s: странная контрольная сумма", name)
		}
		if meta.SHA[name] == want && fileSHA(filepath.Join(Dir(dataDir), name)) == want {
			continue // уже установлено
		}
		data, err := netfetch.Get(ctx, base+name, netfetch.Options{MaxBytes: maxSize, Timeout: 6 * time.Minute})
		if err != nil {
			return false, fmt.Errorf("%s: загрузка: %w", name, err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want {
			return false, fmt.Errorf("%s: контрольная сумма не совпала (файл повреждён или подменён)", name)
		}
		if err := sanity(name, data); err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		todo = append(todo, staged{name, data, want})
	}
	if len(todo) == 0 {
		return false, nil
	}
	// geoip и geosite обновляются парой: сначала всё проверено, потом записываем
	for _, f := range todo {
		if err := settings.WriteFileAtomic(filepath.Join(Dir(dataDir), f.name), f.data, 0o644); err != nil {
			return false, err
		}
		meta.SHA[f.name] = f.sha
		logf("базы geo: %s обновлён (%d КБ)", f.name, len(f.data)/1024)
	}
	return true, nil
}

func fileSHA(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// sanity — защита от «обновления» мусором: файл должен разбираться и быть разумного размера.
func sanity(name string, data []byte) error {
	if len(data) < 100<<10 {
		return errors.New("файл подозрительно мал")
	}
	if name == "geoip.dat" {
		tmp, err := os.CreateTemp("", "geoip-*.dat")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, werr := tmp.Write(data)
		tmp.Close()
		if werr != nil {
			return werr
		}
		codes, err := rules.LoadGeoIPCodes(tmp.Name())
		if err != nil {
			return err
		}
		for _, must := range []string{"private", "cn", "ru"} {
			if !codes[must] {
				return fmt.Errorf("в geoip.dat нет раздела %q", must)
			}
		}
	}
	return nil
}
