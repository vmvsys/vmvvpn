// Package settings хранит пользовательские настройки VMVVPN (settings.json).
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Settings — содержимое settings.json. Отсутствующие поля получают значения по умолчанию.
type Settings struct {
	// Ссылка на подписку (3x-ui: base64-список vless:// или JSON-подписка).
	SubscriptionURL string `json:"subscription_url"`
	// Резерв: готовые ссылки vless://, если подписка недоступна.
	Links []string `json:"links,omitempty"`
	// Включён ли туннель. Выключение ставит VPN на паузу, служба остаётся установленной.
	Enabled bool `json:"enabled"`
	// Ссылка на конфиг с правилами в синтаксисе Shadowrocket (пусто — весь трафик через VPN).
	RulesURL string `json:"rules_url"`
	// Как часто обновлять правила, минуты.
	RulesRefreshMinutes int `json:"rules_refresh_minutes"`
	// Режим UDP: "" или "native" — как есть (с flow=xtls-rprx-vision Xray сам включает XUDP); "xudp" — принудительно.
	UDPMode string `json:"udp_mode"`
	// Режим: "rules" — по правилам из конфига (по умолчанию), "global" — всё через VPN, "direct" — всё напрямую.
	Mode string `json:"mode"`
	// Kill Switch: пока VPN работает, трафик других программ может выходить только через туннель (WFP-фильтры Xray).
	KillSwitch bool `json:"kill_switch"`
	// Уведомления Windows: потеря соединения, смена сервера, восстановление.
	Notify bool `json:"notify"`
	// Вести журнал маршрутов (какие сайты куда пошли). Хранится ограниченно: 7 дней и не более 1500 сайтов.
	RouteLog bool `json:"route_log"`
	// Как часто обновлять подписку, минуты.
	RefreshMinutes int `json:"refresh_minutes"`
	// Часть названия сервера, который нужно предпочитать (пусто = первый в списке).
	PreferredServer string `json:"preferred_server"`
	// Российские сайты и IP — напрямую, мимо VPN.
	BypassRU bool `json:"bypass_ru"`
	// Список доменов для прямого доступа (формат Xray: domain:example.ru).
	BypassDomains []string `json:"bypass_domains"`
	// "block" — IPv6 блокируется (приложения сразу переходят на IPv4), "proxy" — идёт через VPN.
	IPv6 string `json:"ipv6"`
	// Блокировать UDP/443 (QUIC) для проксируемого трафика: браузеры уходят на TCP, это стабильнее.
	BlockQUIC bool `json:"block_quic"`
	// Фильтры Windows Filtering Platform против утечек DNS мимо туннеля.
	BlockDNSLeak bool `json:"block_dns_leak"`
	// DNS-серверы, назначаемые интерфейсу туннеля.
	TunDNS []string `json:"tun_dns"`
	// Свой DNS для определения IP сервера, например "77.88.8.8:53" (пусто = системный).
	ServerResolver string `json:"server_resolver"`
	// Адрес проверки работоспособности туннеля (любой HTTP-ответ = туннель жив).
	ProbeURL string `json:"probe_url"`
	// Уровень журнала Xray: debug, info, warning, error.
	LogLevel string `json:"log_level"`
	// Язык интерфейса: "" - как в Windows, "en" или "ru".
	Language string `json:"language"`
}

// Default возвращает настройки по умолчанию.
func Default() Settings {
	return Settings{
		RefreshMinutes:      360,
		RulesRefreshMinutes: 360,
		Mode:                "rules",
		Notify:              true,
		RouteLog:            true,
		BypassRU:            true,
		BypassDomains: []string{
			"domain:ru", "domain:su", "domain:xn--p1ai",
			"domain:yandex.net", "domain:yandex.com", "domain:yastatic.net",
			"domain:vk.com", "domain:vkuser.net", "domain:userapi.com",
		},
		IPv6:      "block",
		BlockQUIC: true,
		TunDNS:    []string{"1.1.1.1", "8.8.8.8"},
		ProbeURL:  "https://www.gstatic.com/generate_204",
		LogLevel:  "warning",
	}
}

// NormalizeURL дописывает https://, если ссылка введена без схемы (пользователь набрал адрес вручную).
// Ссылки с другой схемой (например ftp://) не трогаются: их отклонит проверка.
func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "://") {
		return raw
	}
	return "https://" + strings.TrimLeft(raw, "/")
}

// Normalize подставляет значения по умолчанию в некорректные поля.
func (s *Settings) Normalize() {
	d := Default()
	if s.RefreshMinutes < 5 {
		s.RefreshMinutes = d.RefreshMinutes
	}
	// Один период на подписку и на правила.
	s.RulesRefreshMinutes = s.RefreshMinutes
	switch strings.ToLower(strings.TrimSpace(s.UDPMode)) {
	case "xudp":
		s.UDPMode = "xudp"
	default:
		s.UDPMode = ""
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "global":
		s.Mode = "global"
	case "direct":
		s.Mode = "direct"
	default:
		s.Mode = "rules"
	}
	s.RulesURL = NormalizeURL(s.RulesURL)
	s.IPv6 = strings.ToLower(strings.TrimSpace(s.IPv6))
	if s.IPv6 != "block" && s.IPv6 != "proxy" {
		s.IPv6 = d.IPv6
	}
	if len(s.TunDNS) == 0 {
		s.TunDNS = d.TunDNS
	}
	if strings.TrimSpace(s.ProbeURL) == "" {
		s.ProbeURL = d.ProbeURL
	}
	switch strings.ToLower(s.LogLevel) {
	case "debug", "info", "warning", "error":
		s.LogLevel = strings.ToLower(s.LogLevel)
	default:
		s.LogLevel = d.LogLevel
	}
	s.SubscriptionURL = NormalizeURL(s.SubscriptionURL)
	switch strings.ToLower(strings.TrimSpace(s.Language)) {
	case "en", "ru":
		s.Language = strings.ToLower(strings.TrimSpace(s.Language))
	default:
		s.Language = ""
	}
}

// Load читает settings.json. Если файла нет — возвращает настройки по умолчанию.
func Load(path string) (Settings, error) {
	s := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return s, err
	}
	data = []byte(strings.TrimPrefix(string(data), "\uFEFF")) // BOM от «Блокнота»
	if err := json.Unmarshal(data, &s); err != nil {
		return Default(), fmt.Errorf("settings.json: %w", err)
	}
	s.Normalize()
	return s, nil
}

// Save записывает settings.json атомарно.
func Save(path string, s Settings) error {
	s.Normalize()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// WriteFileAtomic пишет файл через временный файл и переименование.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	_ = os.Chmod(name, perm)
	if err := os.Rename(name, path); err != nil {
		// Windows не всегда позволяет заменить открытый файл — пробуем удалить и переименовать.
		_ = os.Remove(path)
		if err2 := os.Rename(name, path); err2 != nil {
			os.Remove(name)
			return err2
		}
	}
	return nil
}
