package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// WireGuard is a profile from a 3x-ui wireguard:// link or an AmneziaWG vpn:// conf.
// Address on Server is the peer endpoint host. Addresses here are the interface addresses.
type WireGuard struct {
	PrivateKey   string         `json:"private_key"`
	PublicKey    string         `json:"public_key"`
	PresharedKey string         `json:"preshared_key,omitempty"`
	Addresses    []string       `json:"addresses,omitempty"`
	MTU          int            `json:"mtu,omitempty"`
	DNS          []string       `json:"dns,omitempty"`
	Keepalive    int            `json:"keepalive,omitempty"`
	AllowedIPs   []string       `json:"allowed_ips,omitempty"`
	FinalMask    map[string]any `json:"fm,omitempty"`
	Amnezia      *AmneziaWG     `json:"amnezia,omitempty"`
}

// AmneziaWG holds the obfuscation fields genAmneziaWGLink writes into the conf.
// H1-H4 default to WireGuard message types 1, 2, 3 and 4. Jc and S1-S4 default to 0.
type AmneziaWG struct {
	Jc, Jmin, Jmax         int
	S1, S2, S3, S4         int
	H1, H2, H3, H4         string
	I1, I2, I3, I4, I5     string
	HeaderProtectionKey    string
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         bool
	DisableCookies         bool
}

// Ordinary reports whether wireguard-nt can carry this profile.
// Non-default AmneziaWG header, junk, or padding fields change the packet.
// An fm object is an xray finalmask, which the WireGuard driver does not apply.
func (w *WireGuard) Ordinary() bool {
	if w == nil || w.FinalMask != nil {
		return false
	}
	a := w.Amnezia
	if a == nil {
		return true
	}
	if a.Jc != 0 || a.Jmin != 0 || a.Jmax != 0 || a.S1 != 0 || a.S2 != 0 || a.S3 != 0 || a.S4 != 0 {
		return false
	}
	if !defaultHeader(a.H1, "1") || !defaultHeader(a.H2, "2") || !defaultHeader(a.H3, "3") || !defaultHeader(a.H4, "4") {
		return false
	}
	if a.I1 != "" || a.I2 != "" || a.I3 != "" || a.I4 != "" || a.I5 != "" {
		return false
	}
	if a.HeaderProtectionKey != "" || a.ContentPaddingAddition != "" || a.RekeyAfterTime != "" || a.RekeyTimeout != "" || a.RejectAfterTime != "" || a.KeepaliveTimeout != "" || a.MaxHandshakeAttempts != "" {
		return false
	}
	return !a.RandomTrailers && !a.DisableCookies
}

// FinalMaskKinds lists the xray finalmask types on this profile.
func (w *WireGuard) FinalMaskKinds() []string {
	if w == nil || w.FinalMask == nil {
		return nil
	}
	var out []string
	for _, layer := range []string{"udp", "tcp"} {
		list, _ := w.FinalMask[layer].([]any)
		for _, item := range list {
			m, _ := item.(map[string]any)
			kind, _ := m["type"].(string)
			if kind != "" {
				out = append(out, layer+"/"+kind)
			}
		}
	}
	return out
}

func defaultHeader(got, def string) bool {
	got = strings.TrimSpace(got)
	return got == "" || got == def
}

// Mask types 3x-ui copies into an fm object. Anything else is not a current mask.
var (
	finalMaskUDP = map[string]struct{}{
		"salamander": {}, "mkcp-legacy": {}, "xdns": {}, "xicmp": {},
		"noise": {}, "header-custom": {}, "realm": {}, "udphop": {}, "sudoku": {},
	}
	finalMaskTCP = map[string]struct{}{
		"header-custom": {}, "fragment": {}, "sudoku": {}, "xmc": {},
	}
)

// ParseWireGuard reads the link genWireguardLink emits.
func ParseWireGuard(link string) (Server, error) {
	link = strings.TrimSpace(link)
	u, err := url.Parse(link)
	if err != nil || !strings.EqualFold(u.Scheme, "wireguard") {
		return Server{}, errors.New("не wireguard://")
	}
	if u.User == nil || u.User.Username() == "" {
		return Server{}, errors.New("нет закрытого ключа WireGuard")
	}
	priv, err := decodeWGKey(u.User.Username())
	if err != nil {
		return Server{}, fmt.Errorf("закрытый ключ WireGuard: %w", err)
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || host == "" || port <= 0 || port > 65535 {
		return Server{}, errors.New("некорректный адрес WireGuard")
	}
	q := u.Query()
	pubRaw := q.Get("publickey")
	if pubRaw == "" {
		return Server{}, errors.New("нет открытого ключа WireGuard")
	}
	pub, err := decodeWGKey(pubRaw)
	if err != nil {
		return Server{}, fmt.Errorf("открытый ключ WireGuard: %w", err)
	}
	wg := &WireGuard{
		PrivateKey: priv,
		PublicKey:  pub,
		Addresses:  splitList(q.Get("address")),
		DNS:        splitList(q.Get("dns")),
		AllowedIPs: []string{"0.0.0.0/0", "::/0"},
	}
	if psk := q.Get("presharedkey"); psk != "" {
		wg.PresharedKey, err = decodeWGKey(psk)
		if err != nil {
			return Server{}, fmt.Errorf("presharedkey: %w", err)
		}
	}
	if mtu := q.Get("mtu"); mtu != "" {
		wg.MTU, err = strconv.Atoi(mtu)
		if err != nil || wg.MTU <= 0 {
			return Server{}, errors.New("некорректный mtu")
		}
	}
	if ka := q.Get("keepalive"); ka != "" {
		wg.Keepalive, err = strconv.Atoi(ka)
		if err != nil || wg.Keepalive < 0 {
			return Server{}, errors.New("некорректный keepalive")
		}
	}
	if fm := q.Get("fm"); fm != "" {
		mask, err := parseFinalMask(fm)
		if err != nil {
			return Server{}, err
		}
		wg.FinalMask = mask
	}
	if len(wg.Addresses) == 0 {
		return Server{}, errors.New("нет адреса интерфейса WireGuard")
	}
	remark, _ := url.PathUnescape(u.Fragment)
	return Server{
		Protocol: "wireguard",
		Remark:   remark,
		Address:  host,
		Port:     port,
		Network:  "wireguard",
		Security: "wireguard",
		WG:       wg,
	}, nil
}

// ParseAmneziaWG reads vpn://<base64url conf> from genAmneziaWGLink.
func ParseAmneziaWG(link string) (Server, error) {
	link = strings.TrimSpace(link)
	u, err := url.Parse(link)
	if err != nil || !strings.EqualFold(u.Scheme, "vpn") {
		return Server{}, errors.New("не vpn://")
	}
	raw := u.Host + u.Path
	if u.Opaque != "" {
		raw = u.Opaque
	}
	raw = strings.TrimSpace(raw)
	text, err := decodeConf(raw)
	if err != nil {
		return Server{}, err
	}
	return parseAmneziaConf(text)
}

func parseAmneziaConf(text string) (Server, error) {
	section := ""
	wg := &WireGuard{Amnezia: &AmneziaWG{}}
	var endpoint string
	var remark string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if remark == "" {
				remark = strings.TrimSpace(strings.TrimPrefix(line, "#"))
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return Server{}, errors.New("строка конфига AmneziaWG без значения")
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		a := wg.Amnezia
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				k, err := decodeWGKey(val)
				if err != nil {
					return Server{}, fmt.Errorf("PrivateKey: %w", err)
				}
				wg.PrivateKey = k
			case "address":
				wg.Addresses = splitList(val)
			case "dns":
				wg.DNS = splitList(val)
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return Server{}, errors.New("некорректный MTU")
				}
				wg.MTU = n
			case "jc":
				a.Jc, _ = strconv.Atoi(val)
			case "jmin":
				a.Jmin, _ = strconv.Atoi(val)
			case "jmax":
				a.Jmax, _ = strconv.Atoi(val)
			case "s1":
				a.S1, _ = strconv.Atoi(val)
			case "s2":
				a.S2, _ = strconv.Atoi(val)
			case "s3":
				a.S3, _ = strconv.Atoi(val)
			case "s4":
				a.S4, _ = strconv.Atoi(val)
			case "h1":
				a.H1 = val
			case "h2":
				a.H2 = val
			case "h3":
				a.H3 = val
			case "h4":
				a.H4 = val
			case "i1":
				a.I1 = val
			case "i2":
				a.I2 = val
			case "i3":
				a.I3 = val
			case "i4":
				a.I4 = val
			case "i5":
				a.I5 = val
			case "headerprotectionkey":
				a.HeaderProtectionKey = val
			case "contentpaddingaddition":
				a.ContentPaddingAddition = val
			case "rekeyaftertime":
				a.RekeyAfterTime = val
			case "rekeytimeout":
				a.RekeyTimeout = val
			case "rejectaftertime":
				a.RejectAfterTime = val
			case "keepalivetimeout":
				a.KeepaliveTimeout = val
			case "maxhandshakeattempts":
				a.MaxHandshakeAttempts = val
			case "randomtrailers":
				a.RandomTrailers = strings.EqualFold(val, "on") || val == "1" || strings.EqualFold(val, "true")
			case "disablecookies":
				a.DisableCookies = strings.EqualFold(val, "on") || val == "1" || strings.EqualFold(val, "true")
			}
		case "peer":
			switch key {
			case "publickey":
				k, err := decodeWGKey(val)
				if err != nil {
					return Server{}, fmt.Errorf("PublicKey: %w", err)
				}
				wg.PublicKey = k
			case "presharedkey":
				k, err := decodeWGKey(val)
				if err != nil {
					return Server{}, fmt.Errorf("PresharedKey: %w", err)
				}
				wg.PresharedKey = k
			case "allowedips":
				wg.AllowedIPs = splitList(val)
			case "endpoint":
				endpoint = val
			case "persistentkeepalive":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return Server{}, errors.New("некорректный PersistentKeepalive")
				}
				wg.Keepalive = n
			}
		}
	}
	if wg.PrivateKey == "" || wg.PublicKey == "" || endpoint == "" || len(wg.Addresses) == 0 {
		return Server{}, errors.New("в конфиге AmneziaWG нет ключа, адреса или endpoint")
	}
	host, portText, ok := strings.Cut(endpoint, ":")
	port, err := strconv.Atoi(portText)
	if !ok || host == "" || err != nil || port <= 0 || port > 65535 {
		return Server{}, errors.New("некорректный Endpoint")
	}
	if len(wg.AllowedIPs) == 0 {
		wg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return Server{
		Protocol: "amneziawg",
		Remark:   remark,
		Address:  host,
		Port:     port,
		Network:  "wireguard",
		Security: "amneziawg",
		WG:       wg,
	}, nil
}

func parseFinalMask(raw string) (map[string]any, error) {
	var mask map[string]any
	if err := json.Unmarshal([]byte(raw), &mask); err != nil {
		return nil, errors.New("fm не является JSON finalmask")
	}
	if err := checkMaskTypes(mask, "udp", finalMaskUDP); err != nil {
		return nil, err
	}
	if err := checkMaskTypes(mask, "tcp", finalMaskTCP); err != nil {
		return nil, err
	}
	return mask, nil
}

func checkMaskTypes(mask map[string]any, layer string, known map[string]struct{}) error {
	list, _ := mask[layer].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		kind, _ := m["type"].(string)
		if _, ok := known[kind]; !ok {
			return fmt.Errorf("неизвестный finalmask %s: %s", layer, kind)
		}
	}
	return nil
}

func decodeWGKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(s)
		if err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b), nil
		}
	}
	return "", errors.New("ключ должен быть 32 байта в base64")
}

func decodeConf(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		b, err := enc.DecodeString(strings.TrimRight(raw, "="))
		if err == nil && len(b) > 0 {
			return string(b), nil
		}
		b, err = enc.DecodeString(raw)
		if err == nil && len(b) > 0 {
			return string(b), nil
		}
	}
	return "", errors.New("vpn:// не содержит конфиг AmneziaWG")
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
