package sub

import (
	"net"
	"strings"
)

// Уровни отметки профиля в списке серверов.
const (
	MarkOK   = "ok"   // зелёный
	MarkWarn = "warn" // жёлтый
	MarkBad  = "bad"  // красный
)

// Коды замечаний. Текст для них живёт в каталоге окна.
const (
	CodePlain     = "plain"        // не REALITY: пустой security, none или tls
	CodeSynthetic = "synthetic-fp" // fp=random или randomized
	CodeSNIIP     = "sni-ip"       // REALITY, пустой sni, хост - IP
	CodeOldFP     = "old-fp"       // REALITY, fp=ios или qq
)

// Mark - цвет профиля и коды замечаний. Пустой Level значит, что ни один известный случай не подошёл.
type Mark struct {
	Level string
	Codes []string
}

// Classify оценивает загруженный профиль. Профиль не скрывается: вызывающий показывает его в любом случае.
// Пустой fp считается chrome. Пустой sni у REALITY с доменным хостом не отмечается: serverName уже берётся из этого хоста.
func Classify(s Server) Mark {
	s = fieldsForMark(s)
	sec := strings.ToLower(strings.TrimSpace(s.Security))
	fp := strings.ToLower(strings.TrimSpace(s.Finger))
	if fp == "" {
		fp = "chrome"
	}
	var codes []string
	// 9443 в подписке - VLESS XHTTP с security=tls. Это не REALITY и не жёлтый/красный отпечаток,
	// поэтому раньше строка оставалась без цвета, хотя профиль загружен.
	if sec != "reality" {
		codes = append(codes, CodePlain)
	}
	if fp == "random" || fp == "randomized" {
		codes = append(codes, CodeSynthetic)
	}
	if sec == "reality" && strings.TrimSpace(s.SNI) == "" && isIPAddress(s.Address) {
		codes = append(codes, CodeSNIIP)
	}
	if sec == "reality" && (fp == "ios" || fp == "qq") {
		codes = append(codes, CodeOldFP)
	}
	if len(codes) > 0 {
		level := MarkWarn
		for _, c := range codes {
			if c != CodeOldFP {
				level = MarkBad
				break
			}
		}
		return Mark{Level: level, Codes: codes}
	}
	if sec == "reality" && goodFinger(fp) && realityNameOK(s) {
		return Mark{Level: MarkOK}
	}
	return Mark{}
}

// fieldsForMark достаёт security, sni и fp из JSON-outbound.
// Иначе у профиля из JSON-подписки остаётся security=json, и отметка есть только у разобранной vless:// ссылки.
func fieldsForMark(s Server) Server {
	if !strings.EqualFold(strings.TrimSpace(s.Security), "json") || s.Outbound == nil {
		return s
	}
	stream, _ := s.Outbound["streamSettings"].(map[string]any)
	if stream == nil {
		return s
	}
	if sec, _ := stream["security"].(string); strings.TrimSpace(sec) != "" {
		s.Security = sec
	}
	if rs, ok := stream["realitySettings"].(map[string]any); ok {
		if sn, _ := rs["serverName"].(string); sn != "" {
			s.SNI = sn
		}
		if fp, _ := rs["fingerprint"].(string); fp != "" {
			s.Finger = fp
		}
	}
	if ts, ok := stream["tlsSettings"].(map[string]any); ok {
		if s.SNI == "" {
			if sn, _ := ts["serverName"].(string); sn != "" {
				s.SNI = sn
			}
		}
		if s.Finger == "" {
			if fp, _ := ts["fingerprint"].(string); fp != "" {
				s.Finger = fp
			}
		}
	}
	return s
}

func goodFinger(fp string) bool {
	switch fp {
	case "chrome", "firefox", "safari":
		return true
	}
	return false
}

// realityNameOK: явный sni (сюда же попадает peer) или доменный хост, из которого serverName уже заполняется.
func realityNameOK(s Server) bool {
	if strings.TrimSpace(s.SNI) != "" {
		return true
	}
	addr := strings.TrimSpace(s.Address)
	return addr != "" && !isIPAddress(addr)
}

func isIPAddress(s string) bool {
	return net.ParseIP(strings.Trim(strings.TrimSpace(s), "[]")) != nil
}
