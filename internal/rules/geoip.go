package rules

import (
	"errors"
	"os"
	"strings"
)

// LoadGeoIPCodes читает коды стран из geoip.dat (protobuf GeoIPList), чтобы отсеять GEOIP с неизвестной страной:
// Xray отклоняет весь конфиг, если встретит неизвестный код.
func LoadGeoIPCodes(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	codes := map[string]bool{}
	pos := 0
	for pos < len(data) {
		tag, n := uvarint(data[pos:])
		if n == 0 {
			return nil, errors.New("geoip.dat повреждён")
		}
		pos += n
		wire := tag & 7
		switch wire {
		case 2: // length-delimited
			l, n := uvarint(data[pos:])
			if n == 0 || pos+n+int(l) > len(data) {
				return nil, errors.New("geoip.dat повреждён")
			}
			pos += n
			if tag>>3 == 1 { // entry: GeoIP
				if code := firstString(data[pos : pos+int(l)]); code != "" {
					codes[strings.ToLower(code)] = true
				}
			}
			pos += int(l)
		case 0:
			_, n := uvarint(data[pos:])
			if n == 0 {
				return nil, errors.New("geoip.dat повреждён")
			}
			pos += n
		case 1:
			pos += 8
		case 5:
			pos += 4
		default:
			return nil, errors.New("geoip.dat: неизвестный формат")
		}
	}
	if len(codes) == 0 {
		return nil, errors.New("в geoip.dat нет стран")
	}
	return codes, nil
}

// firstString читает поле 1 (country_code) из сообщения GeoIP.
func firstString(msg []byte) string {
	pos := 0
	for pos < len(msg) {
		tag, n := uvarint(msg[pos:])
		if n == 0 {
			return ""
		}
		pos += n
		switch tag & 7 {
		case 2:
			l, n := uvarint(msg[pos:])
			if n == 0 || pos+n+int(l) > len(msg) {
				return ""
			}
			pos += n
			if tag>>3 == 1 {
				return string(msg[pos : pos+int(l)])
			}
			pos += int(l)
		case 0:
			_, n := uvarint(msg[pos:])
			if n == 0 {
				return ""
			}
			pos += n
		case 1:
			pos += 8
		case 5:
			pos += 4
		default:
			return ""
		}
	}
	return ""
}

func uvarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i, c := range b {
		if i >= 10 {
			return 0, 0
		}
		if c < 0x80 {
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0
}
