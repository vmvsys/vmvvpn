package main

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"unicode/utf16"
)

// fileVersionParts делит метку ДДММГГЧЧММ на четыре поля Windows FILEVERSION.
// Каждое поле — 16 бит (0–65535), поэтому десять цифр целиком в одно поле не входят.
// Поля: день, месяц, год (две цифры), ЧЧММ. ЧЧММ не больше 2359.
func fileVersionParts(stamp string) (dd, mm, yy, hhmm uint16, ok bool) {
	if len(stamp) != 10 {
		return 0, 0, 0, 0, false
	}
	for _, c := range stamp {
		if c < '0' || c > '9' {
			return 0, 0, 0, 0, false
		}
	}
	n := func(s string) uint16 {
		v, _ := strconv.Atoi(s)
		return uint16(v)
	}
	return n(stamp[0:2]), n(stamp[2:4]), n(stamp[4:6]), n(stamp[6:10]), true
}

func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00"))
	b := make([]byte, len(u)*2)
	for i, w := range u {
		binary.LittleEndian.PutUint16(b[i*2:], w)
	}
	return b
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func setLength(b []byte) {
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
}

// versionBlock — узел VS_VERSIONINFO: длина, длина значения, тип, ключ, затем тело.
func versionBlock(key string, valueLen uint16, text bool, value, children []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint16(0))
	binary.Write(&b, binary.LittleEndian, valueLen)
	if text {
		binary.Write(&b, binary.LittleEndian, uint16(1))
	} else {
		binary.Write(&b, binary.LittleEndian, uint16(0))
	}
	b.Write(utf16z(key))
	pad4(&b)
	b.Write(value)
	pad4(&b)
	b.Write(children)
	out := b.Bytes()
	setLength(out)
	return out
}

func stringEntry(key, val string) []byte {
	v := utf16z(val)
	return versionBlock(key, uint16(len(v)/2), true, v, nil)
}

// versionResource собирает RT_VERSION. Числовые FileVersion и ProductVersion —
// четыре 16-битных поля той же метки. Строки FileVersion и ProductVersion хранят
// метку целиком, как её видит программа.
func versionResource(stamp string) []byte {
	dd, mm, yy, hhmm, ok := fileVersionParts(stamp)
	text := stamp
	if !ok {
		dd, mm, yy, hhmm = 0, 0, 0, 0
		if text == "" {
			text = "dev"
		}
	}
	var fixed bytes.Buffer
	w := func(v any) { binary.Write(&fixed, binary.LittleEndian, v) }
	w(uint32(0xFEEF04BD))
	w(uint32(0x00010000))
	w(uint32(dd)<<16 | uint32(mm))
	w(uint32(yy)<<16 | uint32(hhmm))
	w(uint32(dd)<<16 | uint32(mm))
	w(uint32(yy)<<16 | uint32(hhmm))
	w(uint32(0x3F))       // dwFileFlagsMask
	w(uint32(0))          // dwFileFlags
	w(uint32(0x00040004)) // VOS_NT_WINDOWS32
	w(uint32(1))          // VFT_APP
	w(uint32(0))
	w(uint32(0))
	w(uint32(0))

	var strings bytes.Buffer
	for _, kv := range [][2]string{
		{"FileDescription", "VMVVPN"},
		{"FileVersion", text},
		{"ProductVersion", text},
		{"ProductName", "VMVVPN"},
		{"CompanyName", "VMV Systems"},
		{"LegalCopyright", "VMV Systems"},
		{"Comments", "https://vmvsys.net max@vmvsys.net"},
		{"OriginalFilename", "VMVVPN-Setup.exe"},
	} {
		strings.Write(stringEntry(kv[0], kv[1]))
	}
	table := versionBlock("040904B0", 0, true, nil, strings.Bytes())
	sfi := versionBlock("StringFileInfo", 0, true, nil, table)

	trans := []byte{0x09, 0x04, 0xB0, 0x04} // 0x0409, кодовая страница 1200
	tr := versionBlock("Translation", 4, false, trans, nil)
	vfi := versionBlock("VarFileInfo", 0, true, nil, tr)

	var kids bytes.Buffer
	kids.Write(sfi)
	kids.Write(vfi)
	return versionBlock("VS_VERSION_INFO", 52, false, fixed.Bytes(), kids.Bytes())
}
