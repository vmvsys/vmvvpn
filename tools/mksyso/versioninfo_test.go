package main

import (
	"encoding/binary"
	"testing"
)

func TestFileVersionParts(t *testing.T) {
	dd, mm, yy, hhmm, ok := fileVersionParts("2011261824")
	if !ok || dd != 20 || mm != 11 || yy != 26 || hhmm != 1824 {
		t.Fatalf("2011261824 → %d.%d.%d.%d ok=%v", dd, mm, yy, hhmm, ok)
	}
	if _, _, _, _, ok := fileVersionParts("201126182"); ok {
		t.Fatal("девять цифр не метка")
	}
	if _, _, _, _, ok := fileVersionParts("dev"); ok {
		t.Fatal("dev не метка")
	}
}

func TestVersionResourceNumbers(t *testing.T) {
	b := versionResource("2011261824")
	sig := []byte{0xBD, 0x04, 0xEF, 0xFE}
	at := -1
	for i := 0; i+4 <= len(b); i++ {
		if b[i] == sig[0] && b[i+1] == sig[1] && b[i+2] == sig[2] && b[i+3] == sig[3] {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("нет VS_FIXEDFILEINFO")
	}
	ms := binary.LittleEndian.Uint32(b[at+8:])
	ls := binary.LittleEndian.Uint32(b[at+12:])
	if ms>>16 != 20 || ms&0xFFFF != 11 || ls>>16 != 26 || ls&0xFFFF != 1824 {
		t.Fatalf("FileVersion %d.%d.%d.%d", ms>>16, ms&0xFFFF, ls>>16, ls&0xFFFF)
	}
	pms := binary.LittleEndian.Uint32(b[at+16:])
	pls := binary.LittleEndian.Uint32(b[at+20:])
	if pms != ms || pls != ls {
		t.Fatalf("ProductVersion отличается от FileVersion")
	}
	if !bytesContainsUTF16(b, "2011261824") {
		t.Fatal("строка версии не содержит метку")
	}
	for _, s := range []string{"VMV Systems", "https://vmvsys.net max@vmvsys.net"} {
		if !bytesContainsUTF16(b, s) {
			t.Fatalf("строка версии не содержит %q", s)
		}
	}
}

func bytesContainsUTF16(b []byte, s string) bool {
	u := utf16z(s)
	for i := 0; i+len(u) <= len(b); i++ {
		ok := true
		for j := range u {
			if b[i+j] != u[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
