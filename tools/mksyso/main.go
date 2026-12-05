// mksyso собирает COFF-объект .syso с ресурсами Windows (манифест и значок приложения) для линковки в exe.
// Свой небольшой генератор вместо внешней утилиты: код короткий и его можно прочитать целиком.
//
// Формат: https://learn.microsoft.com/windows/win32/debug/pe-format#the-rsrc-section
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
	lang        = 0x0409
)

type resource struct {
	typ, id uint32
	data    []byte
}

// ParseICO разбирает ICO и возвращает изображения (в том числе PNG) и заголовки их записей.
type icoEntry struct {
	w, h, colors, reserved byte
	planes, bits           uint16
	data                   []byte
}

func parseICO(b []byte) ([]icoEntry, error) {
	if len(b) < 6 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil, errors.New("это не ICO")
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	var out []icoEntry
	for i := 0; i < n; i++ {
		e := b[6+16*i:]
		if len(e) < 16 {
			return nil, errors.New("ICO повреждён")
		}
		size := int(binary.LittleEndian.Uint32(e[8:]))
		off := int(binary.LittleEndian.Uint32(e[12:]))
		if off+size > len(b) {
			return nil, errors.New("ICO повреждён")
		}
		out = append(out, icoEntry{e[0], e[1], e[2], e[3], binary.LittleEndian.Uint16(e[4:]), binary.LittleEndian.Uint16(e[6:]), b[off : off+size]})
	}
	return out, nil
}

type dataEntry struct {
	data []byte
	off  uint32 // смещение данных внутри секции
}

// build собирает секцию .rsrc: каталог «тип → имя → язык» и данные; возвращает секцию и смещения полей RVA для перемещений.
func build(res []resource) (section []byte, relocs []uint32) {
	sort.Slice(res, func(i, j int) bool {
		if res[i].typ != res[j].typ {
			return res[i].typ < res[j].typ
		}
		return res[i].id < res[j].id
	})
	// группировка: тип → список ресурсов
	var types []uint32
	byType := map[uint32][]resource{}
	for _, r := range res {
		if _, ok := byType[r.typ]; !ok {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}

	dirSize := func(n int) uint32 { return uint32(16 + 8*n) }
	// размеры дерева
	total := dirSize(len(types))
	for _, t := range types {
		total += dirSize(len(byType[t]))
		total += dirSize(1) * uint32(len(byType[t])) // каталог языка у каждого ресурса
	}
	total += 16 * uint32(len(res)) // записи данных
	var buf bytes.Buffer
	w := func(v any) { binary.Write(&buf, binary.LittleEndian, v) }

	// расстановка смещений
	typeDirOff := dirSize(len(types))
	nameDirOff := map[uint32]uint32{}
	cur := typeDirOff
	for _, t := range types {
		nameDirOff[t] = cur
		cur += dirSize(len(byType[t]))
	}
	langDirOff := map[[2]uint32]uint32{}
	for _, t := range types {
		for _, r := range byType[t] {
			langDirOff[[2]uint32{t, r.id}] = cur
			cur += dirSize(1)
		}
	}
	entryOff := map[[2]uint32]uint32{}
	for _, t := range types {
		for _, r := range byType[t] {
			entryOff[[2]uint32{t, r.id}] = cur
			cur += 16
		}
	}
	dataOff := cur // данные начинаются сразу после дерева (выравнивание по 4)
	dataAt := map[[2]uint32]uint32{}
	for _, t := range types {
		for _, r := range byType[t] {
			dataAt[[2]uint32{t, r.id}] = dataOff
			dataOff += uint32((len(r.data) + 3) &^ 3)
		}
	}

	dir := func(entries int) {
		w(uint32(0))
		w(uint32(0))
		w(uint16(0))
		w(uint16(0))
		w(uint16(0))
		w(uint16(entries))
	}
	// корень
	dir(len(types))
	for _, t := range types {
		w(t)
		w(0x80000000 | nameDirOff[t])
	}
	for _, t := range types {
		dir(len(byType[t]))
		for _, r := range byType[t] {
			w(r.id)
			w(0x80000000 | langDirOff[[2]uint32{t, r.id}])
		}
	}
	for _, t := range types {
		for _, r := range byType[t] {
			dir(1)
			w(uint32(lang))
			w(entryOff[[2]uint32{t, r.id}])
		}
	}
	for _, t := range types {
		for _, r := range byType[t] {
			relocs = append(relocs, uint32(buf.Len())) // поле OffsetToData — RVA, исправляется компоновщиком
			w(dataAt[[2]uint32{t, r.id}])
			w(uint32(len(r.data)))
			w(uint32(0)) // CodePage
			w(uint32(0))
		}
	}
	for _, t := range types {
		for _, r := range byType[t] {
			buf.Write(r.data)
			for pad := (4 - len(r.data)%4) % 4; pad > 0; pad-- {
				buf.WriteByte(0)
			}
		}
	}
	_ = total
	return buf.Bytes(), relocs
}

func coff(section []byte, relocs []uint32) []byte {
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	secOff := uint32(20 + 40)
	relocOff := secOff + uint32(len(section))
	symOff := relocOff + uint32(10*len(relocs))
	// IMAGE_FILE_HEADER
	w(uint16(0x8664))
	w(uint16(1))
	w(uint32(0))
	w(symOff)
	w(uint32(1))
	w(uint16(0))
	w(uint16(0))
	// IMAGE_SECTION_HEADER
	b.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	w(uint32(0))
	w(uint32(0))
	w(uint32(len(section)))
	w(secOff)
	w(relocOff)
	w(uint32(0))
	w(uint16(len(relocs)))
	w(uint16(0))
	w(uint32(0x40000040)) // данные, инициализированные, только чтение
	b.Write(section)
	for _, r := range relocs {
		w(r)
		w(uint32(0))    // символ .rsrc
		w(uint16(0x03)) // IMAGE_REL_AMD64_ADDR32NB
	}
	// таблица символов: один символ — секция .rsrc
	b.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	w(uint32(0))
	w(int16(1))
	w(uint16(0))
	w(uint8(3)) // IMAGE_SYM_CLASS_STATIC
	w(uint8(0))
	w(uint32(4)) // таблица строк: только размер
	return b.Bytes()
}

func main() {
	icoPath := flag.String("ico", "", "значок приложения (.ico)")
	manifest := flag.String("manifest", "", "манифест (.manifest)")
	version := flag.String("version", "", "метка версии ДДММГГЧЧММ")
	out := flag.String("o", "", "выходной .syso")
	flag.Parse()
	if *out == "" || *manifest == "" {
		fmt.Fprintln(os.Stderr, "использование: mksyso -manifest файл -ico файл -o файл.syso")
		os.Exit(2)
	}
	var res []resource
	mb, err := os.ReadFile(*manifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mksyso:", err)
		os.Exit(1)
	}
	res = append(res, resource{rtManifest, 1, mb})
	if *version != "" {
		res = append(res, resource{rtVersion, 1, versionResource(*version)})
	}
	if *icoPath != "" {
		ib, err := os.ReadFile(*icoPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mksyso:", err)
			os.Exit(1)
		}
		entries, err := parseICO(ib)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mksyso:", err)
			os.Exit(1)
		}
		var grp bytes.Buffer
		binary.Write(&grp, binary.LittleEndian, [3]uint16{0, 1, uint16(len(entries))})
		for i, e := range entries {
			id := uint16(i + 1)
			res = append(res, resource{rtIcon, uint32(id), e.data})
			grp.Write([]byte{e.w, e.h, e.colors, e.reserved})
			binary.Write(&grp, binary.LittleEndian, e.planes)
			binary.Write(&grp, binary.LittleEndian, e.bits)
			binary.Write(&grp, binary.LittleEndian, uint32(len(e.data)))
			binary.Write(&grp, binary.LittleEndian, id)
		}
		res = append(res, resource{rtGroupIcon, 1, grp.Bytes()})
	}
	sec, relocs := build(res)
	if err := os.WriteFile(*out, coff(sec, relocs), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "mksyso:", err)
		os.Exit(1)
	}
	fmt.Printf("%s: ресурсов %d\n", *out, len(res))
}
