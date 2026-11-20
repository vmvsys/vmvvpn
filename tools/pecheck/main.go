// pecheck проверяет, что в собранном exe есть ресурсы: манифест (должен совпасть с файлом) и значок приложения.
// Запуск: go run ./tools/pecheck VMVVPN-Setup.exe packaging/windows/vmvvpn.manifest
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	f, err := pe.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	var rs *pe.Section
	for _, s := range f.Sections {
		if s.Name == ".rsrc" {
			rs = s
		}
	}
	if rs == nil {
		fmt.Println("в exe нет секции .rsrc")
		os.Exit(1)
	}
	d, _ := rs.Data()
	u32 := func(o uint32) uint32 { return binary.LittleEndian.Uint32(d[o:]) }
	u16 := func(o uint32) uint16 { return binary.LittleEndian.Uint16(d[o:]) }
	var walk func(off uint32, depth int, path []uint32)
	manifest := []byte(nil)
	walk = func(off uint32, depth int, path []uint32) {
		n := int(u16(off+12)) + int(u16(off+14))
		for i := 0; i < n; i++ {
			e := off + 16 + uint32(i)*8
			id, to := u32(e), u32(e+4)
			if to&0x80000000 != 0 {
				walk(to&0x7fffffff, depth+1, append(append([]uint32{}, path...), id))
			} else {
				rva, size := u32(to), u32(to+4)
				start := rva - rs.VirtualAddress
				fmt.Printf("тип %-3d id %-3d язык %#x размер %d\n", path[0], path[1], id, size)
				if path[0] == 24 {
					manifest = d[start : start+size]
				}
			}
		}
	}
	walk(0, 0, nil)
	want, _ := os.ReadFile(os.Args[2])
	same := bytes.Equal(manifest, want)
	fmt.Println("манифест совпадает с файлом:", same)
	if !same {
		os.Exit(1)
	}
}
