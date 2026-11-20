// mkpayload собирает internal/payload/files/payload.zip из файлов Xray и Wintun (вызывается из build.sh).
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"vmvvpn/internal/payload"
)

func main() {
	dir := flag.String("dir", "", "каталог с файлами")
	out := flag.String("out", "", "куда записать payload.zip")
	version := flag.String("version", "dev", "версия VMVVPN")
	xray := flag.String("xray", "", "версия Xray-core")
	wintun := flag.String("wintun", "", "версия Wintun")
	flag.Parse()
	names := append([]string{}, payload.Required...)
	names = append(names, "LICENSE-Xray.txt", "LICENSE-Wintun.txt")
	data, err := payload.Build(*dir, names, *version, *xray, *wintun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkpayload:", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "mkpayload:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "mkpayload:", err)
		os.Exit(1)
	}
	fmt.Printf("payload.zip: %d КБ, файлов: %d\n", len(data)/1024, len(names))
}
