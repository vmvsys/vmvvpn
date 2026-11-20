// mkicon рисует SVG-значки в PNG и собирает многоразмерные ICO (16, 20, 24, 32, 48, 256).
// Запускается из build.sh: значки генерируются из SVG, а не рисуются вручную.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
)

var sizes = []int{16, 20, 24, 32, 48, 256}

var strokeRe = regexp.MustCompile(`stroke-width="([0-9.]+)"`)

// scaleStrokes пересчитывает толщину линий под размер: oksvg не масштабирует её вместе с рисунком.
func scaleStrokes(svg []byte, size int) []byte {
	k := float64(size) / 64
	return strokeRe.ReplaceAllFunc(svg, func(m []byte) []byte {
		v, _ := strconv.ParseFloat(string(strokeRe.FindSubmatch(m)[1]), 64)
		return []byte(fmt.Sprintf(`stroke-width="%.3f"`, v*k))
	})
}

func render(svg []byte, size int) (*image.RGBA, error) {
	icon, err := oksvg.ReadIconStream(bytes.NewReader(scaleStrokes(svg, size)))
	if err != nil {
		return nil, err
	}
	icon.SetTarget(0, 0, float64(size), float64(size))
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	scanner := rasterx.NewScannerGV(size, size, img, img.Bounds())
	icon.Draw(rasterx.NewDasher(size, size, scanner), 1)
	return img, nil
}

func writeICO(path string, pngs [][]byte) error {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, [3]uint16{0, 1, uint16(len(pngs))})
	offset := 6 + 16*len(pngs)
	for i, p := range pngs {
		sz := sizes[i]
		w := byte(sz)
		if sz >= 256 {
			w = 0
		}
		buf.Write([]byte{w, w, 0, 0})
		binary.Write(&buf, binary.LittleEndian, uint16(1))  // planes
		binary.Write(&buf, binary.LittleEndian, uint16(32)) // bit count
		binary.Write(&buf, binary.LittleEndian, uint32(len(p)))
		binary.Write(&buf, binary.LittleEndian, uint32(offset))
		offset += len(p)
	}
	for _, p := range pngs {
		buf.Write(p)
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func main() {
	dir := flag.String("dir", "assets/icons", "каталог с SVG; сюда же пишутся ICO и PNG")
	flag.Parse()
	svgs, _ := filepath.Glob(filepath.Join(*dir, "*.svg"))
	if len(svgs) == 0 {
		fmt.Fprintln(os.Stderr, "mkicon: SVG не найдены в", *dir)
		os.Exit(1)
	}
	_ = os.MkdirAll(filepath.Join(*dir, "png"), 0o755)
	for _, f := range svgs {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".svg")
		var pngs [][]byte
		for _, sz := range sizes {
			img, err := render(data, sz)
			if err != nil {
				fmt.Fprintf(os.Stderr, "mkicon: %s: %v\n", f, err)
				os.Exit(1)
			}
			var b bytes.Buffer
			if err := png.Encode(&b, img); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			pngs = append(pngs, b.Bytes())
			if sz == 256 || sz == 32 || sz == 16 {
				_ = os.WriteFile(filepath.Join(*dir, "png", fmt.Sprintf("%s-%d.png", base, sz)), b.Bytes(), 0o644)
			}
		}
		if err := writeICO(filepath.Join(*dir, base+".ico"), pngs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s.ico: размеры %v\n", base, sizes)
	}
}
