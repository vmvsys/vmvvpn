package main

import (
	"flag"

	"vmvvpn/internal/ui"
)

// cmdWindow — внутренняя команда: открывает одно окно интерфейса (запускается значком в трее
// отдельным процессом, чтобы сбой окна не убил значок).
func cmdWindow(args []string) error {
	fs := flag.NewFlagSet("window", flag.ContinueOnError)
	o := ui.WindowOptions{}
	fs.StringVar(&o.URL, "url", "", "адрес страницы")
	fs.StringVar(&o.Kind, "kind", "main", "main или popup")
	fs.IntVar(&o.X, "x", 0, "положение курсора по X")
	fs.IntVar(&o.Y, "y", 0, "положение курсора по Y")
	fs.IntVar(&o.W, "w", 460, "ширина (DIP)")
	fs.IntVar(&o.H, "h", 720, "высота (DIP)")
	fs.BoolVar(&o.Dark, "dark", false, "тёмная тема системы")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return ui.RunWindow(o)
}
