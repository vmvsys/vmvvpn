package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"vmvvpn/internal/api"
	"vmvvpn/internal/ui"
)

// cmdUI запускает значок в трее и окно. С --mock поднимает только веб-интерфейс с заглушкой службы:
// его можно открыть в браузере на любой ОС и проверить вёрстку.
func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	mock := fs.Bool("mock", false, "веб-интерфейс с заглушкой службы (для проверки вёрстки в браузере)")
	show := fs.Bool("show", false, "сразу открыть окно")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mock {
		m := ui.NewMock()
		s := ui.NewServer(api.Handler(m, version), version, "mock", ui.SystemEnv)
		s.OnRequest = m.Watch
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Println("Макет интерфейса:")
		fmt.Println("  главное окно:", s.URL("/", nil))
		fmt.Println("  у трея:      ", s.URL("/popup.html", nil))
		fmt.Println("Параметры: state=on|off|connecting|retry|error|unconfigured|udpfail, theme=dark|light, view=settings, mica=1")
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		return nil
	}
	if runtime.GOOS != "windows" {
		return fmt.Errorf("значок в трее работает только в Windows; для проверки вёрстки: vmvvpn ui --mock")
	}
	return ui.RunTray(ui.TrayOptions{Version: version, DataDir: dataDir(), Show: *show})
}
