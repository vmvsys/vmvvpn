// vmvvpn — служба Windows, которая держит VPN-туннель на базе Xray (TUN) всегда включённым.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"vmvvpn/internal/guard"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/winsvc"
	"vmvvpn/internal/xcfg"
)

var version = "dev"

const usage = `VMVVPN %s — VPN-служба на базе Xray (TUN)

Команды:
  install [--sub URL]   установить и запустить службу (запросит права администратора)
  uninstall [--purge]   удалить службу (--purge: также удалить настройки и журналы)
  status                показать состояние службы и туннеля
  check                 проверить подписку и наличие файлов, не меняя систему
  config [--server N]   вывести сгенерированный конфиг Xray (для проверки: xray run -test -c файл)
  run                   запустить в этом окне, без службы (нужны права администратора)
  version               версия

Данные: %s
`

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, version, dataDir())
		os.Exit(0)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "service":
		err = cmdService()
	case "run":
		err = cmdRun()
	case "status":
		err = cmdStatus()
	case "check":
		err = cmdCheck()
	case "config":
		err = cmdConfig(args)
	case "version", "--version", "-v":
		fmt.Println("vmvvpn", version)
	case "help", "--help", "-h":
		fmt.Printf(usage, version, dataDir())
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда %q\n\n", cmd)
		fmt.Fprintf(os.Stderr, usage, version, dataDir())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}

func dataDir() string {
	if d := os.Getenv("VMVVPN_DATA"); d != "" {
		return d
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "VMVVPN")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".vmvvpn"
	}
	return filepath.Join(home, ".vmvvpn")
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func installDir() string {
	if d := os.Getenv("VMVVPN_HOME"); d != "" {
		return d
	}
	return exeDir()
}

func newGuard(tee bool) *guard.Guard {
	d := dataDir()
	_ = os.MkdirAll(filepath.Join(d, "logs"), 0o755)
	return guard.New(guard.Options{
		InstallDir: installDir(),
		DataDir:    d,
		Version:    version,
		Log:        guard.OpenLogger(filepath.Join(d, "logs", "vmvvpn.log"), tee),
	})
}

// ---------- команды ----------

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	url := fs.String("sub", "", "ссылка на подписку")
	pause := fs.Bool("pause", false, "ждать Enter в конце (внутреннее)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return winsvc.Install(winsvc.InstallOptions{SubURL: *url, DataDir: dataDir(), Pause: *pause, Args: append([]string{"install"}, args...)})
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "удалить также настройки и журналы")
	pause := fs.Bool("pause", false, "ждать Enter в конце (внутреннее)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return winsvc.Uninstall(winsvc.UninstallOptions{Purge: *purge, DataDir: dataDir(), Pause: *pause, Args: append([]string{"uninstall"}, args...)})
}

func cmdService() error {
	return winsvc.Run(winsvc.ServiceName, func(ctx context.Context) error {
		newGuard(false).Run(ctx)
		return nil
	})
}

func cmdRun() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	newGuard(true).Run(ctx)
	return nil
}

func cmdStatus() error {
	fmt.Println("Служба:", winsvc.ServiceState())
	data, err := os.ReadFile(filepath.Join(dataDir(), "state.json"))
	if err != nil {
		fmt.Println("Состояние: файла state.json пока нет")
		return nil
	}
	var st guard.State
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("state.json повреждён: %w", err)
	}
	yes := func(b bool) string {
		if b {
			return "да"
		}
		return "нет"
	}
	fmt.Println("Версия:          ", st.Version)
	fmt.Println("Xray запущен:    ", yes(st.Running))
	fmt.Println("Туннель отвечает:", yes(st.Healthy))
	fmt.Println("Сервер:          ", st.Server, st.Address)
	fmt.Println("Серверов в списке:", st.Servers)
	if !st.Since.IsZero() {
		fmt.Println("Работает с:      ", st.Since.Local().Format("2006-01-02 15:04:05"))
	}
	if !st.LastRefresh.IsZero() {
		fmt.Println("Подписка обновлена:", st.LastRefresh.Local().Format("2006-01-02 15:04:05"))
	}
	if st.LastError != "" {
		fmt.Println("Последняя ошибка:", st.LastError)
	}
	if time.Since(st.Updated) > 2*time.Minute {
		fmt.Println("(данные устарели — служба, вероятно, не работает)")
	}
	fmt.Println("Журналы:         ", filepath.Join(dataDir(), "logs"))
	return nil
}

func cmdCheck() error {
	ok := true
	fail := func(format string, a ...any) {
		ok = false
		fmt.Printf("  ✗ "+format+"\n", a...)
	}
	good := func(format string, a ...any) { fmt.Printf("  ✓ "+format+"\n", a...) }

	fmt.Println("Файлы в", installDir())
	files := []string{"xray.exe", "wintun.dll", "geoip.dat", "geosite.dat"}
	if runtime.GOOS != "windows" {
		files = []string{"xray", "geoip.dat", "geosite.dat"}
	}
	for _, f := range files {
		if _, err := os.Stat(filepath.Join(installDir(), f)); err != nil {
			fail("нет файла %s", f)
		} else {
			good("%s", f)
		}
	}

	spath := filepath.Join(dataDir(), "settings.json")
	fmt.Println("Настройки:", spath)
	s, err := settings.Load(spath)
	if err != nil {
		fail("%v", err)
		s = settings.Default()
	} else {
		good("settings.json прочитан")
	}

	switch {
	case s.SubscriptionURL != "":
		fmt.Println("Подписка:", sub.MaskURL(s.SubscriptionURL))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		body, err := sub.Fetch(ctx, s.SubscriptionURL)
		cancel()
		if err != nil {
			fail("не удалось скачать: %v", err)
			break
		}
		res, err := sub.Decode(body)
		if err != nil {
			fail("не удалось разобрать: %v", err)
			break
		}
		good("серверов: %d", len(res.Servers))
		for _, sv := range res.Servers {
			fmt.Println("      •", sv.String())
		}
		for _, sk := range res.Skipped {
			fmt.Println("      пропущено:", sk)
		}
		if len(res.Servers) == 0 {
			fail("в подписке нет подходящих серверов (нужен vless://)")
		}
	case len(s.Links) > 0:
		good("ссылок в settings.json: %d", len(s.Links))
	default:
		fail("не задан subscription_url")
	}

	if !ok {
		return fmt.Errorf("есть проблемы, см. выше")
	}
	fmt.Println("Всё в порядке.")
	return nil
}

func cmdConfig(args []string) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	n := fs.Int("server", 0, "номер сервера в списке (с 0)")
	method := fs.Bool("method-key", false, "использовать ключ method вместо network")
	noGeo := fs.Bool("no-geo", false, "не использовать geoip/geosite")
	file := fs.String("sub-file", "", "взять подписку из файла вместо скачивания")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := settings.Load(filepath.Join(dataDir(), "settings.json"))
	if err != nil {
		return err
	}
	var servers []sub.Server
	switch {
	case *file != "":
		body, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		res, err := sub.Decode(body)
		if err != nil {
			return err
		}
		servers = res.Servers
	case s.SubscriptionURL != "":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		body, err := sub.Fetch(ctx, s.SubscriptionURL)
		if err != nil {
			return err
		}
		res, err := sub.Decode(body)
		if err != nil {
			return err
		}
		servers = res.Servers
	default:
		for _, l := range s.Links {
			if sv, err := sub.ParseLink(l); err == nil {
				servers = append(servers, sv)
			}
		}
	}
	if len(servers) == 0 {
		return fmt.Errorf("серверов нет")
	}
	if *n < 0 || *n >= len(servers) {
		return fmt.Errorf("сервер %d не существует (всего %d)", *n, len(servers))
	}
	srv := servers[*n]
	connect := srv.Address
	p := guard.ParamsFrom(s, srv, connect)
	p.UseMethodKey = *method
	p.NoGeo = *noGeo
	data, err := xcfg.Build(p)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "# сервер:", srv.String())
	fmt.Println(strings.TrimSpace(string(data)))
	return nil
}
