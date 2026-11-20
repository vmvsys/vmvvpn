// vmvvpn — служба Windows, которая держит VPN-туннель на базе Xray (TUN) всегда включённым.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"vmvvpn/internal/api"
	"vmvvpn/internal/guard"
	"vmvvpn/internal/installer"
	"vmvvpn/internal/payload"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/winsvc"
	"vmvvpn/internal/xcfg"
)

var version = "dev"

const usage = `VMVVPN %s — VPN-служба на базе Xray (TUN)

Команды:
  install               установить (обычно: двойной клик по VMVVPN-Setup.exe)
  uninstall [--purge]   удалить (--purge: вместе с настройками и журналами)
  ui [--show]           значок в трее и окно приложения
  status                показать состояние службы и туннеля
  rules check <файл|URL> показать, что применится из конфига Shadowrocket (vmvvpn rules check --help)
  check                 проверить подписку и наличие файлов, не меняя систему
  config [--server N]   вывести сгенерированный конфиг Xray (для проверки: xray run -test -c файл)
  run                   запустить в этом окне, без службы (нужны права администратора)
  version               версия

Данные: %s
`

func main() {
	attachConsole()
	if len(os.Args) < 2 {
		os.Exit(report(cmdDefault()))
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
	case "ui":
		err = cmdUI(args)
	case "window":
		err = cmdWindow(args)
	case "run":
		err = cmdRun()
	case "status":
		err = cmdStatus()
	case "rules":
		err = cmdRules(args)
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
	os.Exit(report(err))
}

func report(err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintln(os.Stderr, "Ошибка:", err)
	return 1
}

// cmdDefault — двойной клик по exe. Из папки установки открывает приложение,
// иначе устанавливает (если в exe встроены файлы Xray).
func cmdDefault() error {
	if runtime.GOOS != "windows" {
		fmt.Printf(usage, version, dataDir())
		return nil
	}
	if installer.RunningFromInstallDir() {
		return cmdUI([]string{"--show"})
	}
	if payload.Available() {
		return installer.Setup(version)
	}
	installer.MessageBox("VMVVPN", "Это сборка для разработки: в ней нет встроенных файлов Xray.\nСобирайте установщик командой ./build.sh", true)
	return fmt.Errorf("нет встроенных файлов")
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	do := fs.Bool("do", false, "выполнить установку (с правами администратора)")
	result := fs.String("result", "", "файл для сообщения об ошибке (внутреннее)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *do {
		return installer.DoInstall(version, *result)
	}
	return installer.Setup(version)
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	do := fs.Bool("do", false, "выполнить удаление (с правами администратора)")
	purge := fs.Bool("purge", false, "удалить также настройки и журналы")
	keep := fs.Bool("keep", false, "сохранить настройки и журналы (без вопроса)")
	result := fs.String("result", "", "файл для сообщения об ошибке (внутреннее)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *do {
		return installer.DoUninstall(*purge, *result)
	}
	return installer.Uninstall(*purge, !*purge && !*keep)
}

func dataDir() string { return installer.DataDir() }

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

func cmdService() error {
	return winsvc.Run(func(ctx context.Context, ev winsvc.Events) error {
		g := newGuard(false)
		g.SetResume(ev.Resume)
		go func() {
			if err := api.Serve(ctx, dataDir(), api.Handler(g, version), g.Logf); err != nil {
				g.Logf("API управления не запустился: %v", err)
			}
		}()
		g.Run(ctx)
		return nil
	})
}

func cmdRun() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g := newGuard(true)
	go func() {
		if err := api.Serve(ctx, dataDir(), api.Handler(g, version), g.Logf); err != nil {
			g.Logf("API управления не запустился: %v", err)
		}
	}()
	g.Run(ctx)
	return nil
}

func cmdStatus() error {
	fmt.Println("Служба:", winsvc.StateText())
	st, err := fetchState()
	if err != nil {
		fmt.Println("Состояние: служба не отвечает (", err, ")")
		return nil
	}
	yes := func(b bool) string {
		if b {
			return "да"
		}
		return "нет"
	}
	phase := map[string]string{"off": "выключено", "connecting": "подключается", "on": "включено", "error": "ошибка"}[st.Phase]
	fmt.Println("Версия:           ", st.Version)
	fmt.Println("Состояние:        ", phase)
	fmt.Println("Xray запущен:     ", yes(st.Running))
	fmt.Println("Туннель отвечает: ", yes(st.Healthy))
	if st.UDP != "" {
		fmt.Println("UDP через туннель:", map[string]string{"ok": "работает", "fail": "не проходит"}[st.UDP])
	}
	fmt.Println("Сервер:           ", st.Server)
	fmt.Println("Серверов в списке:", st.Servers)
	if !st.Since.IsZero() && st.Running {
		fmt.Println("Работает с:       ", st.Since.Local().Format("2006-01-02 15:04:05"))
	}
	if !st.LastRefresh.IsZero() {
		fmt.Println("Подписка обновлена:", st.LastRefresh.Local().Format("2006-01-02 15:04:05"))
	}
	if st.SubError != "" {
		fmt.Println("Подписка:         ", st.SubError)
	}
	if st.Rules.URLSet {
		fmt.Println("Правила:          ", st.Rules.Summary)
		if st.Rules.LastError != "" {
			fmt.Println("  замечание:      ", st.Rules.LastError)
		}
	}
	if st.LastError != "" {
		fmt.Println("Последняя ошибка: ", st.LastError)
	}
	fmt.Println("Журналы:          ", filepath.Join(dataDir(), "logs"))
	return nil
}

// fetchState спрашивает состояние у службы через её канал; если нельзя (нет прав или службы), читает state.json.
func fetchState() (guard.State, error) {
	var st guard.State
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://vmvvpn/state", nil)
	resp, err := api.Client(dataDir()).Do(req)
	if err == nil {
		defer resp.Body.Close()
		if err = json.NewDecoder(resp.Body).Decode(&st); err == nil {
			return st, nil
		}
	}
	data, rerr := os.ReadFile(filepath.Join(dataDir(), "state.json"))
	if rerr != nil {
		return st, err
	}
	if jerr := json.Unmarshal(data, &st); jerr != nil {
		return st, jerr
	}
	return st, nil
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
	p := guard.ParamsFrom(s, srv, connect, nil)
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
