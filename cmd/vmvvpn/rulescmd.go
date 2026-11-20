package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vmvvpn/internal/netfetch"
	"vmvvpn/internal/rules"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/xcfg"
)

const rulesUsage = `Использование: vmvvpn rules test <файл|URL> <домен|IP|домен=IP>...
  Показывает, куда пойдёт трафик к домену или IP по правилам конфига и по какой строке.

Использование: vmvvpn rules check [--all] [--json] [--test] <файл|URL>

  Показывает, что применится из конфига Shadowrocket, что пропущено (с номерами строк)
  и сгенерированный блок routing для Xray.
    --all    показать все замечания (по умолчанию первые 40)
    --json   вывести routing/dns целиком, без сокращений
    --test   собрать полный конфиг Xray и проверить его командой «xray run -test»
`

func cmdRules(args []string) error {
	if len(args) > 0 && args[0] == "test" {
		return cmdRulesTest(args[1:])
	}
	if len(args) == 0 || args[0] != "check" {
		fmt.Print(rulesUsage)
		return fmt.Errorf("нужна подкоманда check или test")
	}
	fs := flag.NewFlagSet("rules check", flag.ContinueOnError)
	all := fs.Bool("all", false, "показать все замечания")
	full := fs.Bool("json", false, "вывести routing без сокращений")
	test := fs.Bool("test", false, "проверить конфиг командой xray run -test")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fmt.Print(rulesUsage)
		return fmt.Errorf("укажите файл или ссылку")
	}
	src := fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var text []byte
	var err error
	if strings.HasPrefix(strings.ToLower(src), "http://") || strings.HasPrefix(strings.ToLower(src), "https://") {
		text, err = netfetch.Get(ctx, src, netfetch.Options{MaxBytes: 16 << 20})
		if err != nil {
			return fmt.Errorf("не удалось скачать конфиг: %w", err)
		}
	} else if text, err = os.ReadFile(src); err != nil {
		return err
	}

	fetch := rules.FetcherFunc(func(ctx context.Context, url string) ([]byte, bool, error) {
		b, err := netfetch.Get(ctx, url, netfetch.Options{MaxBytes: 16 << 20})
		return b, false, err
	})
	opt := rules.Options{IPv6Block: true, BlockQUIC: true, FallbackDNS: []string{"1.1.1.1", "8.8.8.8"}}
	if codes, err := rules.LoadGeoIPCodes(filepath.Join(installDir(), "geoip.dat")); err == nil {
		opt.GeoIPKnown = func(c string) bool { return codes[c] }
	}
	c, err := rules.Build(ctx, string(text), fetch, opt)
	if err != nil {
		return err
	}

	fmt.Print(c.Report.Text(*all))
	fmt.Printf("\nОтдельных правил Xray: %d, итоговая политика (FINAL): %s, перехват DNS: %v\n", len(c.Rules), c.Final, c.DNSHijack)
	fmt.Println("\n=== routing.rules ===")
	view := map[string]any{"rules": c.Rules}
	if c.DNS != nil {
		view["dns"] = c.DNS
	}
	if !*full {
		view = abbreviate(view).(map[string]any)
	}
	out, _ := json.MarshalIndent(view, "", "  ")
	fmt.Println(string(out))

	if *test {
		return xrayTestRules(ctx, c)
	}
	return nil
}

// abbreviate сокращает длинные списки для вывода: первые 5 элементов и «… ещё N».
func abbreviate(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = abbreviate(x)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = abbreviate(x)
		}
		return out
	case []string:
		if len(t) > 6 {
			cut := make([]any, 0, 7)
			for _, s := range t[:5] {
				cut = append(cut, s)
			}
			return append(cut, fmt.Sprintf("… ещё %d", len(t)-5))
		}
		return t
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = abbreviate(x)
		}
		return out
	}
	return v
}

func findXray() (bin, assets string) {
	if b := os.Getenv("XRAY_BIN"); b != "" {
		return b, firstNonEmpty(os.Getenv("XRAY_ASSETS"), filepath.Dir(b))
	}
	name := "xray"
	if filepath.Ext(os.Args[0]) == ".exe" {
		name = "xray.exe"
	}
	for _, d := range []string{installDir(), "deps/cache/xray-mac", "../deps/cache/xray-mac"} {
		if _, err := os.Stat(filepath.Join(d, name)); err == nil {
			a := firstNonEmpty(os.Getenv("XRAY_ASSETS"), d)
			if _, err := os.Stat(filepath.Join(a, "geoip.dat")); err != nil {
				for _, alt := range []string{"deps/cache/xray-win", "../deps/cache/xray-win"} {
					if _, err := os.Stat(filepath.Join(alt, "geoip.dat")); err == nil {
						a = alt
					}
				}
			}
			return filepath.Join(d, name), a
		}
	}
	return "", ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// xrayTestRules собирает полный конфиг с фиктивным сервером и проверяет его настоящим Xray.
func xrayTestRules(ctx context.Context, c *rules.Compiled) error {
	bin, assets := findXray()
	if bin == "" {
		return fmt.Errorf("xray не найден (задайте XRAY_BIN)")
	}
	srv, err := sub.ParseLink("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=reality&pbk=wyrTc-dGaBvkzL1GmgYqrcwPKHuiFxUeD1dnzHFRHE8&sid=ab12&sni=www.example.com&flow=xtls-rprx-vision#check")
	if err != nil {
		return err
	}
	data, err := xcfg.Build(xcfg.Params{Server: srv, Rules: c, TunDNS: []string{"1.1.1.1", "8.8.8.8"}, LogLevel: "warning"})
	if err != nil {
		return err
	}
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("vmvvpn-check-%d.json", os.Getpid()))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	start := time.Now()
	cmd := exec.CommandContext(ctx, bin, "run", "-test", "-c", tmp)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	outb, err := cmd.CombinedOutput()
	fmt.Printf("\n=== xray run -test (%s, %d КБ конфиг, %s) ===\n%s\n", bin, len(data)/1024, time.Since(start).Round(time.Millisecond), strings.TrimSpace(string(outb)))
	if err != nil {
		return fmt.Errorf("Xray отклонил конфиг: %w", err)
	}
	return nil
}

// loadRules читает конфиг (файл или ссылка), скачивает списки и компилирует правила так же, как служба.
func loadRules(ctx context.Context, src string) (*rules.Compiled, error) {
	var text []byte
	var err error
	if strings.HasPrefix(strings.ToLower(src), "http://") || strings.HasPrefix(strings.ToLower(src), "https://") {
		text, err = netfetch.Get(ctx, src, netfetch.Options{MaxBytes: 16 << 20})
		if err != nil {
			return nil, fmt.Errorf("не удалось скачать конфиг: %w", err)
		}
	} else if text, err = os.ReadFile(src); err != nil {
		return nil, err
	}
	fetch := rules.FetcherFunc(func(ctx context.Context, url string) ([]byte, bool, error) {
		b, err := netfetch.Get(ctx, url, netfetch.Options{MaxBytes: 16 << 20})
		return b, false, err
	})
	opt := rules.Options{IPv6Block: true, BlockQUIC: true, FallbackDNS: []string{"1.1.1.1", "8.8.8.8"}}
	if codes, err := rules.LoadGeoIPCodes(filepath.Join(installDir(), "geoip.dat")); err == nil {
		opt.GeoIPKnown = func(c string) bool { return codes[c] }
	}
	return rules.Build(ctx, string(text), fetch, opt)
}

func cmdRulesTest(args []string) error {
	if len(args) < 2 {
		fmt.Print(rulesUsage)
		return fmt.Errorf("укажите конфиг и хотя бы один домен или IP")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c, err := loadRules(ctx, args[0])
	if err != nil {
		return err
	}
	geo := rules.LoadGeoIP(filepath.Join(installDir(), "geoip.dat"))
	for _, in := range args[1:] {
		in, forced, _ := strings.Cut(in, "=") // домен=IP: проверить с заданным адресом, не спрашивая DNS
		t, err := rules.ParseTarget(in)
		if err != nil {
			fmt.Printf("%s: %v\n\n", in, err)
			continue
		}
		if ip, perr := netip.ParseAddr(forced); perr == nil {
			t.IPs = []netip.Addr{ip}
		}
		resolveErr := t.Resolve(ctx)
		ex := c.Explain(t, geo)
		if resolveErr != nil {
			ex.Notes = append([]string{"DNS не определил адрес: " + resolveErr.Error()}, ex.Notes...)
		}
		fmt.Println(ex.Text())
		fmt.Println("────────")
	}
	return nil
}
