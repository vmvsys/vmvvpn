package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ServiceCall — обращение к службе (через канал): метод, путь вида "/state", тело.
type ServiceCall func(ctx context.Context, method, path string, body []byte) ([]byte, error)

// DiagDomains — сайты, которые диагностика проверяет по правилам и пробует открыть напрямую по IPv4 и IPv6.
var DiagDomains = []string{"yandex.ru", "vk.com", "apple.com", "max.ru", "whoer.net"}

var (
	urlRe   = regexp.MustCompile(`(?i)(https?://[^/\s"'<>]+)/[^\s"'<>]*`)
	emailRe = regexp.MustCompile(`([\w.+-]{0,2})[\w.+-]*@([\w-]+(?:\.[\w-]+)+)`)
)

func redact(s string) string {
	s = urlRe.ReplaceAllString(s, "$1/…")
	return emailRe.ReplaceAllString(s, "$1***@$2")
}

// cmdResult — вывод одной команды.
type cmdResult struct {
	title string
	out   string
}

func runCmd(ctx context.Context, title string, name string, args ...string) cmdResult {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		text += fmt.Sprintf("\n[команда завершилась с ошибкой: %v]", err)
	}
	return cmdResult{title: title, out: text}
}

func curlArgs(family, host string) []string {
	return []string{family, "-sS", "--connect-timeout", "6", "-m", "12", "-o", os.DevNull, "-w",
		"http=%{http_code} ip=%{remote_ip} соединение=%{time_connect}с tls=%{time_appconnect}с всего=%{time_total}с\n",
		"https://" + host + "/"}
}

// CollectDiagnostics собирает отчёт для разбора неполадок: состояние, правила для типичных сайтов,
// результаты настоящих запросов по IPv4/IPv6, DNS, сеть и хвосты журналов. Ссылки и почта маскируются.
func CollectDiagnostics(ctx context.Context, version string, call ServiceCall) string {
	var b strings.Builder
	section := func(title string) { fmt.Fprintf(&b, "\n\n===== %s =====\n", title) }
	fmt.Fprintf(&b, "VMVVPN %s, %s/%s, %s", version, runtime.GOOS, runtime.GOARCH, time.Now().Format("2006-01-02 15:04:05 MST"))

	get := func(path string) string {
		out, err := call(ctx, "GET", path, nil)
		if err != nil {
			return "[нет ответа службы: " + err.Error() + "]"
		}
		return string(out)
	}

	section("Состояние службы")
	var st map[string]any
	if json.Unmarshal([]byte(get("/state")), &st) == nil {
		delete(st, "rules") // подробный отчёт по правилам — ниже, в сокращении
		pretty, _ := json.MarshalIndent(st, "", "  ")
		b.WriteString(redact(string(pretty)))
	} else {
		b.WriteString(redact(get("/state")))
	}

	section("Настройки (только адреса сайтов)")
	var set map[string]any
	if json.Unmarshal([]byte(get("/settings")), &set) == nil {
		for _, k := range []string{"subscription_url", "rules_url"} {
			if v, _ := set[k].(string); v != "" {
				set[k] = urlRe.ReplaceAllString(v, "$1/…")
			}
		}
		pretty, _ := json.MarshalIndent(set, "", "  ")
		b.WriteString(string(pretty))
	}

	section("Куда пойдут сайты по правилам")
	for _, d := range DiagDomains {
		body, _ := json.Marshal(map[string]string{"input": d})
		out, err := call(ctx, "POST", "/explain", body)
		var ex struct {
			Text  string `json:"text"`
			Error string `json:"error"`
		}
		if err != nil {
			fmt.Fprintf(&b, "%s: нет ответа службы\n\n", d)
			continue
		}
		_ = json.Unmarshal(out, &ex)
		if ex.Text == "" {
			ex.Text = ex.Error
		}
		fmt.Fprintf(&b, "%s\n\n", ex.Text)
	}

	// настоящие запросы и сетевые команды выполняются параллельно, вывод печатается в заданном порядке
	type job = struct {
		title string
		name  string
		args  []string
	}
	var jobs []job
	for _, d := range DiagDomains {
		jobs = append(jobs, job{"curl IPv4 → " + d, "curl", curlArgs("-4", d)}, job{"curl IPv6 → " + d, "curl", curlArgs("-6", d)})
	}
	jobs = append(jobs,
		job{"nslookup yandex.ru (A)", "nslookup", []string{"yandex.ru"}},
		job{"nslookup AAAA yandex.ru", "nslookup", []string{"-type=AAAA", "yandex.ru"}},
	)
	jobs = append(jobs, platformJobs()...)
	results := make([]cmdResult, len(jobs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, j job) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = runCmd(ctx, j.title, j.name, j.args...)
		}(i, j)
	}
	wg.Wait()
	for _, r := range results {
		section(r.title)
		b.WriteString(redact(r.out))
	}

	section("Журнал значка (автозапуск, закрепление в трее)")
	if raw, err := os.ReadFile(uiLogPath()); err == nil {
		lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
		if len(lines) > 80 {
			lines = lines[len(lines)-80:]
		}
		b.WriteString(redact(strings.Join(lines, "\n")))
	} else {
		b.WriteString("[файла нет: значок ещё не запускался с этой версией]")
	}

	section("Журнал службы (последние строки)")
	b.WriteString(redact(get("/log?lines=400")))
	section("Журнал Xray (последние строки)")
	b.WriteString(redact(get("/log?lines=400&file=xray")))
	b.WriteString("\n")
	return b.String()
}

// SaveDiagnostics пишет отчёт на рабочий стол и возвращает путь к файлу.
func SaveDiagnostics(ctx context.Context, version string, call ServiceCall) (string, error) {
	text := CollectDiagnostics(ctx, version, call)
	dir := desktopDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "VMVVPN-diagnostics-"+time.Now().Format("20060102-1504")+".txt")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return "", err
	}
	revealFile(path)
	return path, nil
}
