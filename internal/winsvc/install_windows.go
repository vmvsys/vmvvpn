//go:build windows

package winsvc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
)

// InstallOptions — параметры установки.
type InstallOptions struct {
	SubURL  string
	DataDir string
	Pause   bool     // ждать Enter в конце (окно, открытое через UAC, иначе сразу закроется)
	Args    []string // исходные аргументы командной строки (для перезапуска с UAC)
}

// UninstallOptions — параметры удаления.
type UninstallOptions struct {
	Purge   bool
	DataDir string
	Pause   bool
	Args    []string
}

var payload = []string{"vmvvpn.exe", "xray.exe", "wintun.dll", "geoip.dat", "geosite.dat"}

func installDirPath() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "VMVVPN")
}

// Install копирует файлы в Program Files, создаёт и запускает службу.
func Install(opt InstallOptions) error {
	if !IsElevated() {
		if opt.Pause {
			return errors.New("не удалось получить права администратора")
		}
		fmt.Println("Запрашиваю права администратора…")
		return RelaunchElevated(append(append([]string{}, opt.Args...), "--pause"))
	}
	err := doInstall(opt)
	if err != nil {
		fmt.Println("\nОШИБКА:", err)
	}
	pause(opt.Pause)
	return err
}

func doInstall(opt InstallOptions) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	srcDir := filepath.Dir(self)
	dstDir := installDirPath()

	for _, f := range payload[1:] {
		if _, err := os.Stat(filepath.Join(srcDir, f)); err != nil {
			return fmt.Errorf("рядом с vmvvpn.exe нет файла %s (положите его в ту же папку)", f)
		}
	}

	if serviceExists() {
		fmt.Println("Останавливаю действующую службу…")
		stopService()
	}

	fmt.Println("Копирую файлы в", dstDir)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	for _, f := range payload {
		src := filepath.Join(srcDir, f)
		if f == "vmvvpn.exe" {
			src = self
		}
		dst := filepath.Join(dstDir, f)
		if same(src, dst) {
			continue
		}
		if err := copyFileRetry(src, dst); err != nil {
			return fmt.Errorf("копирование %s: %w", f, err)
		}
	}

	data := opt.DataDir
	if err := os.MkdirAll(filepath.Join(data, "logs"), 0o755); err != nil {
		return err
	}
	// Доступ к настройкам (в них секретная ссылка подписки) — только SYSTEM и администраторам.
	if out, err := runRaw("icacls.exe", fmt.Sprintf(`icacls.exe "%s" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`, data)); err != nil {
		fmt.Println("Предупреждение: не удалось ограничить доступ к папке данных:", strings.TrimSpace(out))
	}

	spath := filepath.Join(data, "settings.json")
	st, err := settings.Load(spath)
	if err != nil {
		fmt.Println("settings.json повреждён, создаю заново:", err)
		st = settings.Default()
	}
	url := strings.TrimSpace(opt.SubURL)
	if url == "" && st.SubscriptionURL == "" {
		fmt.Print("\nВставьте ссылку на подписку и нажмите Enter\n(правая кнопка мыши — вставить; пустая строка — пропустить): ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		url = strings.TrimSpace(line)
	}
	if url != "" {
		l := strings.ToLower(url)
		if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
			return errors.New("ссылка подписки должна начинаться с http:// или https://")
		}
		st.SubscriptionURL = url
	}
	if err := settings.Save(spath, st); err != nil {
		return err
	}

	if st.SubscriptionURL != "" {
		fmt.Print("Проверяю подписку… ")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		body, ferr := sub.Fetch(ctx, st.SubscriptionURL)
		cancel()
		if ferr == nil {
			res, derr := sub.Decode(body)
			if derr == nil {
				fmt.Printf("найдено серверов: %d\n", len(res.Servers))
				for _, s := range res.Servers {
					fmt.Println("   •", s.String())
				}
				_ = settings.WriteFileAtomic(filepath.Join(data, "subscription.cache"), body, 0o600)
			} else {
				fmt.Println("\nПредупреждение:", derr)
			}
		} else {
			fmt.Println("\nПредупреждение:", ferr, "\nСлужба всё равно будет установлена и повторит попытку сама.")
		}
	} else {
		fmt.Println("Ссылка подписки не задана: впишите её в", spath, "и перезапустите службу.")
	}

	bin := filepath.Join(dstDir, "vmvvpn.exe")
	svcCmd := fmt.Sprintf(`"\"%s\" service"`, bin)
	if serviceExists() {
		fmt.Println("Обновляю службу…")
		if out, err := sc(fmt.Sprintf(`config %s binPath= %s start= auto`, ServiceName, svcCmd)); err != nil {
			return fmt.Errorf("sc config: %v %s", err, strings.TrimSpace(out))
		}
	} else {
		fmt.Println("Создаю службу…")
		if out, err := sc(fmt.Sprintf(`create %s binPath= %s start= auto DisplayName= "VMVVPN (VPN)"`, ServiceName, svcCmd)); err != nil {
			return fmt.Errorf("sc create: %v %s", err, strings.TrimSpace(out))
		}
	}
	_, _ = sc(fmt.Sprintf(`description %s "Держит VPN-туннель (Xray TUN) включённым"`, ServiceName))
	_, _ = sc(fmt.Sprintf(`failure %s reset= 86400 actions= restart/5000/restart/5000/restart/60000`, ServiceName))

	fmt.Println("Запускаю службу…")
	if out, err := sc("start " + ServiceName); err != nil && !strings.Contains(out, "1056") {
		return fmt.Errorf("sc start: %v %s", err, strings.TrimSpace(out))
	}
	fmt.Println("\nГотово. VPN включится сам через несколько секунд и будет запускаться вместе с Windows.")
	fmt.Println("Журналы:  ", filepath.Join(data, "logs"))
	fmt.Println("Проверка: ", filepath.Join(dstDir, "vmvvpn.exe"), "status")
	return nil
}

// Uninstall останавливает и удаляет службу.
func Uninstall(opt UninstallOptions) error {
	if !IsElevated() {
		if opt.Pause {
			return errors.New("не удалось получить права администратора")
		}
		fmt.Println("Запрашиваю права администратора…")
		return RelaunchElevated(append(append([]string{}, opt.Args...), "--pause"))
	}
	var err error
	if serviceExists() {
		fmt.Println("Останавливаю службу…")
		stopService()
		fmt.Println("Удаляю службу…")
		if out, e := sc("delete " + ServiceName); e != nil {
			err = fmt.Errorf("sc delete: %v %s", e, strings.TrimSpace(out))
		}
	} else {
		fmt.Println("Служба не установлена.")
	}
	if err == nil {
		if e := os.RemoveAll(installDirPath()); e != nil {
			fmt.Println("Не все файлы удалены из", installDirPath(), "— удалите папку вручную:", e)
		}
		if opt.Purge {
			if e := os.RemoveAll(opt.DataDir); e != nil {
				fmt.Println("Не удалось удалить", opt.DataDir, ":", e)
			}
		} else {
			fmt.Println("Настройки и журналы сохранены в", opt.DataDir, "(для удаления: uninstall --purge)")
		}
		fmt.Println("Готово.")
	} else {
		fmt.Println("\nОШИБКА:", err)
	}
	pause(opt.Pause)
	return err
}

func pause(do bool) {
	if do {
		fmt.Print("\nНажмите Enter, чтобы закрыть окно…")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

// ---------- sc.exe ----------

// runRaw запускает программу с точной командной строкой (чтобы кавычки не менялись).
func runRaw(exe, cmdline string) (string, error) {
	cmd := exec.Command(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: cmdline, HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func sc(args string) (string, error) { return runRaw("sc.exe", "sc.exe "+args) }

var stateRe = regexp.MustCompile(`:\s*\d+\s+(STOPPED|RUNNING|START_PENDING|STOP_PENDING|PAUSED|PAUSE_PENDING|CONTINUE_PENDING)`)

func serviceState() (string, bool) {
	out, err := sc("query " + ServiceName)
	if err != nil {
		return "", false
	}
	if m := stateRe.FindStringSubmatch(out); m != nil {
		return m[1], true
	}
	return "UNKNOWN", true
}

func serviceExists() bool {
	_, ok := serviceState()
	return ok
}

// ServiceState возвращает человекочитаемое состояние службы.
func ServiceState() string {
	st, ok := serviceState()
	if !ok {
		return "не установлена"
	}
	switch st {
	case "RUNNING":
		return "работает"
	case "STOPPED":
		return "остановлена"
	case "START_PENDING":
		return "запускается"
	case "STOP_PENDING":
		return "останавливается"
	}
	return st
}

func stopService() {
	_, _ = sc("stop " + ServiceName)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		st, ok := serviceState()
		if !ok || st == "STOPPED" {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// ---------- файлы ----------

func same(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

func copyFileRetry(src, dst string) error {
	var err error
	for i := 0; i < 8; i++ {
		if err = copyFile(src, dst); err == nil {
			return nil
		}
		time.Sleep(time.Second) // файл может быть ещё занят только что остановленным процессом
	}
	return err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Remove(dst)
	return os.Rename(tmp, dst)
}
