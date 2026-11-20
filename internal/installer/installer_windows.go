//go:build windows

package installer

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vmvvpn/internal/payload"
	"vmvvpn/internal/settings"
	"vmvvpn/internal/winsvc"
)

const (
	detachedProcess     = 0x00000008
	createNewProcGroup  = 0x00000200
	createNoWindow      = 0x08000000
	mbOK                = 0x0
	mbIconError         = 0x10
	mbIconInfo          = 0x40
	mbYesNoCancel       = 0x3
	idYes               = 6
	idNo                = 7
	runKeyPath          = `Software\Microsoft\Windows\CurrentVersion\Run`
	startMenuShortcutFn = "VMVVPN.lnk"
)

// MessageBox показывает окно сообщения.
func MessageBox(title, text string, errorIcon bool) {
	flags := uint32(mbOK | mbIconInfo)
	if errorIcon {
		flags = mbOK | mbIconError
	}
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	windows.MessageBox(0, t, c, flags|0x10000) // MB_SETFOREGROUND
}

func ask(title, text string) int {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	r, _ := windows.MessageBox(0, t, c, mbYesNoCancel|0x20|0x10000) // знак вопроса
	return int(r)
}

// IsInstalled — установлена ли программа (файл на месте и служба зарегистрирована).
func IsInstalled() bool {
	if _, err := os.Stat(InstalledExe()); err != nil {
		return false
	}
	return winsvc.Exists()
}

func installedVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, UninstallKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("DisplayVersion")
	return v
}

// ---------- запуск пользователем (без прав администратора) ----------

// Setup вызывается двойным кликом по VMVVPN-Setup.exe. Если нужна установка или обновление,
// один раз запрашивает UAC; затем запускает значок и окно от имени пользователя.
func Setup(version string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if IsInstalled() && installedVersion() == version {
		// уже установлена эта же версия: просто открываем приложение
		_ = RegisterAutostart(InstalledExe())
		return LaunchUI(true)
	}
	resultFile := filepath.Join(os.TempDir(), fmt.Sprintf("vmvvpn-install-%d.txt", os.Getpid()))
	defer os.Remove(resultFile)

	var code uint32
	if winsvc.IsElevated() {
		if err := DoInstall(version, resultFile); err != nil {
			code = 1
		}
	} else {
		code, err = winsvc.RunElevatedWait(self, []string{"install", "--do", "--result", resultFile})
		if err != nil {
			MessageBox("VMVVPN — установка", err.Error(), true)
			return err
		}
	}
	if code != 0 {
		msg := "Установка не завершена."
		if b, rerr := os.ReadFile(resultFile); rerr == nil && len(b) > 0 {
			msg = strings.TrimSpace(string(b))
		}
		msg += "\n\nПодробности: " + filepath.Join(DataDir(), "logs", "install.log")
		MessageBox("VMVVPN — установка", msg, true)
		return errors.New(msg)
	}
	if err := RegisterAutostart(InstalledExe()); err != nil {
		MessageBox("VMVVPN", "Программа установлена, но не удалось включить автозапуск значка: "+err.Error(), true)
	}
	return LaunchUI(true)
}

func sameFile(a, b string) bool {
	fa, e1 := os.Stat(a)
	fb, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(fa, fb)
}

// RegisterAutostart прописывает запуск значка при входе текущего пользователя (HKCU\...\Run).
func RegisterAutostart(exe string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue(RunValue, `"`+exe+`" ui`); err != nil {
		return err
	}
	// второй путь на случай, если Windows или «чистильщик» отключит запись реестра: ярлык в папке «Автозагрузка».
	// Два запуска не страшны: значок один на пользователя (mutex), второй экземпляр сразу завершается.
	if p := startupShortcutPath(); p != "" {
		if _, err := os.Stat(p); err != nil {
			_ = makeShortcutAt(p, exe, "ui")
		}
	}
	return nil
}

// startupShortcutPath — ярлык в папке автозагрузки текущего пользователя.
func startupShortcutPath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return ""
	}
	return filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`, startMenuShortcutFn)
}

func removeAutostart() {
	if p := startupShortcutPath(); p != "" {
		_ = os.Remove(p)
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue(RunValue)
		k.Close()
	}
}

// LaunchUI запускает установленное приложение (значок и окно) отдельным процессом.
func LaunchUI(show bool) error {
	args := []string{"ui"}
	if show {
		args = append(args, "--show")
	}
	cmd := exec.Command(InstalledExe(), args...)
	cmd.Dir = InstallDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcGroup}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("не удалось запустить приложение: %w", err)
	}
	go cmd.Wait()
	return nil
}

// Uninstall — удаление по просьбе пользователя. ask: спросить, удалять ли настройки.
func Uninstall(purge, askUser bool) error {
	removeAutostart() // раздел HKCU принадлежит пользователю, а не администратору
	if askUser {
		switch ask("VMVVPN — удаление", "Удалить VMVVPN с этого компьютера?\n\nДа — удалить вместе с настройками и журналами.\nНет — удалить, а настройки сохранить.\nОтмена — ничего не делать.") {
		case idYes:
			purge = true
		case idNo:
			purge = false
		default:
			return nil
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	resultFile := filepath.Join(os.TempDir(), fmt.Sprintf("vmvvpn-uninstall-%d.txt", os.Getpid()))
	defer os.Remove(resultFile)
	var code uint32
	if winsvc.IsElevated() {
		if err := DoUninstall(purge, resultFile); err != nil {
			code = 1
		}
	} else {
		args := []string{"uninstall", "--do", "--result", resultFile}
		if purge {
			args = append(args, "--purge")
		}
		// копия во временной папке: сам файл в Program Files будет удалён
		tmp := filepath.Join(os.TempDir(), fmt.Sprintf("vmvvpn-uninstall-%d.exe", os.Getpid()))
		if err := copyFile(self, tmp); err == nil {
			self = tmp
			defer func() { time.AfterFunc(5*time.Second, func() { os.Remove(tmp) }) }()
		}
		code, err = winsvc.RunElevatedWait(self, args)
		if err != nil {
			MessageBox("VMVVPN — удаление", err.Error(), true)
			return err
		}
	}
	if code != 0 {
		msg := "Удаление не завершено."
		if b, rerr := os.ReadFile(resultFile); rerr == nil && len(b) > 0 {
			msg = strings.TrimSpace(string(b))
		}
		MessageBox("VMVVPN — удаление", msg, true)
		return errors.New(msg)
	}
	MessageBox("VMVVPN", "VMVVPN удалён.", false)
	return nil
}

// ---------- действия с правами администратора ----------

type stepLog struct {
	f      *os.File
	result string
}

func newStepLog(result string) *stepLog {
	_ = os.MkdirAll(filepath.Join(DataDir(), "logs"), 0o755)
	f, _ := os.OpenFile(filepath.Join(DataDir(), "logs", "install.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	return &stepLog{f: f, result: result}
}

func (l *stepLog) say(format string, a ...any) {
	if l.f != nil {
		fmt.Fprintf(l.f, "%s  %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
	}
}

func (l *stepLog) fail(err error) error {
	l.say("ОШИБКА: %v", err)
	if l.result != "" {
		_ = os.WriteFile(l.result, []byte(err.Error()), 0o666)
	}
	return err
}

func (l *stepLog) close() {
	if l.f != nil {
		l.f.Close()
	}
}

// DoInstall выполняет установку. Должен запускаться с правами администратора.
func DoInstall(version, resultFile string) error {
	lg := newStepLog(resultFile)
	defer lg.close()
	lg.say("=== установка VMVVPN %s ===", version)
	if !winsvc.IsElevated() {
		return lg.fail(errors.New("нужны права администратора"))
	}
	self, err := os.Executable()
	if err != nil {
		return lg.fail(err)
	}
	dst := InstallDir()

	if winsvc.Exists() {
		lg.say("останавливаю действующую службу")
		if err := winsvc.Stop(); err != nil {
			lg.say("предупреждение: %v", err)
		}
	}
	killOthers(dst, lg)

	arc, err := payload.Embedded()
	if err != nil {
		return lg.fail(err)
	}
	lg.say("распаковываю файлы в %s", dst)
	if _, err := payload.Extract(arc, dst, moveAside); err != nil {
		return lg.fail(fmt.Errorf("не удалось записать файлы в %s: %w", dst, err))
	}
	target := InstalledExe()
	if !sameFile(self, target) {
		lg.say("копирую программу в %s", target)
		if err := copyFileReplace(self, target); err != nil {
			return lg.fail(fmt.Errorf("не удалось записать %s: %w", target, err))
		}
	}
	cleanupOld(dst)

	data := DataDir()
	if err := os.MkdirAll(filepath.Join(data, "logs"), 0o755); err != nil {
		return lg.fail(err)
	}
	// Данные содержат секретные ссылки: доступ только у SYSTEM и администраторов.
	if out, err := exec.Command("icacls.exe", data, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput(); err != nil {
		lg.say("предупреждение: не удалось ограничить доступ к %s: %v %s", data, err, strings.TrimSpace(string(out)))
	}
	spath := filepath.Join(data, "settings.json")
	if _, err := os.Stat(spath); err != nil {
		if err := settings.Save(spath, settings.Default()); err != nil {
			return lg.fail(err)
		}
	}

	lg.say("регистрирую службу")
	if err := winsvc.Install(target); err != nil {
		return lg.fail(err)
	}
	if err := winsvc.Start(); err != nil {
		return lg.fail(fmt.Errorf("служба установлена, но не запустилась: %w", err))
	}
	if err := writeUninstallEntry(version, dst, target); err != nil {
		lg.say("предупреждение: запись в «Программы и компоненты»: %v", err)
	}
	if err := makeShortcut(target); err != nil {
		lg.say("предупреждение: ярлык в меню «Пуск»: %v", err)
	}
	lg.say("установка завершена")
	return nil
}

// DoUninstall выполняет удаление. Должен запускаться с правами администратора.
func DoUninstall(purge bool, resultFile string) error {
	lg := newStepLog(resultFile)
	defer lg.close()
	lg.say("=== удаление VMVVPN (purge=%v) ===", purge)
	if !winsvc.IsElevated() {
		return lg.fail(errors.New("нужны права администратора"))
	}
	if err := winsvc.Stop(); err != nil {
		lg.say("предупреждение: остановка службы: %v", err)
	}
	killOthers(InstallDir(), lg)
	if err := winsvc.Delete(); err != nil {
		return lg.fail(err)
	}
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, UninstallKey)
	_ = os.Remove(shortcutPath())

	scripts := []string{fmt.Sprintf(`rmdir /s /q "%s"`, InstallDir())}
	if purge {
		scripts = append(scripts, fmt.Sprintf(`rmdir /s /q "%s"`, DataDir()))
	}
	// Файлы, занятые нашим же процессом, удаляет отдельный cmd после нашего завершения.
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `cmd.exe /C ping -n 4 127.0.0.1 >nul & ` + strings.Join(scripts, " & "),
		CreationFlags: detachedProcess | createNewProcGroup | createNoWindow,
	}
	if err := cmd.Start(); err != nil {
		lg.say("предупреждение: не удалось запустить очистку: %v", err)
	}
	lg.say("удаление завершено")
	return nil
}

func killOthers(dir string, lg *stepLog) {
	// Закрываем значок и окно прежней версии, иначе файлы заняты.
	out, err := exec.Command("taskkill.exe", "/F", "/IM", ExeName, "/FI", fmt.Sprintf("PID ne %d", os.Getpid())).CombinedOutput()
	lg.say("taskkill %s: %v %s", ExeName, err, strings.TrimSpace(string(out)))
}

func moveAside(path string) error {
	old := path + ".old"
	_ = os.Remove(old)
	return os.Rename(path, old)
}

func cleanupOld(dir string) {
	if m, _ := filepath.Glob(filepath.Join(dir, "*.old")); len(m) > 0 {
		for _, f := range m {
			_ = os.Remove(f)
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func copyFileReplace(src, dst string) error {
	tmp := dst + ".new"
	if err := copyFile(src, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		if merr := moveAside(dst); merr != nil {
			os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, dst)
	}
	return nil
}

func writeUninstallEntry(version, dir, exe string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, UninstallKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	strs := map[string]string{
		"DisplayName":     AppName,
		"DisplayVersion":  version,
		"Publisher":       AppName,
		"InstallLocation": dir,
		"DisplayIcon":     exe + ",0",
		"UninstallString": `"` + exe + `" uninstall`,
	}
	for name, v := range strs {
		if err := k.SetStringValue(name, v); err != nil {
			return err
		}
	}
	for _, name := range []string{"NoModify", "NoRepair"} {
		_ = k.SetDWordValue(name, 1)
	}
	return nil
}

func shortcutPath() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`, startMenuShortcutFn)
}

func makeShortcut(exe string) error { return makeShortcutAt(shortcutPath(), exe, "ui --show") }

// makeShortcutAt создаёт ярлык на exe с аргументами (через Windows Script Host).
func makeShortcutAt(path, exe, args string) error {
	script := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath='%s'; $s.Arguments='%s'; $s.WorkingDirectory='%s'; $s.IconLocation='%s,0'; $s.Description='VMVVPN'; $s.Save()`,
		path, exe, args, filepath.Dir(exe), exe)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
