//go:build windows

package ui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"

	"vmvvpn/assets"
)

const toastAppID = "VMVVPN"

// registerToastApp регистрирует имя и значок приложения для уведомлений Windows (HKCU, права администратора не нужны).
// Без регистрации уведомление пришло бы от имени «Windows PowerShell».
func registerToastApp() {
	icon := filepath.Join(localAppData(), "app.ico")
	if data := assets.Icon("app"); len(data) > 0 {
		_ = os.WriteFile(icon, data, 0o600)
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+toastAppID, registry.SET_VALUE)
	if err != nil {
		uiLog("не удалось зарегистрировать уведомления: %v", err)
		return
	}
	defer k.Close()
	_ = k.SetStringValue("DisplayName", "VMVVPN")
	_ = k.SetStringValue("IconUri", icon)
	_ = k.SetDWordValue("ShowInSettings", 1)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// showToast показывает уведомление Windows (через PowerShell и Windows.UI.Notifications).
// Ошибки пишутся в ui.log: уведомления вспомогательные и не должны мешать работе.
func showToast(title, text string) {
	xml := fmt.Sprintf(`<toast><visual><binding template="ToastGeneric"><text>%s</text><text>%s</text></binding></visual></toast>`, xmlEscape(title), xmlEscape(text))
	script := `$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('` + strings.ReplaceAll(xml, "'", "''") + `')
$n = [Windows.UI.Notifications.ToastNotification]::new($x)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('` + toastAppID + `').Show($n)`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
		if err != nil {
			uiLog("уведомление «%s» не показано: %v %s", title, err, strings.TrimSpace(string(out)))
		}
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		uiLog("уведомление «%s» не показано: PowerShell не ответил", title)
	}
}
