//go:build windows

// Package winsvc — служба Windows (golang.org/x/sys/windows/svc), управление ею и повышение прав.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ServiceName — имя службы в Windows.
const ServiceName = "VMVVPN"

// DisplayName — имя в списке служб.
const DisplayName = "VMVVPN (VPN-служба)"

// Events — события питания от менеджера служб.
type Events struct {
	// Resume получает сигнал при выходе из сна/гибернации.
	Resume <-chan struct{}
}

type handler struct {
	fn func(ctx context.Context, ev Events) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resume := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- h.fn(ctx, Events{Resume: resume}) }()

	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				cancel()
				select {
				case <-done:
				case <-time.After(18 * time.Second):
				}
				return false, 0
			case svc.PowerEvent:
				// PBT_APMRESUMEAUTOMATIC = 0x12, PBT_APMRESUMESUSPEND = 0x7
				if c.EventType == 0x12 || c.EventType == 0x7 {
					select {
					case resume <- struct{}{}:
					default:
					}
				}
			}
		}
	}
}

// Run передаёт управление диспетчеру служб. Вызывать только из процесса, запущенного менеджером служб.
func Run(fn func(ctx context.Context, ev Events) error) error {
	return svc.Run(ServiceName, &handler{fn: fn})
}

// IsService сообщает, запущен ли процесс менеджером служб.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// ---------- управление ----------

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("менеджер служб: %w (нужны права администратора)", err)
	}
	return m, nil
}

// Exists — установлена ли служба.
func Exists() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

// StateText — человекочитаемое состояние службы.
func StateText() string {
	m, err := mgr.Connect()
	if err != nil {
		return "неизвестно (" + err.Error() + ")"
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return "не установлена"
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "неизвестно"
	}
	switch st.State {
	case svc.Running:
		return "работает"
	case svc.Stopped:
		return "остановлена"
	case svc.StartPending:
		return "запускается"
	case svc.StopPending:
		return "останавливается"
	}
	return fmt.Sprintf("состояние %d", st.State)
}

// Install создаёт службу (или обновляет путь к программе), включает автозапуск и авто-перезапуск при сбоях.
func Install(exePath string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  DisplayName,
		Description:  "Держит VPN-туннель (Xray TUN) включённым и обновляет подписку и правила.",
	}
	s, err := m.OpenService(ServiceName)
	if err != nil {
		s, err = m.CreateService(ServiceName, exePath, cfg, "service")
		if err != nil {
			return fmt.Errorf("создание службы: %w", err)
		}
	} else {
		cur, cerr := s.Config()
		if cerr != nil {
			s.Close()
			return fmt.Errorf("чтение настроек службы: %w", cerr)
		}
		cur.BinaryPathName = `"` + exePath + `" service`
		cur.StartType = cfg.StartType
		cur.DisplayName = cfg.DisplayName
		cur.Description = cfg.Description
		if err := s.UpdateConfig(cur); err != nil {
			s.Close()
			return fmt.Errorf("обновление службы: %w", err)
		}
	}
	defer s.Close()
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("настройка авто-перезапуска: %w", err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

// Running сообщает, работает ли служба (или уже запускается).
func Running() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return false
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false
	}
	return st.State == svc.Running || st.State == svc.StartPending
}

// Start запускает службу и ждёт, пока она перейдёт в состояние «работает».
func Start() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("служба не установлена: %w", err)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("запуск службы: %w", err)
	}
	return waitState(s, svc.Running, 30*time.Second)
}

// Stop останавливает службу и ждёт остановки.
func Stop() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // нет службы — нечего останавливать
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return err
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("остановка службы: %w", err)
	}
	return waitState(s, svc.Stopped, 40*time.Second)
}

// Delete удаляет службу.
func Delete() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("удаление службы: %w", err)
	}
	return nil
}

func waitState(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("служба не перешла в нужное состояние за %s", timeout)
}
