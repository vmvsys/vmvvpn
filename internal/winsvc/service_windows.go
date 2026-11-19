//go:build windows

// Package winsvc: служба Windows без внешних зависимостей (прямые вызовы advapi32),
// а также установка/удаление службы и повышение прав.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// ServiceName — имя службы в Windows.
const ServiceName = "VMVVPN"

const (
	svcOwnProcess = 0x00000010

	stateStopped     = 1
	stateStartPend   = 2
	stateStopPending = 3
	stateRunning     = 4

	acceptStop     = 0x1
	acceptShutdown = 0x4

	ctlStop        = 1
	ctlInterrogate = 4
	ctlShutdown    = 5

	errCallNotImplemented = 120
	errServiceSpecific    = 1066
)

var (
	advapi32                       = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcher = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterCtrlHandlerEx      = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus           = advapi32.NewProc("SetServiceStatus")
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

var (
	runFn        func(ctx context.Context) error
	statusHandle uintptr
	statusMu     sync.Mutex
	curState     uint32
	curAccepts   uint32
	checkpoint   uint32
	cancelRun    context.CancelFunc
	runErr       error

	ctlHandlerPtr  = syscall.NewCallback(ctlHandler)
	serviceMainPtr = syscall.NewCallback(serviceMain)
)

// Run передаёт управление диспетчеру служб Windows и запускает fn, пока служба не будет остановлена.
// Должна вызываться только процессом, запущенным менеджером служб (команда "service").
func Run(name string, fn func(ctx context.Context) error) error {
	runFn = fn
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	table := []serviceTableEntry{{name: namePtr, proc: serviceMainPtr}, {}}
	r, _, e := procStartServiceCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		return fmt.Errorf("StartServiceCtrlDispatcher: %w (программа должна запускаться как служба)", e)
	}
	return runErr
}

func setStatus(state, accepts, waitHint, specificExit uint32) {
	statusMu.Lock()
	defer statusMu.Unlock()
	curState, curAccepts = state, accepts
	st := serviceStatus{
		ServiceType:      svcOwnProcess,
		CurrentState:     state,
		ControlsAccepted: accepts,
		WaitHint:         waitHint,
	}
	if state == stateStartPend || state == stateStopPending {
		checkpoint++
		st.CheckPoint = checkpoint
	} else {
		checkpoint = 0
	}
	if specificExit != 0 {
		st.Win32ExitCode = errServiceSpecific
		st.ServiceSpecificExitCode = specificExit
	}
	procSetServiceStatus.Call(statusHandle, uintptr(unsafe.Pointer(&st)))
}

func reportCurrent() {
	statusMu.Lock()
	st := serviceStatus{ServiceType: svcOwnProcess, CurrentState: curState, ControlsAccepted: curAccepts}
	statusMu.Unlock()
	procSetServiceStatus.Call(statusHandle, uintptr(unsafe.Pointer(&st)))
}

// ctlHandler вызывается менеджером служб (HandlerEx).
func ctlHandler(ctl, eventType, eventData, ctxData uintptr) uintptr {
	switch ctl {
	case ctlStop, ctlShutdown:
		setStatus(stateStopPending, 0, 20000, 0)
		if cancelRun != nil {
			cancelRun()
		}
		return 0
	case ctlInterrogate:
		reportCurrent()
		return 0
	}
	return errCallNotImplemented
}

// serviceMain — ServiceMain, вызывается менеджером служб в отдельном потоке.
func serviceMain(argc uint32, argv uintptr) uintptr {
	namePtr, _ := syscall.UTF16PtrFromString(ServiceName)
	h, _, _ := procRegisterCtrlHandlerEx.Call(uintptr(unsafe.Pointer(namePtr)), ctlHandlerPtr, 0)
	if h == 0 {
		runErr = errors.New("RegisterServiceCtrlHandlerEx не удался")
		return 0
	}
	statusHandle = h
	setStatus(stateStartPend, 0, 10000, 0)

	ctx, cancel := context.WithCancel(context.Background())
	cancelRun = cancel
	done := make(chan error, 1)
	go func() { done <- runFn(ctx) }()

	setStatus(stateRunning, acceptStop|acceptShutdown, 0, 0)
	err := <-done
	runErr = err
	if err != nil {
		setStatus(stateStopped, 0, 0, 1)
	} else {
		setStatus(stateStopped, 0, 0, 0)
	}
	return 0
}
