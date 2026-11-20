//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// attachConsole подключает консоль родителя: exe собран как GUI-приложение (без чёрного окна при двойном клике),
// но команды вроде `vmvvpn status` должны печатать в окно cmd/PowerShell.
func attachConsole() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "service", "ui", "window":
		return
	}
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	const attachParentProcess = ^uintptr(0) // (DWORD)-1
	if r, _, _ := k32.NewProc("AttachConsole").Call(attachParentProcess); r == 0 {
		return // родительской консоли нет (запуск двойным кликом)
	}
	// UTF-8 в консоли, чтобы русский текст читался
	k32.NewProc("SetConsoleOutputCP").Call(65001)
	for _, h := range []struct {
		std  uint32
		name string
		file **os.File
		acc  uint32
	}{
		{windows.STD_OUTPUT_HANDLE, "CONOUT$", &os.Stdout, windows.GENERIC_WRITE},
		{windows.STD_ERROR_HANDLE, "CONOUT$", &os.Stderr, windows.GENERIC_WRITE},
		{windows.STD_INPUT_HANDLE, "CONIN$", &os.Stdin, windows.GENERIC_READ},
	} {
		if cur, err := windows.GetStdHandle(h.std); err == nil && cur != 0 && cur != windows.InvalidHandle {
			continue // вывод перенаправлен в файл или конвейер — не трогаем
		}
		name, _ := windows.UTF16PtrFromString(h.name)
		fh, err := windows.CreateFile(name, h.acc, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		_ = windows.SetStdHandle(h.std, fh)
		*h.file = os.NewFile(uintptr(fh), h.name)
	}
}
