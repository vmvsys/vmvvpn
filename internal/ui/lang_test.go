package ui

import (
	"errors"
	"testing"
)

func TestResolveLanguage(t *testing.T) {
	if ResolveLanguage("", "ru-RU") != "ru" || ResolveLanguage("", "ru") != "ru" {
		t.Fatal("пустой выбор и русский Windows")
	}
	if ResolveLanguage("", "en-US") != "en" || ResolveLanguage("", "de-DE") != "en" || ResolveLanguage("", "") != "en" {
		t.Fatal("остальные языки Windows - английский")
	}
	if ResolveLanguage("en", "ru-RU") != "en" || ResolveLanguage("ru", "en-US") != "ru" {
		t.Fatal("явный выбор важнее Windows")
	}
}

func TestQuitStopsThenExits(t *testing.T) {
	var order []string
	Quit(func() error {
		order = append(order, "stop")
		return nil
	}, func(int) {
		order = append(order, "exit")
	})
	if len(order) != 2 || order[0] != "stop" || order[1] != "exit" {
		t.Fatalf("%v", order)
	}
	exited := -1
	Quit(func() error { return errors.New("stop failed") }, func(code int) { exited = code })
	if exited != 0 {
		t.Fatalf("exit %d", exited)
	}
}

func TestConnectedHelp(t *testing.T) {
	if ConnectedHelp("rules") != "" || ConnectedHelp("") != "" {
		t.Fatal("в режиме правил строка про весь интернет не показывается")
	}
	if ConnectedHelp("global") == "" || ConnectedHelp("direct") == "" {
		t.Fatal("другие режимы оставляют свою строку")
	}
}
