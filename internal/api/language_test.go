package api

import (
	"testing"

	"vmvvpn/internal/settings"
)

func TestLanguagePatchKeepsUnset(t *testing.T) {
	s := settings.Settings{Language: "ru", Mode: "rules"}
	mode := "global"
	out := applySettingsPatch(s, settingsPatch{Mode: &mode})
	if out.Language != "ru" || out.Mode != "global" {
		t.Fatalf("частичное изменение затёрло язык: %+v", out)
	}
	empty := ""
	out = applySettingsPatch(out, settingsPatch{Language: &empty})
	if out.Language != "" {
		t.Fatalf("пустой выбор должен вернуть язык Windows: %q", out.Language)
	}
	en := "EN"
	out = applySettingsPatch(out, settingsPatch{Language: &en})
	out.Normalize()
	if out.Language != "en" {
		t.Fatalf("language=%q", out.Language)
	}
}
