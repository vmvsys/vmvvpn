package ui

import "fmt"

// Env — системные параметры оформления, которые страница берёт у процесса с интерфейсом.
type Env struct {
	Accent       string  `json:"accent,omitempty"`       // акцент для светлой темы, #rrggbb
	OnAccent     string  `json:"onAccent,omitempty"`     // цвет текста на акценте
	AccentDark   string  `json:"accentDark,omitempty"`   // акцент для тёмной темы
	OnAccentDark string  `json:"onAccentDark,omitempty"` // цвет текста на нём
	TextScale    float64 `json:"textScale"`              // масштаб текста Windows (1.0 = 100%)
	SystemDark   bool    `json:"systemDark"`
	Version      string  `json:"version"`
	Platform     string  `json:"platform"`
	UILanguage   string  `json:"uiLanguage"` // язык интерфейса Windows: ru или en
}

func lum(r, g, b uint8) float64 {
	f := func(c uint8) float64 {
		v := float64(c) / 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*f(r) + 0.7152*f(g) + 0.0722*f(b)
}

func pow(x, y float64) float64 {
	// x^y для y=2.4 без math: через exp/log не нужен — используем math в отдельном файле
	return mathPow(x, y)
}

func contrast(l1, l2 float64) float64 {
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func hexOf(r, g, b uint8) string { return fmt.Sprintf("#%02x%02x%02x", r, g, b) }

// onColor выбирает белый или чёрный текст с лучшим контрастом на фоне (r,g,b).
func onColor(r, g, b uint8) string {
	l := lum(r, g, b)
	if contrast(1, l) >= contrast(l, 0) {
		return "#ffffff"
	}
	return "#000000"
}

// darkenToContrast затемняет цвет, пока белый текст на нём не получит контраст ≥ min (для светлой темы).
func darkenToContrast(r, g, b uint8, min float64) (uint8, uint8, uint8) {
	for i := 0; i < 40 && contrast(1, lum(r, g, b)) < min && contrast(lum(r, g, b), 0) < min; i++ {
		r, g, b = uint8(float64(r)*0.94), uint8(float64(g)*0.94), uint8(float64(b)*0.94)
	}
	return r, g, b
}

// NewEnv строит параметры оформления из цвета акцента (r,g,b) и масштаба текста.
func NewEnv(r, g, b uint8, scale float64, dark bool) Env {
	// светлая тема: кнопка с текстом ≥ 4.5:1
	lr, lg, lb := r, g, b
	if contrast(1, lum(lr, lg, lb)) < 4.5 {
		// слишком светлый для белого текста — тогда пробуем чёрный; если и он слабый, темним
		if contrast(lum(lr, lg, lb), 0) < 4.5 {
			lr, lg, lb = darkenToContrast(lr, lg, lb, 4.5)
		}
	}
	// тёмная тема: осветляем акцент, чтобы он читался на тёмном фоне (≥ 3:1 к #2d2d2d)
	dr, dg, db := r, g, b
	for i := 0; i < 20 && contrast(lum(dr, dg, db), lum(0x2d, 0x2d, 0x2d)) < 4.5; i++ {
		dr = dr + uint8((255-int(dr))*20/100)
		dg = dg + uint8((255-int(dg))*20/100)
		db = db + uint8((255-int(db))*20/100)
	}
	if scale < 1 {
		scale = 1
	}
	return Env{
		Accent: hexOf(lr, lg, lb), OnAccent: onColor(lr, lg, lb),
		AccentDark: hexOf(dr, dg, db), OnAccentDark: onColor(dr, dg, db),
		TextScale: scale, SystemDark: dark,
	}
}
