package rules

import (
	"context"

	"vmvvpn/internal/netfetch"
)

// Build — весь путь от текста конфига до готовых правил: разбор, загрузка списков, компиляция.
func Build(ctx context.Context, text string, f Fetcher, opt Options) (*Compiled, error) {
	cfg := Parse(text)
	if !cfg.Recognized {
		return nil, errNotShadowrocket
	}
	sets, err := LoadSets(ctx, cfg, f, netfetch.MaskURL)
	if err != nil {
		return nil, err
	}
	return Compile(cfg, sets, opt)
}
