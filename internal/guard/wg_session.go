package guard

import (
	"context"
	"fmt"
	"time"

	"vmvvpn/internal/settings"
	"vmvvpn/internal/sub"
	"vmvvpn/internal/wgnt"
)

func (g *Guard) session(ctx context.Context, s settings.Settings, srv sub.Server) sessionResult {
	if srv.Protocol == "wireguard" || srv.Protocol == "amneziawg" {
		return g.wireguardSession(ctx, s, srv)
	}
	return g.xraySession(ctx, s, srv)
}

func (g *Guard) wireguardSession(ctx context.Context, s settings.Settings, srv sub.Server) sessionResult {
	start := time.Now()
	finish := func(r endReason) sessionResult {
		return sessionResult{reason: r, lived: time.Since(start)}
	}
	if srv.WG != nil && !srv.WG.Ordinary() {
		g.fail("этот профиль WireGuard не обычный: у него маска AmneziaWG или finalmask, драйвер wireguard-nt их не применяет")
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	if !isWindows {
		g.fail("WireGuardCreateAdapter есть только в Windows")
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	tun, err := wgnt.Start(g.opt.InstallDir, srv, s.IPv6 != "proxy")
	if err != nil {
		g.fail(err.Error())
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	g.curK.Store(srv.Key())
	g.logf("адаптер WireGuard поднят: %s", srv.String())
	g.update(func(st *State) {
		st.Running, st.Healthy = true, true
		st.Phase = PhaseOn
		st.Server, st.Address = srv.Remark, fmt.Sprintf("%s:%d", srv.Address, srv.Port)
		st.LastError = ""
		st.Since = time.Now()
	})
	up := true
	stop := func() { tun.Close() }
	finishUp := func(r endReason) sessionResult {
		return sessionResult{reason: r, lived: time.Since(start), healthy: up}
	}
	for {
		select {
		case <-ctx.Done():
			stop()
			return finishUp(endCtx)
		case <-g.resume:
			g.logf("система вышла из сна - перезапуск туннеля")
			stop()
			return finishUp(endResume)
		case <-g.restart:
			stop()
			return finishUp(endRefresh)
		case <-g.wake:
			s2 := g.loadSettings()
			if !s2.Enabled {
				stop()
				return finishUp(endDisable)
			}
			stop()
			return finishUp(endRefresh)
		}
	}
}
