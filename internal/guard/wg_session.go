package guard

import (
	"context"
	"fmt"
	"strings"
	"time"

	"vmvvpn/internal/awg"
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
	if srv.WG != nil && srv.WG.FinalMask != nil {
		g.fail("finalmask не открывается: " + strings.Join(srv.WG.FinalMaskKinds(), ", ") + ". Ни wireguard-nt, ни туннель AmneziaWG для Windows не применяют эти маски xray")
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	connect, err := ResolveHost(ctx, srv.Address, s.ServerResolver)
	if err != nil {
		g.fail(err.Error())
		g.update(func(st *State) { st.Phase = PhaseError })
		return finish(endConfig)
	}
	srv.Address = connect
	blockV6 := s.IPv6 != "proxy"
	var stop func()
	if srv.WG != nil && srv.WG.Ordinary() {
		tun, err := wgnt.Start(g.opt.InstallDir, srv, blockV6)
		if err != nil {
			g.fail(err.Error())
			g.update(func(st *State) { st.Phase = PhaseError })
			return finish(endConfig)
		}
		stop = tun.Close
		g.logf("адаптер WireGuard поднят: %s", srv.String())
	} else {
		tun, err := awg.Start(srv, blockV6)
		if err != nil {
			g.fail(err.Error())
			g.update(func(st *State) { st.Phase = PhaseError })
			return finish(endConfig)
		}
		stop = tun.Close
		g.logf("туннель AmneziaWG поднят: %s", srv.String())
	}
	g.curK.Store(srv.Key())
	g.update(func(st *State) {
		st.Running, st.Healthy = true, true
		st.Phase = PhaseOn
		st.Server, st.Address = srv.Remark, fmt.Sprintf("%s:%d", srv.Address, srv.Port)
		st.LastError = ""
		st.Since = time.Now()
	})
	up := true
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
