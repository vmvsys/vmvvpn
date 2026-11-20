package guard

import (
	"context"
	"sync/atomic"
	"time"
)

// Статистика трафика: объём и скорость берутся из счётчиков сетевого адаптера туннеля (Windows: GetIfEntry2),
// поэтому учитывается весь трафик, прошедший через TUN (и через VPN-сервер, и напрямую по правилам).

// tunCounters возвращает счётчики адаптера туннеля: rx — получено (загрузка), tx — отправлено. В тестах подменяется.
var tunCounters = platformTunCounters

// trafficEvery — период опроса счётчиков.
var trafficEvery = 2 * time.Second

// trafficLoop обновляет объём трафика за сеанс и текущую скорость, пока жива сессия Xray.
func (g *Guard) trafficLoop(ctx context.Context) {
	var lastRx, lastTx uint64
	var lastT time.Time
	have := false
	t := time.NewTicker(trafficEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rx, tx, ok := tunCounters()
		if !ok {
			continue
		}
		now := time.Now()
		if !have || rx < lastRx || tx < lastTx { // первый замер или адаптер создан заново
			lastRx, lastTx, lastT, have = rx, tx, now, true
			g.update(func(st *State) { st.StatsOK = true })
			continue
		}
		dt := now.Sub(lastT).Seconds()
		if dt <= 0 {
			continue
		}
		dRx, dTx := rx-lastRx, tx-lastTx
		totRx := atomic.AddUint64(&g.totRx, dRx)
		totTx := atomic.AddUint64(&g.totTx, dTx)
		lastRx, lastTx, lastT = rx, tx, now
		rs, ts := uint64(float64(dRx)/dt), uint64(float64(dTx)/dt)
		g.update(func(st *State) {
			st.StatsOK = true
			st.RxBytes, st.TxBytes, st.RxSpeed, st.TxSpeed = totRx, totTx, rs, ts
		})
	}
}

// resetTraffic обнуляет счётчики сеанса (VPN выключен пользователем).
func (g *Guard) resetTraffic() {
	atomic.StoreUint64(&g.totRx, 0)
	atomic.StoreUint64(&g.totTx, 0)
}
