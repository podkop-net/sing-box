package route

import (
	"sync/atomic"
	"time"
)

// The sleep of the guard while the connections under it are quiet (When the guard sleeps, in
// conn_guard.go).

const (
	// guardQuiet is how long, in seconds of the guard's clock, the connections under the guard
	// carry nothing and no new one comes before it sleeps. It is above the time the buffers of
	// a paused download take to fill after its last byte to the device (6 MiB in 0.07-3.3 s,
	// from the stand to MT7621 speed: lab/runs/2026-12-06-guard/data/REPORT.md), and equal to
	// guardYoung.
	guardQuiet = 10
	// guardRest is how often the guard reads the memory while it sleeps: the longest wait of
	// upstream's oom-killer (defaultMaxInterval, service/oomkiller/timer.go).
	guardRest = 10 * time.Second
)

var (
	// guardSleeping: the guard sleeps; the first byte or connection wakes it (guardWakeUp)
	guardSleeping atomic.Bool
	// guardWake is how guardWakeUp tells the sleeping guard
	guardWake = make(chan struct{}, 1)
	// guardActive is the second of the guard's clock at which a connection under the guard last
	// carried a byte, or one came under it
	guardActive atomic.Int64
)

// guardWakeUp wakes the sleeping guard. Its clock is set to the present first, so that the byte
// or the connection that woke it counts at its own second. A connection pays for the test of
// guardSleeping, a load, at each read; only the first after a sleep wakes the guard.
func guardWakeUp() {
	if guardSleeping.CompareAndSwap(true, false) {
		guardClock.Store(time.Now().Unix())
		select {
		case guardWake <- struct{}{}:
		default:
		}
	}
}

// sleep is the sleep of the guard: until a byte or a connection wakes it (guardWakeUp), or a
// reading of every guardRest finds the memory short. false when done ended it.
func (g *connGuard) sleep(done <-chan struct{}) bool {
	rest := time.NewTimer(guardRest)
	defer rest.Stop()
	for {
		select {
		case <-done:
			return false
		case <-guardWake:
			return true
		case now := <-rest.C:
			guardClock.Store(now.Unix())
			g.tick(now)
			if g.shedding && guardSleeping.CompareAndSwap(true, false) {
				return true
			}
			rest.Reset(guardRest)
		}
	}
}
