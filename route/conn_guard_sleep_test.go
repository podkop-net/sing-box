package route

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The guard sleeps once its connections have been quiet for guardQuiet seconds, and a
// connection that comes, or a byte, wakes it with its clock set to the present.
func TestGuardSleepsAndWakes(t *testing.T) {
	g := newTestGuard()
	var reads atomic.Int32
	g.read = func() guardReading {
		reads.Add(1)
		return readingOf(40 << 20)
	}
	guardSleeping.Store(false)
	guardClock.Store(time.Now().Unix() - guardQuiet - 1)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		g.run(ctx)
		close(ended)
	}()
	defer func() {
		cancel()
		<-ended
		guardSleeping.Store(false)
	}()
	require.Eventually(t, guardSleeping.Load, 3*time.Second, 10*time.Millisecond, "asleep after the first tick")
	asleep := reads.Load()
	time.Sleep(1500 * time.Millisecond)
	require.Equal(t, asleep, reads.Load(), "no reading while asleep before guardRest")

	guardClock.Store(1)
	end := &closeCounter{}
	record := g.add(end, end, false)
	require.False(t, guardSleeping.Load(), "a new connection wakes it")
	require.InDelta(t, time.Now().Unix(), record.started, 1, "the clock set to the present before the connection is counted")
	require.Eventually(t, func() bool { return reads.Load() > asleep }, time.Second, 10*time.Millisecond, "a reading at once")

	// it sleeps again once the connection has been quiet for guardQuiet seconds
	guardActive.Store(time.Now().Unix() - guardQuiet - 1)
	record.last.Store(time.Now().Unix() - guardQuiet - 1)
	require.Eventually(t, guardSleeping.Load, 3*time.Second, 10*time.Millisecond)
	record.touch(1)
	require.False(t, guardSleeping.Load(), "a byte wakes it")
	require.InDelta(t, time.Now().Unix(), record.last.Load(), 1)
}

// The guard does not sleep while the memory is short.
func TestGuardStaysAwakeWhileShort(t *testing.T) {
	g := newTestGuard()
	g.read = func() guardReading { return readingOf(1 << 20) }
	guardSleeping.Store(false)
	guardClock.Store(time.Now().Unix() - guardQuiet - 1)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		g.run(ctx)
		close(ended)
	}()
	time.Sleep(2500 * time.Millisecond)
	require.False(t, guardSleeping.Load())
	cancel()
	<-ended
	// read once the guard has ended: it writes shedding
	require.True(t, g.shedding)
}
