//go:build podkop_slim

package powerreport

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The power reports of podkop_slim: a Manager refuses to start and has no Recorder, and the
// methods the dialer, the DNS router and the daemon call do nothing.
func TestPodkopSlimPowerReports(t *testing.T) {
	manager := NewManager()
	require.ErrorContains(t, manager.Start(Options{BasePath: t.TempDir()}), "power reports are not included in this build (podkop_slim)")
	require.Nil(t, manager.Recorder())
	require.NoError(t, manager.Close())
	recorder := manager.Recorder()
	counter := recorder.TrafficCounter(TrafficOutbound, "proxy")
	require.Nil(t, counter)
	counter.CountDial()
	counter.CountIn(1)
	counter.CountOut(1)
	recorder.CountConnectionOpened()
	recorder.Touch(DirectionOutbound, 1, &Attribution{Outbound: "proxy"})
	recorder.CountDNSQuery("example.com")
	recorder.RecordServiceStart(time.Now(), false)
	recorder.RecordPauseEvent(0)
}
