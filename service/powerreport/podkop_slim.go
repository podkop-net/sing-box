//go:build podkop_slim

package powerreport

import (
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// The power reports are left out of a build with the tag podkop_slim (podkop-engine). Only the
// graphical clients (libbox, boxdd) put a Manager into the context; the dialer, the DNS router
// and the daemon ask for one and, in sing-box run, find none, so the recorder never runs there.
// The API stays: a Manager refuses to start and has no Recorder, and the methods of a Recorder
// and of a TrafficCounter do nothing.

const (
	DraftDirectoryName   = "power_draft"
	ReportsDirectoryName = "power_reports"
)

type TrafficKind string

const (
	TrafficOutbound     TrafficKind = "outbound"
	TrafficEndpoint     TrafficKind = "endpoint"
	TrafficDNSTransport TrafficKind = "dns"
)

type Options struct {
	BasePath         string
	Logger           logger.Logger
	Metadata         any
	OwnerCallback    func(path string)
	LogCallback      func() []byte
	ProfileCallback  func(path string)
	GateInterval     time.Duration
	SampleInterval   time.Duration
	FlushInterval    time.Duration
	FallbackInterval time.Duration
}

type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) Start(options Options) error {
	return E.New("power reports are not included in this build (podkop_slim)")
}

func (m *Manager) Close() error {
	return nil
}

func (m *Manager) Recorder() *Recorder {
	return nil
}

type Recorder struct{}

func (r *Recorder) Start() error {
	return nil
}

func (r *Recorder) Close() error {
	return nil
}

func (r *Recorder) Touch(direction Direction, size int, by *Attribution) {
}

func (r *Recorder) CountDNSQuery(domain string) {
}

func (r *Recorder) RecordPauseEvent(event int) {
}

func (r *Recorder) RecordScreenState(on bool) {
}

func (r *Recorder) CountConnectionOpened() {
}

func (r *Recorder) RecordServiceStart(createdAt time.Time, reload bool) {
}

func (r *Recorder) RecordDeviceSleep() {
}

func (r *Recorder) RecordDeviceWake() {
}

func (r *Recorder) UpdateNetworkType(networkType string) {
}

func (r *Recorder) UpdateNetworkPath(description string) {
}

func (r *Recorder) TrafficCounter(kind TrafficKind, tag string) *TrafficCounter {
	return nil
}

type TrafficCounter struct{}

func (c *TrafficCounter) CountDial() {
}

func (c *TrafficCounter) CountIn(n int64) {
}

func (c *TrafficCounter) CountOut(n int64) {
}
