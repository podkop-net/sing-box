package tor

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/proxybridge"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service/filemanager"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.TorOutboundOptions](registry, C.TypeTor, NewOutbound)
}

// Outbound runs a tor and goes through it (podkop-engine: beside the engine, not within its
// start).
//
// The start of the engine used to start tor and to wait for its control port, 2 s at most
// (bine, tor/tor.go): a tor that needed longer, or was not there, failed the start of the whole
// engine, and one that died later was never started again. Now the start of the outbound only
// starts the loop run, which keeps a tor running: whatever happens to tor closes this outbound
// and nothing else. While tor is not ready a connection waits for it, for as long as a connect
// may take, and fails; it never goes another way.
type Outbound struct {
	outbound.Adapter
	ctx     context.Context
	logger  logger.ContextLogger
	dialer  N.Dialer
	proxy   *proxybridge.Bridge
	options runOptions
	// refused is why this outbound stays closed: the configuration does not permit its options
	// (restrict.go). Nothing is started then. nil for one that is permitted.
	refused error
	// cancel ends run, and done is closed when it has ended
	cancel context.CancelFunc
	done   chan struct{}
	access sync.Mutex
	state  torState
	// changed is closed, and made anew, when state changes
	changed chan struct{}
}

// torState is what a connection needs to know of tor.
type torState struct {
	// client goes to the SOCKS server of tor; nil while tor is not ready
	client *socks.Client
	// ended tells why the last tor ended; empty when this is the first one
	ended string
	// again is when tor is started again after it ended, zero while one starts
	again time.Time
	// closed: tor is started no more
	closed bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TorOutboundOptions) (adapter.Outbound, error) {
	err := adapter.CheckSecurityFeature(ctx, "Tor outbound")
	if err != nil {
		return nil, err
	}
	dataDirectory := os.ExpandEnv(options.DataDirectory)
	if dataDirectory != "" {
		dataDirectory = filemanager.BasePath(ctx, dataDirectory)
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, false)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeTor, tag, []string{N.NetworkTCP}, options.DialerOptions),
		ctx:     ctx,
		logger:  logger,
		dialer:  outboundDialer,
		options: runOptions{
			executablePath: options.ExecutablePath,
			extraArgs:      options.ExtraArgs,
			dataDirectory:  dataDirectory,
			torrc:          options.Options,
		},
		refused: refusal(ctx, options),
		changed: make(chan struct{}),
	}, nil
}

func (t *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if t.refused != nil {
		t.logger.Warn(t.refused)
		return nil
	}
	proxy, err := proxybridge.New(t.ctx, t.logger, "proxy", t.dialer)
	if err != nil {
		return err
	}
	err = proxy.Start()
	if err != nil {
		return err
	}
	t.proxy = proxy
	scope.Add(proxy.Close)
	ctx, cancel := context.WithCancel(context.WithoutCancel(t.ctx))
	t.cancel = cancel
	t.done = make(chan struct{})
	scope.Add(func() error {
		cancel()
		<-t.done
		return nil
	})
	go t.run(ctx)
	return nil
}

// Refused is why this outbound stays closed, nil when it does not: for a check of the configuration,
// which starts no outbound.
func (t *Outbound) Refused() error {
	return t.refused
}

// Retire ends tor once another outbound has taken the place of this one in a running box: tor
// holds its data directory, which the other one needs, and a box may keep an outbound that was
// replaced for a day.
func (t *Outbound) Retire() {
	if t.cancel != nil {
		t.cancel()
	}
}

// restartPauseFirst is the pause after which a tor that ended is started again, the one of
// procd (respawn_timeout, 5 s): it doubles with each tor that ends, up to restartPauseMost. A
// URL test group tests a member that is down once an interval, a minute as podkop sets it: a
// tor started more seldom than that would be missed by it. A tor that was ready for as long as
// the longest pause starts the pauses over; one that is ready and ends at once does not.
var (
	restartPauseFirst = 5 * time.Second
	restartPauseMost  = time.Minute
)

// run keeps a tor running until ctx is done.
func (t *Outbound) run(ctx context.Context) {
	defer close(t.done)
	directory := &dataDirectory{ctx: t.ctx, path: t.options.dataDirectory}
	defer directory.close()
	defer t.setState(torState{closed: true})
	var (
		pause  time.Duration
		reason string
	)
	for ctx.Err() == nil {
		// a tor that ends the same way at every start is told until the pauses grow no more
		told := pause >= restartPauseMost
		ready, err := t.runOnce(ctx, directory, told)
		if ctx.Err() != nil {
			return
		}
		if ready >= restartPauseMost {
			pause = 0
		}
		told = told && pause != 0 && err.Error() == reason
		pause = min(max(2*pause, restartPauseFirst), restartPauseMost)
		reason = err.Error()
		t.setState(torState{ended: reason, again: time.Now().Add(pause)})
		switch {
		case told:
			t.logger.Debug("tor does not run: ", reason, "; started again in ", pause)
		case pause >= restartPauseMost:
			t.logger.Error("tor does not run: ", reason, "; started again every ", pause, " from now on, told again when the reason changes")
		default:
			t.logger.Error("tor does not run: ", reason, "; started again in ", pause)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
			t.setState(torState{ended: reason})
		}
	}
}

func (t *Outbound) setState(state torState) {
	t.access.Lock()
	defer t.access.Unlock()
	t.state = state
	close(t.changed)
	t.changed = make(chan struct{})
}

// torClient waits until tor is ready, for the time a connect may take.
func (t *Outbound) torClient(ctx context.Context) (*socks.Client, error) {
	deadline := time.Now().Add(C.TCPConnectTimeout)
	timer := time.NewTimer(C.TCPConnectTimeout)
	defer timer.Stop()
	for {
		t.access.Lock()
		state, changed := t.state, t.changed
		t.access.Unlock()
		if state.client != nil {
			return state.client, nil
		}
		if state.closed {
			return nil, E.New("the outbound was closed")
		}
		// no tor is ready sooner after its start than its control port is looked for
		if !state.again.IsZero() && state.again.Add(controlPortPoll).After(deadline) {
			return nil, state.notReady()
		}
		select {
		case <-changed:
		case <-timer.C:
			return nil, state.notReady()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// notReady is the error of a connection while tor is not ready. It holds the reason as text:
// the caller takes an error that is one of a closed connection for the end of its own, and not
// for a failure of this outbound.
func (s torState) notReady() error {
	switch {
	case !s.again.IsZero():
		return E.New("tor is not running: ", s.ended)
	case s.ended != "":
		return E.New("tor is starting again: ", s.ended)
	default:
		return E.New("tor is starting")
	}
}

func (t *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	t.logger.InfoContext(ctx, "outbound connection to ", destination)
	if t.refused != nil {
		return nil, t.refused
	}
	client, err := t.torClient(ctx)
	if err != nil {
		return nil, err
	}
	return client.DialContext(ctx, network, destination)
}

func (t *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

// abbreviates tells whether tor may read key as the option: it takes the names of its options
// in any case, and shortened.
func abbreviates(key string, option string) bool {
	return strings.HasPrefix(strings.ToLower(option), strings.ToLower(key))
}
