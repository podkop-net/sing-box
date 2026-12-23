package urltestgroup

import (
	"context"
	"github.com/sagernet/sing-box/protocol/group"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var (
	_ adapter.OutboundGroup           = (*URLTest)(nil)
	_ adapter.InterfaceUpdateListener = (*URLTest)(nil)
	_ adapter.Referrer                = (*URLTest)(nil)
)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       log.ContextLogger
	tags                         []string
	fallbackTags                 []string
	all                          []string
	links                        []string
	downloadLink                 string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	checkAccess                  sync.Mutex
	interruptExternalConnections bool
	mode                         string
	loss                         lossOptions
	udpServers                   []M.Socksaddr
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	// a new slice: appending to the decoded options could write into their array
	all := slices.Concat(options.Outbounds, options.Fallbacks)
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, all),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		fallbackTags:                 options.Fallbacks,
		all:                          all,
		links:                        testLinks(options),
		interval:                     time.Duration(options.Interval),
		tolerance:                    options.Tolerance,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	// without outbounds the fallbacks are all there is (podkop-engine): a provider that took
	// every server away leaves what the rule falls back on
	if len(outbound.tags) == 0 && len(outbound.fallbackTags) == 0 {
		return nil, E.New("missing tags")
	}
	// by a set, as upstream's group checks since 1.14.7: a list of thousands of members is
	// not compared member by member
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	if len(outbound.fallbackTags) > 0 {
		listed := make(map[string]bool, len(all))
		for _, member := range outbound.tags {
			listed[member] = true
		}
		for _, member := range outbound.fallbackTags {
			if listed[member] {
				return nil, E.New("fallback ", member, " is already listed in outbounds or fallbacks")
			}
			listed[member] = true
		}
	}
	for _, link := range outbound.links {
		if err := checkTestLink(link); err != nil {
			return nil, err
		}
	}
	var err error
	outbound.mode, outbound.loss, err = groupMode(options.Mode, options.LossURL, time.Duration(options.LossInterval),
		options.LossThreshold, options.BalanceSize, time.Duration(options.BalanceIdle))
	if err != nil {
		return nil, err
	}
	outbound.downloadLink, err = groupDownloadLink(options.DownloadURL)
	if err != nil {
		return nil, err
	}
	outbound.udpServers, err = parseUDPTest(options.UDPTest)
	if err != nil {
		return nil, err
	}
	if options.DownloadURL == nil && outbound.downloadLink != "" {
		err = checkDownloadLink("SING_BOX_URLTEST_DOWNLOAD_URL", outbound.downloadLink)
		if err != nil {
			logger.Warn("download test is off: ", err)
			outbound.downloadLink = ""
		}
	}
	return outbound, nil
}

func (s *URLTest) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		outbounds := make([]adapter.Outbound, 0, len(s.tags))
		for i, tag := range s.tags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			outbounds = append(outbounds, detour)
		}
		fallbacks := make([]adapter.Outbound, 0, len(s.fallbackTags))
		for i, tag := range s.fallbackTags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("fallback ", i, " not found: ", tag)
			}
			fallbacks = append(fallbacks, detour)
		}
		group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, fallbacks, "", s.downloadLink, s.interval, s.tolerance, s.idleTimeout, s.interruptExternalConnections)
		if err != nil {
			return err
		}
		group.tag = s.Tag()
		group.links = s.links
		group.udpServers = s.udpServers
		group.mode, group.loss = s.mode, s.loss
		if s.mode == modeBalance {
			group.balance.Store(newBalancer())
		}
		s.group = group
	case adapter.StartStateStarted:
		s.group.PostStart()
		scope.Add(s.group.Close)
	}
	return nil
}

func (s *URLTest) Now() string {
	if selected := s.group.selectedOutboundTCP.Load(); selected != nil {
		return selected.Tag()
	} else if selected := s.group.selectedOutboundUDP.Load(); selected != nil {
		return selected.Tag()
	}
	return ""
}

// TestLinks are the URLs the tests of the group take (podkop-engine): the Clash API keeps one of
// them that a delay test of a member names, an http:// one too.
func (s *URLTest) TestLinks() []string {
	return slices.Clone(s.links)
}

// All lists the outbounds, then the fallbacks.
func (s *URLTest) All() []string {
	return s.all
}

// Fallbacks lists the fallbacks, the end of All (podkop-engine): what is tested is the rest.
func (s *URLTest) Fallbacks() []string {
	return s.fallbackTags
}

func (s *URLTest) Selected(network string) adapter.Outbound {
	var outbound adapter.Outbound
	if network == N.NetworkUDP {
		outbound = s.group.selectedOutboundUDP.Load()
	} else {
		outbound = s.group.selectedOutboundTCP.Load()
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	return outbound
}

func (s *URLTest) AttachConnection(closer io.Closer) func() {
	s.group.Touch()
	s.group.used()
	return s.group.interruptGroup.Add(closer, true)
}

// References are the outbounds the group dials through now, for the reference manager, which
// keeps their idle connections (and the DNS servers of their domain_resolver): the choice for
// TCP and for UDP, a fallback when it is the choice, and the members of a balance in use. The
// other outbounds and fallbacks are its Dependencies (the order of the start, the check of a
// configuration); a round dials them for a moment only, as upstream's group. The group names no
// DNS server itself.
func (s *URLTest) References() (outbounds []string, dnsServers []string) {
	group := s.group
	if group == nil {
		return nil, nil
	}
	var references []string
	selectedTCP, selectedUDP := group.selectedOutboundTCP.Load(), group.selectedOutboundUDP.Load()
	if selectedTCP != nil {
		references = append(references, selectedTCP.Tag())
	}
	if selectedUDP != nil && selectedUDP != selectedTCP {
		references = append(references, selectedUDP.Tag())
	}
	// the members of a balance carry connections too (podkop-engine): their idle connections
	// are kept as the choice's are
	for _, tag := range group.balanceReferences() {
		if !slices.Contains(references, tag) {
			references = append(references, tag)
		}
	}
	return references, nil
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(s.ctx, true)
}

// PerformUpdateCheck is the Clash API's: it does not wait for the selection, which may run a
// download test.
func (s *URLTest) PerformUpdateCheck() {
	s.group.requestUpdateCheck()
}

// NetworkReset is called at a reset of the network before the reset ends the dials in
// flight (podkop-engine).
func (s *URLTest) NetworkReset() {
	if s.group != nil {
		s.group.networkReset()
	}
}

func (s *URLTest) InterfaceUpdated(ctx context.Context) {
	group := s.group
	if group == nil {
		return
	}
	group.networkReset()
	// asked of the group, not of the manager: the group tells a report of no network
	// that the members have refuted (podkop-engine)
	if group.networkPaused() {
		return
	}
	go func() {
		s.checkAccess.Lock()
		defer s.checkAccess.Unlock()
		if ctx.Err() != nil {
			return
		}
		group.CheckOutbounds(ctx, true)
	}()
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	s.group.usedBy(ctx)
	switch N.NetworkName(network) {
	case N.NetworkTCP, N.NetworkUDP:
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	outbound, release := s.group.chosen(ctx, N.NetworkName(network))
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	s.group.fallenBy(ctx, outbound)
	start := time.Now()
	conn, err := outbound.DialContext(ctx, network, destination)
	if err == nil {
		if N.NetworkName(network) == N.NetworkTCP {
			s.group.memberSucceeded(outbound)
		}
		var handshake *handshakeConn
		if N.NeedHandshakeForWrite(conn) {
			handshake = &handshakeConn{Conn: conn, failed: func(err error) {
				// a write that carries the connect is ended by a change of the network
				// as a dial is
				if !s.group.networkChangedSince(start) {
					s.group.memberFailed(ctx, outbound, N.NetworkName(network), err, time.Time{})
				}
			}}
			conn = handshake
		}
		if N.NetworkName(network) == N.NetworkTCP {
			if watched, isWatched := s.group.watchResponse(conn, outbound, destination).(*responseConn); isWatched {
				if handshake != nil {
					handshake.writing = watched.wrote // a write held back by the transport starts the clock
				}
				conn = watched
			}
		}
		return s.group.newUseConn(outbound, conn, interrupt.IsExternalConnectionFromContext(ctx), release), nil
	}
	if release != nil {
		release()
	}
	s.group.memberFailed(ctx, outbound, N.NetworkName(network), err, start)
	return nil, memberError(outbound, err)
}

// memberError names the member a dial through the group failed on. The caller logs the
// error once, with the tag of the outbound it dialed (the group, or a selector above it):
// without the member in it nothing in the log says which server failed.
func memberError(member adapter.Outbound, err error) error {
	return E.Cause(err, "outbound/", member.Type(), "[", member.Tag(), "]")
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	s.group.usedBy(ctx)
	outbound, release := s.group.chosen(ctx, N.NetworkUDP)
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	s.group.fallenBy(ctx, outbound)
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		var flow *udpFlow
		if !urltest.TestFromContext(ctx) {
			flow = s.group.watchUDP(outbound, destination)
		}
		return s.group.newUsePacketConn(outbound, conn, interrupt.IsExternalConnectionFromContext(ctx), release, flow), nil
	}
	if release != nil {
		release()
	}
	s.group.memberFailed(ctx, outbound, N.NetworkUDP, err, time.Time{})
	return nil, memberError(outbound, err)
}

type URLTestGroup struct {
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	fallbacks                    []adapter.Outbound
	members                      []adapter.Outbound // the outbounds, then the fallbacks: what a round tests
	links                        []string           // the URLs of the tests, one a round in turn (roundPlan)
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	checking                     atomic.Bool
	recheck                      atomic.Bool
	lastRound                    atomic.Int64  // when the last round began, since epoch
	roundEnd                     atomic.Int64  // when the last round ended, since epoch; 0: none did (oldestRival)
	silenced                     atomic.Int64  // when a test out of turn last found a member silent that had answered, since epoch (ExtraRound)
	roundDone                    atomic.Bool   // a round has tested the members (see selectAmong)
	blockRetry                   time.Duration // the delay of the round retryBlock armed last; under updateAccess
	blockRetryTimer              *time.Timer   // that round while it waits; under updateAccess
	selectedOutboundTCP          common.TypedValue[adapter.Outbound]
	selectedOutboundUDP          common.TypedValue[adapter.Outbound]
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	updateAccess                 sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	started                      atomic.Bool // set under access by PostStart, read by Touch before the lock
	lastActive                   common.TypedValue[time.Time]
	lastUse                      common.TypedValue[time.Time] // of a connection that is no test (used)
	usedSince                    common.TypedValue[time.Time] // when the group came into use last (used)
	updatePending                atomic.Bool
	// what the group keeps of each member, by its real tag (urltest_member.go): *memberState;
	// how many of them are held by the download test (frozen or slow), and whether any has
	// the first answers of its connections watched: a selection looks at no record for what
	// none has
	states  sync.Map
	held    atomic.Int32
	answers atomic.Bool
	// confirmAccess guards the tests of failed and of unanswered connections of the records
	// (confirmWith)
	confirmAccess sync.Mutex
	epoch         time.Time
	// when the network last paused or woke, and when the pause in force was reported,
	// since epoch (networkChangedSince, networkPaused)
	networkEvent    atomic.Int64
	networkPauseAt  atomic.Int64
	networkCallback *list.Element[pause.Callback]
	downloadLink    string
	responsesClosed atomic.Bool
	// the download tests, which run on their own (urltest_download.go): frozenAccess guards
	// the writes of a freeze and the count of the stops of a member (setFrozen); how many
	// tests were started and have ended
	// the time limit of a download test (downloadTestTimeout when the group was made: the
	// tests run on their own and read no variable of the package)
	downloadTimeout  time.Duration
	frozenAccess     sync.Mutex
	downloadsStarted atomic.Int64
	downloadsEnded   atomic.Int64
	// deadAccess guards the rounds the members failed in a row (urltest_dead.go)
	deadAccess sync.Mutex
	// the records of the connections of the box, what they tell of the members in use, and
	// the members whose silent connections were closed (urltest_stalled.go)
	flows       *trafficcontrol.Manager
	flowsRemove func()
	stalled     stalledWatch
	// the tag of the group, by which the records name the connections it took (urltest_close.go),
	// and when the choice for TCP and for UDP came up the order of the group while what is open
	// through the fallbacks after it is not closed yet (under updateAccess)
	tag                      string
	returnedTCP, returnedUDP time.Time
	// the tests of the outbounds while the choice is a fallback because none answers
	// (urltest_fallen.go)
	fallen fallenWatch
	// the DNS servers of the UDP test (none: the UDP of the members is not judged), its time
	// limit, and when a packet connection was last dialed through the group, since the
	// epoch (urltest_udp.go)
	udpServers []M.Socksaddr
	udpTimeout time.Duration
	udpUse     atomic.Int64
	// cancel ends the rounds, the selection and the tests of the group at its close, and
	// closed tells it was closed: set under access, so that Touch starts no ticker after
	// (podkop-engine)
	cancel context.CancelFunc
	closed atomic.Bool
	// hotStart makes the first round test only the members without a result (TakeOver)
	hotStart bool
	// uses are the connections the group dialed that are open, by member (MembersInUse)
	useAccess sync.Mutex
	uses      map[adapter.Outbound]int
	// the mode and its options (urltest_loss.go, urltest_balance.go); the loss probes of a
	// round run while lossRunning
	mode        string
	loss        lossOptions
	balance     atomic.Pointer[balancer]
	useStart    sync.Mutex // held while the group comes into use (startUse)
	lossRunning atomic.Bool
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, fallbacks []adapter.Outbound, link string, downloadLink string, interval time.Duration, tolerance uint16, idleTimeout time.Duration, interruptExternalConnections bool) (*URLTestGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if tolerance == 0 {
		tolerance = 50
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	ctx, cancel := context.WithCancel(ctx)
	group := &URLTestGroup{
		ctx:                          ctx,
		cancel:                       cancel,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		fallbacks:                    fallbacks,
		members:                      slices.Concat(outbounds, fallbacks),
		links:                        linkList(link),
		interval:                     interval,
		tolerance:                    tolerance,
		idleTimeout:                  idleTimeout,
		history:                      history,
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: interruptExternalConnections,
		epoch:                        time.Now(),
		downloadLink:                 downloadLink,
		downloadTimeout:              downloadTestTimeout,
		udpTimeout:                   C.TCPTimeout,
		uses:                         make(map[adapter.Outbound]int),
		mode:                         modeFastest,
	}
	group.watchPause(group.pause)
	group.watchFlows(service.PtrFromContext[trafficcontrol.Manager](ctx))
	group.watchFallen()
	return group, nil
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	if g.closed.Load() {
		return
	}
	g.started.Store(true)
	g.lastActive.Store(time.Now())
	if g.hotStart {
		go g.checkUntested()
		return
	}
	go g.CheckOutbounds(g.ctx, false)
}

func (g *URLTestGroup) Touch() {
	if !g.started.Load() {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.closed.Load() {
		return
	}
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		g.probeUnseenNetwork()
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, nil)
	g.keepTicking()
	// told here, not by the loop: a connection of the router touches the group as it is attached and
	// again as it is dialed, the second time before the loop runs (podkop-engine)
	idle := time.Since(g.lastActive.Load()) > g.interval
	if idle {
		g.lastActive.Store(time.Now())
	}
	go g.loopCheck(ticker, g.close, idle)
}

func (g *URLTestGroup) Close() error {
	g.responsesClosed.Store(true)
	g.access.Lock()
	defer g.access.Unlock()
	if g.closed.Swap(true) {
		return nil
	}
	if g.cancel != nil {
		g.cancel()
	}
	if g.networkCallback != nil {
		g.pause.UnregisterCallback(g.networkCallback)
		g.networkCallback = nil
	}
	if g.flowsRemove != nil {
		g.flowsRemove()
		g.flowsRemove = nil
	}
	if g.ticker == nil {
		return nil
	}
	g.ticker.Stop()
	g.ticker = nil
	g.pause.UnregisterCallback(g.pauseCallback)
	g.pauseCallback = nil
	close(g.close)
	return nil
}

func (g *URLTestGroup) Select(network string) (adapter.Outbound, bool) {
	return g.selectAmong(network, nil)
}

// selectAmong is Select without the members that skip says to pass over. The fastest of the
// outbounds is chosen, by the tolerance, the member in use by the least of its recent delays
// (inUseHistory); only when none of them is a candidate, the first fallback that is, in the
// order of the list. A member in use that answers is not left for one whose result is of another
// time (oldestRival).
func (g *URLTestGroup) selectAmong(network string, skip func(tag string, history *adapter.URLTestHistory) bool) (adapter.Outbound, bool) {
	var minDelay uint16
	var minOutbound adapter.Outbound
	var selected adapter.Outbound
	// in the mode loss the delays compared are weighed by the loss of the members
	view := g.lossView()
	switch network {
	case N.NetworkTCP:
		selected = g.selectedOutboundTCP.Load()
	case N.NetworkUDP:
		selected = g.selectedOutboundUDP.Load()
	}
	var oldest time.Time
	// a fallback in use holds back no outbound: it is chosen only while none is a candidate
	if selected != nil && !g.isFallback(selected) {
		tag := group.RealTag(selected, network)
		if history := g.history.LoadURLTestHistory(tag); history != nil && (skip == nil || !skip(tag, history)) {
			oldest = g.oldestRival(history.Time)
			minOutbound = selected
			minDelay = view.delay(tag, g.inUseHistory(tag, history))
		}
	}
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) {
			continue
		}
		tag := group.RealTag(detour, network)
		history := g.history.LoadURLTestHistory(tag)
		if history == nil || history.Time.Before(oldest) || (skip != nil && skip(tag, history)) {
			continue
		}
		delay := view.delay(tag, history)
		if minDelay == 0 || int(minDelay) > int(delay)+int(g.tolerance) {
			minDelay = delay
			minOutbound = detour
		}
	}
	if minOutbound == nil {
		if !g.roundDone.Load() {
			// before a round has tested them the members have no results, which is no
			// reason to fall back (podkop-engine): at a start or after a swap a block
			// fallback would refuse every connection, a direct one send it past the proxy.
			// The first member, as without fallbacks; in a group of fallbacks alone the
			// first fallback, not a block further down.
			for _, detour := range g.members {
				if common.Contains(detour.Network(), network) {
					return detour, false
				}
			}
		}
		for _, detour := range g.fallbacks {
			if !common.Contains(detour.Network(), network) {
				continue
			}
			if detour.Type() == C.TypeBlock {
				// a block fallback answers by refusing (podkop-engine): it is what the
				// rule does when nothing before it answers, never tested
				return detour, true
			}
			tag := group.RealTag(detour, network)
			history := g.history.LoadURLTestHistory(tag)
			if history == nil || (skip != nil && skip(tag, history)) {
				continue
			}
			return detour, true
		}
		// the plain choice: the first outbound for the network, or, without one, fallback
		for _, detour := range g.members {
			if !common.Contains(detour.Network(), network) {
				continue
			}
			return detour, false
		}
		return nil, false
	}
	return minOutbound, true
}

// inUseHistory is the result of the member in use as a selection compares it (podkop-engine):
// its delay is the least its rounds stored within urltest.LeastWindow, or the one stored last
// when that is less.
//
// The URL test of the member in use waits in the queue that the group's traffic through it
// fills, a download, and the tests of the other members do not. On a stand where it measured
// 45 ms idle and the next member 209 ms, it measured 251 to 273 ms under one download; the group
// switched, the queue drained, the member was the fastest again, and the group switched back:
// 10 switches in the 20 rounds of a download of 10 minutes. The least delay over a window is
// the delay of its path without that queue, as TCP keeps the least RTT of a connection (Linux,
// over 5 minutes) and LEDBAT the base delay of a path (RFC 6817); a member that really became
// slower is left once its faster rounds are older than the window. The other members are
// compared by the delay they measure now: the least of a candidate that became slower would be
// its old delay, and the group would switch to it. A member whose test failed has no result and
// no window (urltest.HistoryStorage.StoreURLTestFailure): it is left at once, as before.
//
// On a VM stand at podkop's cadence (a round a minute, the median of five URLs), a download of
// 15 minutes through a member with a full queue switched the group 4 times without the window
// and not once with it; past the first 5 minutes of a download the member stays only while its
// loaded delay is within the tolerance of the next one, and in one case of three the group
// switched twice. A member that really became slower by 100 ms was left 415 s after its delay
// rose, against 175 s without the window (lab/runs/2026-12-06-f98min/RESULTS.md). The window
// holds at intervals of a minute or less: at 3 minutes it holds one loaded round of two, at 5
// minutes none (lab/runs/2026-12-06-f98min/REVIEW-f98min.md, F1).
func (g *URLTestGroup) inUseHistory(tag string, history *adapter.URLTestHistory) *adapter.URLTestHistory {
	least, loaded := g.history.LoadURLTestLeast(tag, time.Now())
	if !loaded || least >= history.Delay {
		return history
	}
	return &adapter.URLTestHistory{Time: history.Time, Delay: least}
}

// oldestRival is the time from which on a result is set against the one of the member in use, that
// was tested at tested (podkop-engine).
//
// The results of a group at rest stay as they were for hours. A test of the member in use alone
// renews its delay only, and when it is slower now than it was, the old delay of any other member
// takes the group away from it: to a server nobody has tested since, which may be dead. So a
// result that is older than that of the member in use by more than an interval and the limit of a
// test, as far apart as two rounds leave them, is not compared with it. A round of many members
// may take longer than that: while one runs, and until the next is due, what counts is when it
// began, not when it came to the member in use.
func (g *URLTestGroup) oldestRival(tested time.Time) time.Time {
	apart := g.interval + C.TCPTimeout
	began, ended := g.epoch.Add(time.Duration(g.lastRound.Load())), time.Duration(g.roundEnd.Load())
	if began.Before(tested) && (g.checking.Load() || ended != 0 && time.Since(g.epoch)-ended < apart) {
		tested = began
	}
	return tested.Add(-apart)
}

func (g *URLTestGroup) isFallback(detour adapter.Outbound) bool {
	return len(g.fallbacks) > 0 && common.Contains(g.fallbacks, detour)
}

// loopCheck runs a round an interval, and one at once for a group that was idle, until it is idle
// again: no connection for idle_timeout, and none open (podkop-engine). A connection that lasts,
// a tunnel's UDP flow above all, touches the group once, when it is made: alone, it let the group
// fall idle after idle_timeout, and nothing tested its members then. A member that died under it
// was never left, nor was a fallback it was on when the outbounds came back (urltest_close.go).
func (g *URLTestGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}, idle bool) {
	if idle {
		g.CheckOutbounds(g.ctx, false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout && !g.carrying() {
			g.access.Lock()
			if g.ticker == ticker {
				g.ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(g.ctx, false)
	}
}

// requestRecheck asks for one more forced round after the one in progress: that one
// began before whatever forced this one (a new default interface, mostly), and its
// results are of the old state.
func (g *URLTestGroup) requestRecheck() {
	g.recheck.Store(true)
	// that round may have ended, and looked at the flag, between the caller's look at it
	// and the statement above: then this call is the only one left to act on the flag
	if !g.checking.Load() && g.recheck.Swap(false) && g.ctx.Err() == nil && !g.networkPaused() {
		go g.CheckOutbounds(g.ctx, true)
	}
}

func (g *URLTestGroup) CheckOutbounds(ctx context.Context, force bool) {
	_, _ = g.urlTest(ctx, force)
}

// URLTest is the Clash API's round: it does not wait for the selection, which may run a
// download test, nor for those of the nested urltest groups.
func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	if g.closed.Load() {
		return nil, E.New("the group is closed")
	}
	// the round ends with the group too: a group that was replaced must not write results
	// for the tags another group tests now (podkop-engine)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(g.ctx, cancel)()
	result, err := g.urlTestRound(ctx, true, false)
	g.requestUpdateCheck()
	return result, err
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	result, err := g.urlTestRound(ctx, force, true)
	g.performUpdateCheck()
	g.lossRound()
	// the open connections of the members in use that wait (urltest_stalled.go)
	g.checkStalled("")
	// the UDP of the members (urltest_udp.go)
	g.roundUDP()
	return result, err
}

// urlTestRound tests the members, one round at a time; the selection is not part of the round.
// With wait, a nested urltest group among the members selects within the round (see
// URLTestOutbounds).
func (g *URLTestGroup) urlTestRound(ctx context.Context, force bool, wait bool) (map[string]uint16, error) {
	return g.urlTestMembers(ctx, g.members, urlTestConcurrency, force, wait)
}

// urlTestMembers is urlTestRound of some of the members, so many at a time.
func (g *URLTestGroup) urlTestMembers(ctx context.Context, members []adapter.Outbound, concurrency int, force bool, wait bool) (map[string]uint16, error) {
	if g.closed.Load() {
		return make(map[string]uint16), nil
	}
	if g.checking.Swap(true) {
		if force {
			g.requestRecheck()
		}
		return make(map[string]uint16), nil
	}
	g.lastRound.Store(int64(time.Since(g.epoch)))
	defer func() {
		g.roundEnd.Store(max(int64(time.Since(g.epoch)), 1))
		g.checking.Store(false)
		g.access.Lock()
		g.keepTicking()
		g.access.Unlock()
		if g.recheck.Swap(false) && g.ctx.Err() == nil && !g.networkPaused() {
			go g.CheckOutbounds(g.ctx, true)
		}
	}()
	// the members that stay down rest from the periodic rounds (urltest_dead.go)
	members = g.withoutResting(members, force)
	result := urlTestOutboundsOf(ctx, g, g.outbound, g.history, g.logger, members, roundPlan(g.links, g.interval, time.Now()), g.interval, force, wait, concurrency, probeSlots)
	if ctx.Err() == nil {
		// a round cut short (a delay test of the Clash API that timed out) tested only some
		g.roundDone.Store(true)
		g.countDead(members)
	}
	return result, nil
}

type urlTestResult struct {
	delay uint16
	err   error
}

type urlTestBatch struct {
	ctx      context.Context
	outbound adapter.OutboundManager
	history  *urltest.HistoryStorage
	// group is the group whose round this is; nil for a test the Clash API asks for of
	// outbounds that are not a group of this kind. What the round finds of a member is
	// written by the group (memberUp, memberDown)
	group  *URLTestGroup
	logger log.Logger
	batch  *batch.Batch[any]
	// slots are the places its tests take (probeSlots); nil: none
	slots   chan struct{}
	checked map[string]bool
	groups  []adapter.OutboundGroup
	wait    bool
	access  sync.Mutex
	result  map[string]uint16
}

// URLTestOutbounds tests outbounds and, through them, the members of nested groups. A nested
// urltest group runs its own round and then selects. With wait, the call returns after
// that selection: a periodic round of the group above selects by the nested group's new
// choice. Without, the selection runs after the call returns: the Clash API answers its
// client in time, while the selection may run a download test of up to 15 s per candidate.
func URLTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool, wait bool) map[string]uint16 {
	// a test the Clash API asks for has its own URL, and the delay it stores is the one measured
	return urlTestOutbounds(ctx, outboundManager, history, logger, outbounds, probePlan{links: []string{link}}, interval, force, wait, urlTestConcurrency)
}

// urlTestConcurrency is how many outbounds a round tests at a time.
const urlTestConcurrency = 10

func urlTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, plan probePlan, interval time.Duration, force bool, wait bool, concurrency int) map[string]uint16 {
	return urlTestOutboundsOf(ctx, nil, outboundManager, history, logger, outbounds, plan, interval, force, wait, concurrency, probeSlots)
}

// urlTestOutboundsOf is urlTestOutbounds for the round of a group, which writes what the
// round finds of its members (nil: the history is written as it is). The tests take their places
// among slots.
func urlTestOutboundsOf(ctx context.Context, owner *URLTestGroup, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, plan probePlan, interval time.Duration, force bool, wait bool, concurrency int, slots chan struct{}) map[string]uint16 {
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](concurrency))
	testBatch := &urlTestBatch{
		ctx:      ctx,
		outbound: outboundManager,
		history:  history,
		group:    owner,
		logger:   logger,
		batch:    b,
		slots:    slots,
		checked:  make(map[string]bool),
		wait:     wait,
		result:   make(map[string]uint16),
	}
	testBatch.test(outbounds, plan, interval, force)
	b.Wait()
	for _, outboundGroup := range testBatch.groups {
		groupHistory := history.LoadURLTestHistory(group.RealTag(outboundGroup, N.NetworkTCP))
		if groupHistory != nil {
			testBatch.result[outboundGroup.Tag()] = groupHistory.Delay
		}
	}
	return testBatch.result
}

// storeLinkResult keeps whether a test of a round with link answered through the member tag
// (retryLink, confirmLink): not for a test the Clash API asked for with its own URL, nor for one
// the end of the round or of the group cut short, which proves nothing of the URL.
func (b *urlTestBatch) storeLinkResult(plan probePlan, tag string, link string, err error) {
	if plan.keep == 0 || roundEnded(b.ctx) {
		return
	}
	b.history.StoreURLTestLinkResult(tag, link, err == nil)
}

// roundEnded tells whether the round of ctx is over (podkop-engine): canceled, or its deadline
// (a delay test of the Clash API) has come. The timer of the context closes it a moment after
// the deadline, and until then Err is nil while the tests the deadline cut fail already: a dial
// under way times out at the deadline, which the dialer takes from the context, and one that
// got its slot in that moment fails at once with "i/o timeout". Such a failure is the round's,
// not the member's.
func roundEnded(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, hasDeadline := ctx.Deadline()
	return hasDeadline && !time.Now().Before(deadline)
}

func (b *urlTestBatch) test(outbounds []adapter.Outbound, plan probePlan, interval time.Duration, force bool) {
	for _, detour := range outbounds {
		tag := detour.Tag()
		if b.checked[tag] || detour.Type() == C.TypeBlock {
			// a block fallback refuses every test: it answers by being chosen (selectAmong)
			continue
		}
		switch nested := detour.(type) {
		case *URLTest:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.batch.Go(tag, func() (any, error) {
				var nestedResult map[string]uint16
				if b.wait {
					nestedResult, _ = nested.group.urlTest(b.ctx, force)
				} else {
					nestedResult, _ = nested.group.urlTestRound(b.ctx, force, false)
					nested.group.requestUpdateCheck()
				}
				b.access.Lock()
				maps.Copy(b.result, nestedResult)
				b.access.Unlock()
				return nil, nil
			})
		case adapter.OutboundGroup:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.test(common.FilterNotNil(common.Map(nested.All(), func(it string) adapter.Outbound {
				member, _ := b.outbound.Outbound(it)
				return member
			})), plan, interval, force)
		default:
			// A member that some group tested within this round is not tested again. The
			// group's own test from the previous round must not count: it finished at most
			// one test timeout after that round began, so it is at least interval minus that
			// timeout old. Comparing with the whole interval made every other round skip it.
			history := b.history.LoadURLTestHistory(tag)
			if !force && history != nil && time.Since(history.Time) < interval-C.TCPTimeout {
				continue
			}
			b.checked[tag] = true
			b.batch.Go(tag, func() (any, error) {
				var testResult urlTestResult
				testResult.delay, testResult.err = testOutbound(b.ctx, b.outbound, plan.links[0], detour, b.slots)
				b.storeLinkResult(plan, tag, plan.links[0], testResult.err)
				if testResult.err != nil && !roundEnded(b.ctx) && !serverNotReached(detour, testResult.err) &&
					!(plan.alone && nameUnanswered(detour, testResult.err)) {
					// one URL that does not answer through a member is not the member down; a
					// member whose own server was not reached is (urltest_dead.go)
					if retry := plan.retryLink(b.history, tag); retry != "" {
						b.logger.Debug("outbound ", tag, " did not answer ", plan.links[0], ": ", testResult.err, "; trying ", retry)
						testResult.delay, testResult.err = testOutbound(b.ctx, b.outbound, retry, detour, b.slots)
						b.storeLinkResult(plan, tag, retry, testResult.err)
					}
				}
				// a test the Clash API asked for (plan.keep 0) leaves a member whose delay is the
				// median of the rounds as it is: one test with the URL of the client is no round
				byClient := plan.keep == 0 && b.history.URLTestSmoothed(tag)
				if testResult.err != nil {
					if roundEnded(b.ctx) || byClient {
						return nil, nil
					}
					b.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)
					b.down(tag, time.Now())
				} else if byClient {
					b.access.Lock()
					b.result[tag] = testResult.delay
					b.access.Unlock()
				} else {
					if b.ctx.Err() != nil {
						// the round ended with its group (podkop-engine): the tag may be
						// another outbound's by now
						return nil, nil
					}
					delay := testResult.delay
					if plan.keep > 0 {
						delay = b.history.StoreURLTestSample(tag, plan.round, plan.keep, delay, time.Now())
						b.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms, the median of the last ", plan.keep, " rounds ", delay, "ms")
					} else {
						b.logger.Debug("outbound ", tag, " available: ", delay, "ms")
					}
					b.up(tag, &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: delay,
					})
					testResult.delay = delay
					b.access.Lock()
					b.result[tag] = testResult.delay
					b.access.Unlock()
				}
				return nil, nil
			})
		}
	}
}

// down and up write what a test of the round found of a member: through the group of the
// round, when it has one.
func (b *urlTestBatch) down(tag string, at time.Time) {
	if b.group != nil {
		b.group.memberDown(tag, at)
		return
	}
	b.history.StoreURLTestFailure(tag, at)
}

func (b *urlTestBatch) up(tag string, result *adapter.URLTestHistory) {
	if b.group != nil {
		b.group.memberUp(tag, result)
		return
	}
	b.history.StoreURLTestHistory(tag, result)
}

func (g *URLTestGroup) performUpdateCheck() {
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	g.updateSelection()
}

// updateSelection is performUpdateCheck under its lock. A group that was closed selects no
// more (podkop-engine): its download test is canceled with it, and what it would choose then
// was not tested.
func (g *URLTestGroup) updateSelection() {
	if g.closed.Load() {
		return
	}
	if g.selectionMayWait() {
		// new dials already pass over a member without a test result while the selection
		// waits (selectionPending), which the download test may make long
		g.closeUnanswered()
	}
	var (
		updated  bool
		selected bool
	)
	// the selection is read by every dial, which may run while it changes: stored atomically
	outbound, exists := g.selectTested()
	if g.closed.Load() {
		return
	}
	if outbound != nil {
		if current := g.selectedOutboundTCP.Load(); current == nil || (exists && outbound != current) {
			if current != nil {
				updated = true
				g.noteReturn(&g.returnedTCP, current, outbound)
				if g.isFallback(outbound) {
					g.logger.Warn("switched from outbound ", current.Tag(), " to fallback ", outbound.Tag())
					if !g.isFallback(current) {
						g.fellFrom(current)
					}
				} else {
					g.logger.Warn("switched from outbound ", current.Tag(), " to ", outbound.Tag())
				}
			}
			g.selectedOutboundTCP.Store(outbound)
			selected = true
		}
	}
	if outbound, exists := g.selectUDP(); outbound != nil {
		if current := g.selectedOutboundUDP.Load(); current == nil || (exists && outbound != current) {
			if current != nil {
				updated = true
				g.noteReturn(&g.returnedUDP, current, outbound)
			}
			g.selectedOutboundUDP.Store(outbound)
			selected = true
		}
	}
	if g.closed.Load() {
		return
	}
	g.updateBalance()
	// the connections of a balance do not go by the choice: a new one moves none of them
	if updated && g.mode != modeBalance {
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
	}
	if selected {
		g.history.NotifyUpdated()
	}
	g.retryBlock()
	g.closeUnanswered()
	g.closeSilent()
	g.closeUDPDown()
	g.closeReturned()
}

// blockRetryFirst is how soon a round follows a selection that left a block fallback chosen
// (podkop-engine), twice as long each time it still does, at most an interval. Block is
// never tested and the dials it refuses reach no member, so without these rounds the
// servers would come back at the next periodic round only, minutes after the network that
// failed them (an outage of the provider, a start before the WAN is up).
var blockRetryFirst = 30 * time.Second

// retryBlock arms that round while the TCP choice is a block fallback, and forgets the delay
// once it is not. Called under updateAccess.
func (g *URLTestGroup) retryBlock() {
	current := g.selectedOutboundTCP.Load()
	if current == nil || current.Type() != C.TypeBlock || !g.isFallback(current) {
		g.blockRetry = 0
		if g.blockRetryTimer != nil {
			g.blockRetryTimer.Stop()
			g.blockRetryTimer = nil
		}
		return
	}
	if g.blockRetryTimer != nil {
		return
	}
	if g.blockRetry == 0 {
		g.blockRetry = blockRetryFirst
	} else {
		g.blockRetry = min(2*g.blockRetry, g.interval)
	}
	var timer *time.Timer
	timer = time.AfterFunc(g.blockRetry, func() {
		g.updateAccess.Lock()
		if g.blockRetryTimer == timer {
			// a selection may have disarmed this timer and armed another while this waited
			g.blockRetryTimer = nil
		}
		// an idle group is tested again when a dial comes (Touch), a paused network when it
		// is back (watchPause); the retries then start over from the first delay
		resting := g.closed.Load() || g.ctx.Err() != nil || g.networkPaused() || (time.Since(g.lastActive.Load()) > g.idleTimeout && !g.carrying())
		if resting {
			g.blockRetry = 0
		}
		g.updateAccess.Unlock()
		if !resting {
			// not forced: the members without a result, the ones block stands for, are
			// tested anyway, and a round in progress selects at its end
			g.CheckOutbounds(g.ctx, false)
		}
	})
	g.blockRetryTimer = timer
}
