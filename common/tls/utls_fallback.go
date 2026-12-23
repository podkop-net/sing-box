//go:build with_utls

package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	utls "github.com/metacubex/utls"
)

const (
	// handshakes of one dial; the next dial goes on with the list
	utlsFallbackAttempts = 4
	// local addresses whose choice is remembered
	utlsFallbackPaths = 8
	// The other fingerprint with the X25519MLKEM768 key share that the fallback goes on to when
	// the ClientHello without the key share is refused (by a REALITY server since Xray-core
	// v26.9.8) or not let through. It passes the Russian DPI that freezes the connections of
	// Chrome 133 with the key share (chrome up to podkop-engine r33), and of safari and
	// randomized as well, when many are made to one server at once: measured with Firefox 148
	// in October 2026, with Firefox 148 and 162 in December.
	utlsFallbackWithKeyShare = "firefox"
	// lines remembered so as not to be repeated
	utlsFallbackLines = 64
	// times in a row a candidate may be answered again after it was not, before the next
	// time counts against it
	utlsFallbackAgain = 3
	// such a time is one of a row when the ClientHello that went unanswered was among
	// this many first ones sent since the rest before it ended
	utlsFallbackFirst = 10
)

var (
	// a configuration without the option experimental.utls_fallback turns the fallback on
	// with any value of SING_BOX_UTLS_FALLBACK
	utlsFallbackEnvironment = os.Getenv("SING_BOX_UTLS_FALLBACK")
	// a line that comes again within this time is counted, not written
	utlsFallbackLogInterval = 10 * time.Second
	// The fallback of a path rests when what leaves a ClientHello unanswered turns out
	// not to choose by the ClientHello: every candidate went unanswered (a block of the
	// address or of the name, a server that is down), or the one that went unanswered is
	// answered on another connection (a loss on the way). Another ClientHello does not help
	// there, and every further try is one more connection. While the fallback rests,
	// connections are made with the candidate that worked last, the configured fingerprint
	// when none has. The rest after the whole list is twice as long when the next one begins
	// as soon after it, up to the maximum.
	utlsFallbackRest    = 30 * time.Second
	utlsFallbackRestMax = 10 * time.Minute
	// without a ClientHello left unanswered for this long, what was before is forgotten
	utlsFallbackQuiet = 5 * time.Minute
	// A choice is kept this long, also across restarts in the cache file; then one dial
	// tries the first candidate again: the server may have been updated, the path changed.
	utlsFallbackRecheck = 24 * time.Hour
	// A dial waits this long at most for the probe of another. A probe takes a second or
	// two, four unanswered ClientHellos about four on a path of 50 ms; one that takes longer
	// is kept by something else (a server that is down, a TCP handshake that does not end),
	// and the dials behind it would go one at a time, each waiting out its timeout.
	utlsFallbackProbeWait = 5 * time.Second
)

// utlsFallbackCandidate is a ClientHello the fallback may send: a fingerprint, with or
// without its X25519MLKEM768 key share. order: the order of the cipher suites of a REALITY
// hello; chachaSeal: its session ID is sealed with ChaCha20-Poly1305 (realitySessionIDSeal).
// The order of a TLS hello is the client's, whatever the candidate.
type utlsFallbackCandidate struct {
	name       string
	id         utls.ClientHelloID
	noMLKEM    bool
	order      suiteOrder
	chachaSeal bool
}

// String names the candidate in the lines of the fallback and in the cache file, which keeps
// the choice for a server by this name. The name of a hello that is not the fingerprint's own
// says its order. So a choice of AES-GCM that r33 or r34 kept on a CPU without AES hardware
// ("firefox", "edge", "chrome without X25519MLKEM768") names no candidate there now, and the
// server is searched again: it may take ChaCha20-Poly1305 first now that the hello is sealed for
// it, and the choice would otherwise have been kept, a day at a time, for as long as the server
// takes AES-GCM.
func (c utlsFallbackCandidate) String() string {
	name := c.fingerprint()
	switch {
	case c.chachaSeal:
		name += " (ChaCha20-Poly1305 first, session ID sealed with it)"
	case c.order == suitesChaChaFirst:
		name += " (ChaCha20-Poly1305 first)"
	case c.order == suitesAESFirst:
		name += " (AES-GCM first)"
	}
	return name
}

// fingerprint names the candidate without its order: what the block detector is told of the
// hello in use. The detector of podkop takes a name other than the configured fingerprint, with
// or without its key share, for a fingerprint the fallback went on to; the order of the cipher
// suites makes no other fingerprint of it.
func (c utlsFallbackCandidate) fingerprint() string {
	name := c.name
	if c.noMLKEM {
		name += " without X25519MLKEM768"
	}
	return name
}

// classic tells a candidate whose ClientHello carries no X25519MLKEM768 key share.
func (c utlsFallbackCandidate) classic() bool {
	return c.noMLKEM || utlsClassicFingerprint(c.name)
}

// hello describes the ClientHello for the texts about a server that refuses it.
func (c utlsFallbackCandidate) hello() realityHello {
	return realityHello{
		name:        c.fingerprint(),
		classic:     c.classic(),
		chachaFirst: c.order.of(c.id) == suitesChaChaFirst,
		chachaSeal:  c.chachaSeal,
	}
}

// utlsClassicFingerprint tells a fingerprint whose ClientHello carries no X25519MLKEM768
// key share.
func utlsClassicFingerprint(name string) bool {
	switch name {
	case "edge", "ios", "qq", "360", "android":
		return true
	}
	return false
}

// utlsKeyShareFirst tells a fingerprint whose hello the fallback sends first as the browser does,
// with the X25519MLKEM768 key share: every server takes it but a REALITY server of up to Xray-core
// v25.4.30 (sing-box v1.11) whose target takes that key exchange, and these versions of the browsers
// send no hello without it. Bursts of 20 and 50 connections with the hellos of Chrome 155, Edge 159
// and Firefox 162 passed four lines whose DPI froze Chrome 133 in 24 of 31 bursts (2026-12-17).
//
// Not Safari 26.3, the hello of safari and of a random that has drawn it: with the key share it froze
// the server in 4 of 4 bursts from a GL-MT6000 on such a line, each with its first 16 connections, made
// at once; so did Chrome 133, and the three above froze none in bursts of 64 (2026-12-23). Not
// randomized: with the key share 0 of 20 and 0 of 50 of its connections got through in October 2026, and
// the server was frozen for more than 150 s.
func utlsKeyShareFirst(configured string, id utls.ClientHelloID) bool {
	return !utlsClassicFingerprint(configured) && id != helloSafari26_3 && id.Client != utls.HelloRandomizedALPN.Client
}

// utlsFallbackPath is what the fallback has learned from one local address.
//
// A path begins with the first candidate, or with the one chosen for the server before (the
// cache file) when that was less than utlsFallbackRecheck ago. A server that refuses the
// ClientHello of a candidate (answers it as a stranger's) makes the path go on at once. A
// candidate is left for the next when its ClientHello goes unanswered; the first one, and
// one that has completed a handshake on this path, only when that happens on two
// connections in a row, the second made after the first was given up: one unanswered
// ClientHello may be a second of loss, while a new connection is made over a path that has
// just carried its SYN. When such a candidate is answered after all, the fallback rests
// (see above); after utlsFallbackAgain such rests in a row the next unanswered ClientHello
// counts at once: what drops a part of the ClientHellos of one kind looks like a loss each
// time. The rests are in a row when the ClientHello that began each was among the first
// utlsFallbackFirst sent since the rest before it: a filter that drops one kind in twenty or
// more does that as a rule, a loss of one ClientHello in a hundred seldom.
type utlsFallbackPath struct {
	local netip.Addr
	// the candidate in use
	position int
	// candidates left in a row, of them those that the server answered and refused, and of these
	// those it took for a stranger's
	failed    int
	refused   int
	strangers int
	// the candidates that have completed a handshake on this path, a bit each, and the
	// one that did last (-1: none); a candidate refused since is in neither
	worked uint64
	last   int
	// the one that did last, whether refused since or not (-1: none): what a REALITY list rests on
	good int
	// when the candidate in use was chosen or confirmed last, and the candidate this path
	// kept as the choice for the server then (-1: none)
	chosen time.Time
	choice int
	// a dial is trying the first candidate again, the choice being old
	rechecking bool
	// a candidate got through where one before it in the list had until then: the next dial tries
	// those before it again (answered); and when that was so last
	doubt   bool
	doubted time.Time
	// when the ClientHello of the candidate in use went unanswered for the first time
	suspected time.Time
	// when the server closed the connection of the candidate in use for the first time since that one
	// completed a handshake (failed)
	closed time.Time
	// rests in a row that the candidate in use began by being answered again, and the
	// ClientHellos sent with it and watched since the last of them ended
	again int
	sent  int
	// until when the fallback rests, and the candidate the path goes on with after the rest
	// (-1: the one it rests on)
	restUntil time.Time
	resume    int
	// the last rest after a whole list: how long it was, and when it ended
	rest           time.Duration
	exhaustedUntil time.Time
	// the candidate this path last told the block detector of (-1: none), and the one the log
	// was last told is used
	reported int
	told     int
}

// twice tells whether the candidate in use is left only after two unanswered connections:
// the first one and one that has worked here.
func (p *utlsFallbackPath) twice() bool {
	return p.position == 0 || p.worked&(1<<p.position) != 0
}

type utlsFallbackLine struct {
	written time.Time
	// times it came again since it was written
	more int
}

// utlsFallback is shared by a client configuration and its clones.
type utlsFallback struct {
	logger logger.ContextLogger
	// The option of the fallback is on. Off, only a list with ChaCha20-Poly1305 first is left of
	// it: the orders of the cipher suites of the configured fingerprint (chachaCandidates), and no
	// ClientHello is watched (utlsFallbackDial.refusalsOnly).
	enabled bool
	// the ClientHellos in the order they are tried
	candidates []utlsFallbackCandidate
	// the first of them has the X25519MLKEM768 key share, those after it are for what that one does
	// not get through (utlsKeyShareFirst)
	keyShareFirst bool
	// The candidates are hellos of a REALITY client. Every one of such a list is refused by the
	// servers of some time (realityHello.refusedBy), one with the X25519MLKEM768 key share as well as
	// one without, so what the fallback does between the lists is stricter: rests, failed, the
	// recheck.
	reality bool
	// the first of them has ChaCha20-Poly1305 first (chachaCandidates)
	chachaFirst bool
	// what is used when nothing has worked: the configured fingerprint as it is; of a REALITY list
	// the one without the key share, with AES-GCM first, which every server takes but one since
	// Xray-core v26.9.8
	configured int
	// of a REALITY list: the candidate with the key share for the servers since then (-1: none)
	keyShare int
	// with tls.spoof the forged ClientHello may be what the path does not let through: the
	// lines say so
	spoof bool
	// the cache file is found at the first dial: the box registers it after it has made the
	// outbounds, whose clients make the fallback
	ctx   context.Context
	cache adapter.CacheFile
	// what the choice of the server is kept under in the cache file: the configured
	// fingerprint, the server name and the server
	key    string
	access sync.Mutex
	paths  []*utlsFallbackPath
	lines  map[string]*utlsFallbackLine
	// the choice read from the cache file (-1: none) and when it was made
	saved   int
	savedAt time.Time
	// a candidate has completed a handshake or was read from the cache file: no dial waits
	known bool
	// while nothing is known, the dial that tries the candidates; the others wait for it
	// so that a burst of connections does not try all of them at once: a server refusing a
	// ClientHello counts every refusal, and a path freezes on a burst
	probing chan struct{}
	// until when a path rests: its dials are made as without the fallback, and none waits
	// for a probe, which would make them one at a time, each waiting out its timeout
	restUntil time.Time
	// the writes of the choice to the cache file, made in the order the choices were: a
	// write waits for the file (a batch of bbolt) and is not made under access
	storing sync.Mutex
	stored  time.Time
	// what the block detector reads of the server (podkop-engine)
	outcome detectOutcomeWriter
	// The first candidate was refused as a stranger's, and neither has it completed a handshake
	// since, nor has a candidate with the key share failed its verification, nor has the list
	// ended. A wrong key does this as well: only a later candidate that completes tells the
	// server is one since Xray-core v26.9.8.
	sawRefused bool
}

// utlsFallbackEnabled tells whether the fallback is on: the option
// experimental.utls_fallback of the configuration when it is there, else the environment.
// The list of fingerprints the option may carry is no longer used: the candidates are
// fixed (newUTLSFallback).
func utlsFallbackEnabled(ctx context.Context) bool {
	configured := service.FromContext[*option.UTLSFallbackOptions](ctx)
	if configured == nil {
		return utlsFallbackEnvironment != ""
	}
	return configured.Enabled
}

// newUTLSFallback makes the fallback of a client with the fingerprint configured (of the ID
// configuredID), nil when it is off and no other hello can be needed. Its candidates, each once:
//
//  1. the configured fingerprint as it is, what the browser sends;
//  2. the same without its X25519MLKEM768 key share, as stock sing-box sent it under REALITY up to
//     1.14.4: a small ClientHello for a path that drops the large one, and for a REALITY server
//     of up to Xray-core v25.4.30 whose target takes X25519MLKEM768;
//  3. firefox with the key share, which a REALITY server since Xray-core v26.9.8 asks for and the
//     DPI that freezes others lets through; for a REALITY client with ChaCha20-Poly1305 first (a CPU
//     without AES hardware) and then with AES-GCM first.
//
// A fingerprint without the key share has no second one. safari and randomized begin with the second
// and have the first at the end (utlsKeyShareFirst), or not at all where firefox is there in both
// orders.
//
// order: how the hellos of the client order their cipher suites (suiteOrdersOf). When a
// REALITY hello of the configured fingerprint puts ChaCha20-Poly1305 first, the candidates are
// those of chachaCandidates, also with the fallback off: servers refuse such a hello that took the
// one with AES-GCM first.
func newUTLSFallback(ctx context.Context, logger logger.ContextLogger, configured string, configuredID utls.ClientHelloID, reality bool, spoof bool, order suiteOrder) *utlsFallback {
	enabled := utlsFallbackEnabled(ctx)
	chachaFirst := reality && order.of(configuredID) == suitesChaChaFirst
	if !enabled && !chachaFirst {
		return nil
	}
	if logger == nil {
		logger = log.StdLogger()
	}
	if configured == "" {
		configured = "chrome"
	}
	fallback := &utlsFallback{
		logger:   logger,
		enabled:  enabled,
		keyShare: -1,
		spoof:    spoof,
		ctx:      ctx,
		lines:    make(map[string]*utlsFallbackLine),
		saved:    -1,
	}
	fallback.reality = reality
	fallback.keyShareFirst = enabled && utlsKeyShareFirst(configured, configuredID)
	if chachaFirst {
		fallback.chachaFirst = true
		fallback.candidates, fallback.keyShare = chachaCandidates(configured, configuredID, enabled)
		fallback.configured = len(fallback.candidates) - 1
		return fallback
	}
	if !reality {
		// the order of a TLS hello is no matter of the candidate
		order = suitesOfFingerprint
	}
	asConfigured := utlsFallbackCandidate{name: configured, id: configuredID, order: order.of(configuredID)}
	small := asConfigured
	small.noMLKEM = !utlsClassicFingerprint(configured)
	var candidates []utlsFallbackCandidate
	if fallback.keyShareFirst {
		candidates = append(candidates, asConfigured)
	}
	withoutKeyShare := len(candidates)
	candidates = append(candidates, small)
	// the same ClientHello is not tried twice: random may have taken firefox
	id, err := uTLSClientHelloID(utlsFallbackWithKeyShare)
	if err == nil && id != configuredID {
		withKeyShare := utlsFallbackCandidate{name: utlsFallbackWithKeyShare, id: id, order: order.of(id)}
		candidates = append(candidates, withKeyShare)
		if withKeyShare.order == suitesChaChaFirst {
			// servers refuse this one that took it with AES-GCM first (chachaCandidates): what is
			// left for them on a path that does not let the configured fingerprint through
			withKeyShare.order = suitesAESFirst
			candidates = append(candidates, withKeyShare)
		}
	}
	// Where firefox is there in both orders the full hello is left out. The servers that take it take
	// firefox with AES-GCM first as well, and with a fourth candidate one dial would not get from the
	// second one round to the first when a server is replaced by an older one that closes the connection:
	// the second, having worked, is tried twice then (failed).
	if small.noMLKEM && !fallback.keyShareFirst && len(candidates) < 3 {
		candidates = append(candidates, asConfigured)
		fallback.configured = len(candidates) - 1
	}
	if len(candidates) < 2 {
		return nil
	}
	if reality {
		// one of the first two has the key share, the other has not
		fallback.configured, fallback.keyShare = withoutKeyShare, 1-withoutKeyShare
	}
	fallback.candidates = candidates
	return fallback
}

// chachaCandidates are the ClientHellos of a REALITY client whose configured fingerprint puts
// ChaCha20-Poly1305 first (a CPU without AES hardware, or chacha20_first), and the place of the
// one with the X25519MLKEM768 key share. No hello with ChaCha20-Poly1305 first is taken by every
// server (realitySessionIDSeal), and a link does not say which server is behind it:
//
//  1. the configured fingerprint as it is, ChaCha20-Poly1305 first: the hello the browser sends on
//     such a CPU, which a server since Xray-core v25.5.16 takes, one of sing-box since v1.12.10, and
//     one before v1.8.3 (sing-box v1.12) whose target does not take X25519MLKEM768;
//  2. without its key share and with the session ID sealed with ChaCha20-Poly1305: a server of
//     Xray-core v1.8.3 to v25.4.30 or of sing-box v1.12.0 to v1.12.9. Without the key share: Xray-core
//     of that time does not serve a connection whose target takes X25519MLKEM768 of the client;
//  3. without its key share, sealed with AES-GCM: a server before those whose target takes
//     X25519MLKEM768, and a newer one on a path that drops the large hello;
//  4. the same with AES-GCM first, what podkop-engine sent up to r33: the way back, which every
//     server takes but one since v26.9.8.
//
// randomized begins with the third (utlsKeyShareFirst); firefox is what it has with the key share,
// in the second place. A fingerprint without the key share (edge, Edge 85) begins with it as well:
// its servers since v26.9.8 get the one of the browser's present version, edge159, in the third
// place, after the hello for the older servers, which is where links with fp=edge lead as a rule (the
// three of the provider links of 2026-12-17 were such servers).
//
// With the fallback off (enabled) nobody asked for another fingerprint or for one without its key
// share: the candidates are the configured fingerprint as it is, with its session ID sealed with
// AES-GCM, with ChaCha20-Poly1305, and with AES-GCM first, the hello such a client sent up to
// r34, so it keeps every server it had.
func chachaCandidates(configured string, id utls.ClientHelloID, enabled bool) (candidates []utlsFallbackCandidate, keyShare int) {
	asConfigured := utlsFallbackCandidate{name: configured, id: id, order: suitesChaChaFirst}
	small := asConfigured
	small.noMLKEM = enabled && !utlsClassicFingerprint(configured)
	sealed, aesFirst := small, small
	sealed.chachaSeal = true
	aesFirst.order = suitesAESFirst
	switch {
	case !enabled:
		return []utlsFallbackCandidate{asConfigured, sealed, aesFirst}, -1
	case utlsKeyShareFirst(configured, id):
		return []utlsFallbackCandidate{asConfigured, sealed, small, aesFirst}, 0
	case small.noMLKEM:
		firefox := utlsFallbackCandidate{name: utlsFallbackWithKeyShare, id: helloFirefox162, order: suitesChaChaFirst}
		return []utlsFallbackCandidate{small, firefox, sealed, aesFirst}, 1
	default:
		edge := utlsFallbackCandidate{name: "edge159", id: helloEdge159, order: suitesChaChaFirst}
		return []utlsFallbackCandidate{small, sealed, edge, aesFirst}, 2
	}
}

// warn writes a line of the fallback, once in utlsFallbackLogInterval: a path that answers
// no ClientHello gives the same lines on every connection. The next time the line is
// written it says how many times it came meanwhile. The caller holds the lock.
func (f *utlsFallback) warn(message ...any) {
	text := F.ToString(message...)
	now := time.Now()
	line := f.lines[text]
	if line != nil && now.Sub(line.written) < utlsFallbackLogInterval {
		line.more++
		return
	}
	if line == nil {
		if len(f.lines) >= utlsFallbackLines {
			clear(f.lines)
		}
		line = new(utlsFallbackLine)
		f.lines[text] = line
	}
	if line.more > 0 {
		f.logger.Warn(text, " (", line.more, " more in the last ", now.Sub(line.written).Round(time.Second), ")")
	} else {
		f.logger.Warn(text)
	}
	line.written = now
	line.more = 0
}

// choiceName names a candidate in the cache file. After a first one with the key share the others say
// so. The fallback of r33 and r34 had none there: it began without the key share, which nearly every
// server takes, so what it chose does not tell that the server or the path does not take the hello
// with it. Such a choice names no candidate now, and the server is searched again, once: a server that
// takes the first candidate gets it from the first connection on, not a day later.
func (f *utlsFallback) choiceName(index int) string {
	name := f.candidates[index].String()
	if f.keyShareFirst && index > 0 {
		name += " after " + f.candidates[0].String()
	}
	return name
}

// load reads the choice for the server from the cache file, once: the first dial gives the
// key. outcome: the block detector is told what the dials meet. The caller holds the lock.
//
// The full hello of a list that begins without its key share (utlsKeyShareFirst) is not taken from the
// file: every connection would begin with a hello that freezes a server when many are made at once. For
// random the name does not even tell that this hello got through: random draws a browser at every start
// of the program, and what one start kept for the hello of Chrome or Firefox has the name of Safari's
// in the next. The server is searched again instead, from the first candidate.
func (f *utlsFallback) load(serverName string, destination M.Socksaddr, outcome bool) {
	if f.key != "" {
		return
	}
	f.key = adapter.DetectOutcomeKey(f.candidates[f.configured].name, serverName, destination)
	f.cache = service.FromContext[adapter.CacheFile](f.ctx)
	if f.cache == nil {
		return
	}
	if outcome {
		f.outcome.open(f.cache, f.key)
	}
	choice, at, loaded := f.cache.LoadUTLSChoice(f.key)
	if !loaded || time.Since(at) >= utlsFallbackRecheck {
		return
	}
	first := f.candidates[0]
	for index, candidate := range f.candidates {
		if f.choiceName(index) != choice {
			continue
		}
		if first.noMLKEM && candidate.name == first.name && !candidate.noMLKEM {
			return
		}
		f.saved, f.savedAt = index, at
		f.known = true
		return
	}
}

// store keeps the candidate in use of a path as the choice for the server; the cache file
// is written in the background. The caller holds the lock.
func (f *utlsFallback) store(path *utlsFallbackPath, now time.Time) {
	path.chosen, path.choice = now, path.position
	f.saved, f.savedAt = path.position, now
	if f.cache == nil || f.key == "" {
		return
	}
	cache, key, choice := f.cache, f.key, f.choiceName(path.position)
	go func() {
		f.storing.Lock()
		defer f.storing.Unlock()
		if now.Before(f.stored) {
			// a later choice is written already
			return
		}
		f.stored = now
		_ = cache.StoreUTLSChoice(key, choice, now)
	}()
}

// path returns what is known of a local address. The caller holds the lock.
func (f *utlsFallback) path(local netip.Addr) *utlsFallbackPath {
	for index, path := range f.paths {
		if path.local == local {
			// the most recently used first
			copy(f.paths[1:index+1], f.paths[:index])
			f.paths[0] = path
			return path
		}
	}
	path := &utlsFallbackPath{local: local, last: -1, good: -1, resume: -1, choice: -1, reported: -1, told: -1}
	if f.saved >= 0 {
		// what was chosen for the server before, on this or another address
		path.position, path.last, path.chosen, path.choice = f.saved, f.saved, f.savedAt, f.saved
		path.good = f.saved
		path.worked = 1 << f.saved
	}
	if len(f.paths) < utlsFallbackPaths {
		f.paths = append(f.paths, nil)
	}
	copy(f.paths[1:], f.paths)
	f.paths[0] = path
	return path
}

func (f *utlsFallback) names() string {
	names := ""
	for index, candidate := range f.candidates {
		if index > 0 {
			names += ", "
		}
		names += candidate.String()
	}
	return names
}

// advance takes the next candidate of a path. The caller holds the lock.
func (f *utlsFallback) advance(path *utlsFallbackPath) {
	path.position = (path.position + 1) % len(f.candidates)
	path.failed++
	path.suspected, path.closed = time.Time{}, time.Time{}
	path.again, path.sent = 0, 0
}

// rests puts the fallback of a path to rest for the given time, on the candidate that
// completed a handshake last, the configured fingerprint as it is when none has: its
// connections are made as without the fallback. After the rest the path goes on with that
// candidate, or tries the list again from the first when none has completed a handshake.
//
// A candidate refused since it completed one is not the last that worked. In a list of REALITY
// hellos the path rests on it all the same: a server that refused every ClientHello for a moment
// (its clock, a restart, the site it borrows its certificate from) takes that one again, and may
// refuse the one that is used when nothing has worked. The caller holds the lock.
func (f *utlsFallback) rests(path *utlsFallbackPath, now time.Time, rest time.Duration) {
	path.restUntil = now.Add(rest)
	if path.restUntil.After(f.restUntil) {
		f.restUntil = path.restUntil
	}
	path.position = path.last
	path.resume = -1
	path.strangers = 0
	if path.position < 0 {
		path.position = f.configured
		path.resume = 0
		if f.reality && path.good >= 0 {
			path.position = path.good
		}
	}
	path.failed, path.refused = 0, 0
	path.suspected, path.closed = time.Time{}, time.Time{}
	path.sent = 0
}

// other is the candidate a dial goes on to when a server refuses the one its path rests on, -1
// for none: tried are those the dial has made a handshake with. No REALITY hello is taken by every
// server, and a rest can last utlsFallbackRestMax: a server that is well again, or one that takes the
// place of another meanwhile, would be lost until its end. Where a list has both candidates here, one
// of them is taken by a server of any age.
func (f *utlsFallback) other(tried uint64) int {
	if f.reality {
		for _, index := range []int{f.keyShare, f.configured} {
			if index >= 0 && tried&(1<<index) == 0 {
				return index
			}
		}
	}
	return -1
}

// exhausted is the verdict of a list that was gone through without one handshake: the
// fallback rests, twice as long as the last time when that was not long ago. refusal is
// the failure of the candidate that closed the list, nil when its ClientHello went
// unanswered. It returns what the dial says of it. The block detector is told through the
// writer, which has no place in the cache file unless the dials are watched. The caller holds the
// lock.
func (f *utlsFallback) exhausted(path *utlsFallbackPath, now time.Time, destination M.Socksaddr, closing string, refusal error) string {
	// counted from the last rest of this kind: a rest for a candidate answered again may
	// have come since
	if path.rest > 0 && now.Sub(path.exhaustedUntil) < path.rest {
		path.rest = min(2*path.rest, utlsFallbackRestMax)
	} else {
		path.rest = utlsFallbackRest
	}
	path.exhaustedUntil = now.Add(path.rest)
	// the rest below zeroes the count
	outcome := adapter.DetectNoAnswer
	if path.refused > 0 {
		outcome = adapter.DetectFailed
	}
	said := F.ToString("ClientHello unanswered with all of ", f.names())
	line := F.ToString("ClientHello to ", destination, " unanswered with all of ", f.names())
	if path.refused > 0 {
		// some were answered, and the handshake failed after that
		counted := F.ToString(" (", path.failed-path.refused, " unanswered, ", path.refused, " refused")
		if refusal != nil {
			counted = F.ToString(counted, "; ", closing, ": ", refusal)
		}
		if path.strangers == len(f.candidates) && f.enabled {
			// each age of the servers takes one of them: the ClientHello is not the cause
			counted = F.ToString(" (the server took every one for a stranger's: ", realityStrangerNote, ", or a clock that is off")
		}
		said = F.ToString("none of ", f.names(), " got through", counted, ")")
		line = F.ToString("none of ", f.names(), " got through to ", destination, counted, ")")
	}
	f.rests(path, now, path.rest)
	kept := f.candidates[path.position].String()
	switch {
	case path.position != f.configured || path.last >= 0 || f.reality && path.good >= 0:
		kept += " is used: it worked here last"
	case f.reality:
		kept += " is used meanwhile"
	default:
		kept += " is used as configured"
	}
	resting := "the fallback"
	if !f.enabled {
		resting = "the search for a ClientHello"
	}
	f.warn("tls: ", line, f.cause(), "; ", resting, " rests for ", path.rest, ", ", kept)
	// no candidate that followed the refusal of the first one completed: it told nothing
	f.sawRefused = false
	f.outcome.failed(now, outcome)
	return said + f.cause()
}

// cause is what a line about ClientHellos nobody answered adds when tls.spoof is on.
func (f *utlsFallback) cause() string {
	if f.spoof {
		return "; tls.spoof is enabled and may be the cause"
	}
	return ""
}

// utlsFallbackDial follows one dial: fingerprintDial.
type utlsFallbackDial struct {
	fallback    *utlsFallback
	destination M.Socksaddr
	// the server name, a part of the key of the choice
	serverName string
	// configuration returns the configuration of the dial with a candidate
	configuration func(candidate utlsFallbackCandidate) Config
	// Only a refusal makes this dial leave the candidate in use, a REALITY server that takes the
	// ClientHello for a stranger's or closes the connection of one with the X25519MLKEM768 key share
	// (failed; what the search comes to after it is left for any failure): inside the connection of
	// another outbound, where there is no socket to watch the ClientHello on, and with the fallback
	// off. Nothing else such a dial meets tells of the ClientHello, no dial waits for another, the
	// local address says nothing, and the block detector is told by the dialer (the fallback off) or
	// not at all (through a tunnel).
	refusalsOnly bool
	// the connections are made inside those of another outbound (closedHere)
	tunnel bool
	path   *utlsFallbackPath
	// the candidate of the last attempt, and when its connection was made
	position  int
	connected time.Time
	attempts  int
	// the candidates this dial has made a handshake with, a bit each
	tried uint64
	// the last attempt is watched: not while the fallback rests
	watched bool
	// which of the watched ClientHellos sent since the last rest it is
	ordinal int
	// this dial tries the candidates while nothing is known (the others wait for it), or
	// tries again those before the choice, the choice being old, and is at this one of them
	probe   bool
	recheck bool
	walk    int
	// what this dial has gone on to in a rest (-1: nothing)
	other int
}

func (d *utlsFallbackDial) watches() bool {
	return !d.refusalsOnly
}

func (d *utlsFallbackDial) ready(ctx context.Context, destination M.Socksaddr) error {
	f := d.fallback
	d.destination = destination
	if d.refusalsOnly {
		// The dials of a burst go at once, as without the fallback: a probe of the block detector
		// is such a burst, and one that waits for another tells nothing of the path.
		f.access.Lock()
		defer f.access.Unlock()
		f.load(d.serverName, destination, false)
		return nil
	}
	timer := time.NewTimer(utlsFallbackProbeWait)
	defer timer.Stop()
	for {
		f.access.Lock()
		f.load(d.serverName, destination, true)
		if f.known || time.Now().Before(f.restUntil) {
			f.access.Unlock()
			return nil
		}
		if f.probing == nil {
			f.probing = make(chan struct{})
			d.probe = true
			f.access.Unlock()
			return nil
		}
		probing := f.probing
		f.access.Unlock()
		select {
		case <-probing:
		case <-timer.C:
			// the probe takes long: the dial goes on its own
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (d *utlsFallbackDial) done() {
	f := d.fallback
	f.access.Lock()
	defer f.access.Unlock()
	if d.probe {
		d.probe = false
		if f.probing != nil {
			close(f.probing)
			f.probing = nil
		}
	}
	if d.recheck {
		d.recheck = false
		d.path.rechecking = false
	}
}

func (d *utlsFallbackDial) attempt(conn net.Conn) (Config, bool) {
	f := d.fallback
	f.access.Lock()
	defer f.access.Unlock()
	if d.path == nil {
		var local netip.Addr
		if !d.refusalsOnly {
			local = M.AddrPortFromNet(conn.LocalAddr()).Addr().Unmap().WithZone("")
		}
		d.path = f.path(local)
	}
	path := d.path
	d.attempts++
	d.connected = time.Now()
	d.watched = !d.connected.Before(path.restUntil)
	if d.watched && path.resume >= 0 {
		// the first dial after a rest
		path.position, path.resume = path.resume, -1
	}
	d.position = path.position
	switch {
	case d.recheck:
		d.position = d.walk
	case d.other >= 0 && !d.watched:
		d.position = d.other
	}
	if d.watched {
		path.sent++
		d.ordinal = path.sent
		old := !path.chosen.IsZero() && d.connected.Sub(path.chosen) >= utlsFallbackRecheck
		if d.attempts == 1 && path.position != 0 && !path.rechecking && (old || path.doubt) {
			// the choice is old, or in doubt: this dial tries the first candidate again, the others go
			// on with the choice; refused, a REALITY hello makes way for the next before the
			// choice (failed)
			path.rechecking = true
			d.recheck = true
			d.position = 0
		}
	}
	d.tried |= 1 << d.position
	return d.configuration(f.candidates[d.position]), d.watched
}

// rechecked ends the try of the candidates before the choice again: answered or not, the choice
// is good for another utlsFallbackRecheck. The caller holds the lock.
func (d *utlsFallbackDial) rechecked(path *utlsFallbackPath, now time.Time, answered bool) {
	f := d.fallback
	d.recheck = false
	path.rechecking, path.doubt = false, false
	if answered {
		path.position = d.position
		path.worked |= 1 << d.position
		path.last, path.good = d.position, d.position
		path.failed, path.refused, path.strangers = 0, 0, 0
		path.suspected, path.closed = time.Time{}, time.Time{}
	}
	f.known = true
	f.store(path, now)
}

// recordAnswered tells the block detector of a completed handshake. Any such handshake clears
// the failures. The caller holds the lock.
func (d *utlsFallbackDial) recordAnswered(path *utlsFallbackPath, now time.Time) {
	f := d.fallback
	if d.position == 0 {
		f.sawRefused = false
	}
	// The fingerprint is told when this path goes on to another candidate, so two paths with
	// candidates of their own do not write by turns. A dial that began with a candidate the path
	// has left says only that the server answers.
	current := d.recheck || d.position == path.position
	report := current && path.reported != d.position
	if current {
		path.reported = d.position
	}
	candidate := f.candidates[d.position]
	name := candidate.fingerprint()
	f.outcome.answered(now, func(flags byte, fingerprint string) (byte, string) {
		switch {
		case d.position == 0 || candidate.classic():
			// The first candidate completed: nothing refuses it. Or a ClientHello without the
			// key share did: the server is none since Xray-core v26.9.8, whatever refused the
			// first candidate. A server of v25.4.30 or older refuses a hello with
			// ChaCha20-Poly1305 first and takes the same one with AES-GCM first.
			flags = 0
		case f.sawRefused:
			flags = adapter.DetectRefused
		default:
			flags &= adapter.DetectRefused
		}
		if report || (current && fingerprint == "") {
			fingerprint = name
		}
		return flags, fingerprint
	})
}

func (d *utlsFallbackDial) answered(cipherSuite uint16) {
	f := d.fallback
	f.access.Lock()
	defer f.access.Unlock()
	path := d.path
	now := time.Now()
	if d.position == d.other && now.Before(path.restUntil) {
		// What the path rested on is refused, this one is not: the others go on with it. It is no
		// choice: after the rest the list is tried from the first.
		path.position, path.resume = d.position, 0
	}
	d.recordAnswered(path, now)
	// what the connections to the server are made with from now on, for the log
	name := f.candidates[d.position].String()
	took := F.ToString("; the server ", d.destination, " took ", tls.CipherSuiteName(cipherSuite))
	if d.recheck {
		d.rechecked(path, now, true)
		path.told = d.position
		f.warn("tls: ", name, " is answered again; it is used from now on", took)
		return
	}
	// of a dial that began with a candidate the path has left
	if d.position != path.position {
		return
	}
	first := path.worked&(1<<d.position) == 0
	before := path.good
	path.worked |= 1 << d.position
	path.last, path.good = d.position, d.position
	path.closed = time.Time{}
	f.known = true
	if !d.watched || now.Before(path.restUntil) {
		// what a dial made during a rest got through with (the configured fingerprint as it
		// is when nothing has worked) is no choice of the fallback: it is not kept
		return
	}
	// A candidate taken where one before it in the list has worked does not tell that this one works no
	// more. A server that refused a single handshake takes the same as before, one that was updated
	// maybe another of the list, and a path that was gone for a few seconds lets everything through
	// again. So the candidate is no choice for utlsFallbackRecheck until the next dial has tried those
	// before it. Once in that time: a name that leads to servers of two ages by turns takes nothing
	// else for long.
	switch {
	case before > d.position:
		path.doubt = false
	case before >= 0 && before < d.position && (path.doubted.IsZero() || now.Sub(path.doubted) >= utlsFallbackRecheck):
		path.doubt, path.doubted = true, now
	}
	// kept when the choice of this path changes or gets old: two paths with choices of
	// their own do not write by turns
	if !path.doubt && (path.choice != d.position || now.Sub(path.chosen) >= utlsFallbackRecheck) {
		f.store(path, now)
	}
	if !path.suspected.IsZero() {
		// On this or on another connection: what left the other ClientHello unanswered did
		// not do so for the ClientHello alone.
		path.again++
		f.rests(path, now, utlsFallbackRest)
		f.warn("tls: ", name, " is answered after its ClientHello was not: a loss on the way, or something that does not choose by the ClientHello; the fallback rests for ", utlsFallbackRest)
		return
	}
	path.failed, path.refused, path.strangers = 0, 0, 0
	switch {
	case first && d.position != 0:
		f.warn("tls: ", name, " is answered where ", f.candidates[0], " was not; it is used from now on", took)
	case first:
		f.logger.Info("tls: ", name, " is answered; it is used", took)
	case path.told != d.position:
		// the choice of the cache file, or of another path
		f.logger.Info("tls: ", name, " is used as it was before", took)
	}
	path.told = d.position
}

func (d *utlsFallbackDial) unanswered(destination M.Socksaddr) (bool, error) {
	f := d.fallback
	f.access.Lock()
	defer f.access.Unlock()
	path := d.path
	last := f.candidates[d.position].String()
	now := time.Now()
	if d.recheck {
		// the first candidate is still not let through: the dial goes on with the choice
		d.rechecked(path, now, false)
		return true, nil
	}
	if !d.watched || now.Before(path.restUntil) {
		// Another dial has put the fallback to rest meanwhile. One that began before goes on as those of
		// the rest do, over a new connection, which the dialer makes once more itself (dial_fallback.go).
		// It is the queue of a slow uplink that holds the ClientHellos of a burst back: the first of them
		// to be answered begins the rest, and the others are no worse off for having begun earlier.
		return d.watched && d.attempts < utlsFallbackAttempts, E.New("ClientHello unanswered with ", last)
	}
	// another dial may have moved on already
	if path.position == d.position {
		if path.suspected.IsZero() && (d.ordinal > utlsFallbackFirst || now.Sub(path.restUntil) > utlsFallbackQuiet) {
			// not soon after the last rest: a row of them begins anew
			path.again = 0
		}
		if path.twice() && path.again < utlsFallbackAgain && (path.suspected.IsZero() || !d.connected.After(path.suspected)) {
			// the first time, or of a connection made before that
			if path.suspected.IsZero() {
				path.suspected = now
			}
			if d.attempts >= utlsFallbackAttempts {
				f.warn("tls: ClientHello to ", destination, " unanswered with ", last, ", the next connection tries it once more")
				return false, E.New("ClientHello unanswered with ", last)
			}
			f.warn("tls: ClientHello to ", destination, " unanswered with ", last, ", trying it once more")
			return true, nil
		}
		f.advance(path)
	}
	if path.failed >= len(f.candidates) {
		return false, E.New(f.exhausted(path, now, destination, last, nil))
	}
	next := f.candidates[path.position].String()
	if d.attempts >= utlsFallbackAttempts {
		f.warn("tls: ClientHello to ", destination, " unanswered with ", last, ", the next connection tries ", next)
		return false, E.New("ClientHello unanswered with ", last)
	}
	f.warn("tls: ClientHello to ", destination, " unanswered with ", last, ", retrying with ", next)
	return true, nil
}

func (d *utlsFallbackDial) failed(ctx context.Context, destination M.Socksaddr, err error) bool {
	f := d.fallback
	f.access.Lock()
	defer f.access.Unlock()
	if d.closedHere(err) {
		// The server has said nothing of the ClientHello: what is known of it stays as it is, and the
		// dial makes its connection again with the same one. Where only a refusal moves a dial on it ends,
		// as one without a search.
		return !d.refusalsOnly && ctx.Err() == nil && d.attempts < utlsFallbackAttempts
	}
	path := d.path
	now := time.Now()
	var strangerErr *realityStrangerError
	refused := errors.As(err, &strangerErr)
	if refused && d.position == 0 {
		f.sawRefused = true
	}
	if !refused && !f.candidates[d.position].classic() && realityVerificationError(err) {
		// A hello with the key share was not taken for ours, which a server since Xray-core
		// v26.9.8 does: what refused the first candidate was something else, a server of
		// v25.4.30 or older and ChaCha20-Poly1305 first. With a target without X25519MLKEM768
		// such a server took firefox next (lab/rperf/cc, 2026-12-21), which would otherwise
		// tell the block detector the server is a new one.
		f.sawRefused = false
	}
	// Every failed verification counts against the REALITY hello that met it, one with the key share
	// too and one that has worked here: the servers of some time refuse it, a server may be replaced
	// by an older one, and one of up to Xray-core v25.4.30 refuses the key share from the day its
	// target takes X25519MLKEM768.
	verification := f.reality && realityVerificationError(err)
	// A server of Xray-core up to v1.8.3 or sing-box up to v1.11 whose target takes X25519MLKEM768 does
	// not answer such a hello as a stranger's, it closes the connection: that is its refusal, where the
	// list has a hello without the key share to go on to.
	closed := f.keyShare >= 0 && !f.candidates[d.position].classic() && connectionEnded(err)
	refusal := verification || closed
	if d.recheck && ctx.Err() == nil {
		if refusal && d.position+1 < path.position {
			// refused: the next one before the choice
			d.walk = d.position + 1
			return true
		}
		// what the last of them met, the choice is kept: the dial goes on with it
		d.rechecked(path, now, false)
		return refusal || !d.refusalsOnly
	}
	// a dial its caller has given up tells nothing of the ClientHello
	if ctx.Err() != nil {
		return false
	}
	// Where only a refusal moves a dial on, one has begun the search or there is none. What the search
	// has come to is left whatever ends its handshake.
	if d.refusalsOnly && !refusal && path.refused == 0 {
		return false
	}
	if refusal && d.attempts < utlsFallbackAttempts {
		switch {
		case d.watched && d.position != path.position || !d.watched && d.tried&(1<<path.position) == 0:
			// another dial has moved on meanwhile: this one goes on with the same
			d.other = -1
			return true
		case !d.watched:
			d.other = f.other(d.tried)
			return d.other >= 0
		}
	}
	if !d.watched || d.position != path.position || now.Before(path.restUntil) {
		return false
	}
	if closed && path.worked&(1<<d.position) != 0 && (path.closed.IsZero() || !d.connected.After(path.closed)) {
		// The first time since it completed a handshake, or of a connection made before that. A server
		// that is restarted closes connections too, whatever the ClientHello: once more over a new one,
		// and only then the next candidate.
		if path.closed.IsZero() {
			path.closed = now
		}
		return d.attempts < utlsFallbackAttempts
	}
	if !refusal && path.worked&(1<<d.position) != 0 {
		// answered, with a failure of another kind, a candidate that has worked here: not
		// what the fallback is for. A certificate that does not verify is still the block
		// detector's: the list is not walked here, so nothing else would tell it
		path.suspected = time.Time{}
		if realityVerificationError(err) {
			f.outcome.failed(now, adapter.DetectFailed)
		}
		return false
	}
	// A server that answers the ClientHello as a stranger's takes none of its kind (a
	// REALITY server since Xray-core v26.9.8 and a ClientHello without the X25519MLKEM768
	// key share): left at once, whatever worked before the server was updated. A candidate
	// that has not completed a handshake here is no better than the one it replaced when
	// its handshake fails in any way: one the server cannot carry would otherwise stay in
	// use for good.
	path.worked &^= 1 << d.position
	if path.last == d.position {
		path.last = -1
	}
	last := f.candidates[d.position].String()
	stranger := realityVerificationError(err)
	f.advance(path)
	path.refused++
	if stranger {
		path.strangers++
	}
	// after a handshake that waited out its whole time the dial is not made longer still
	late := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
	if path.failed >= len(f.candidates) {
		f.exhausted(path, now, destination, last, err)
		// Another dial may have begun the list, before the server was well again: this one makes a
		// handshake with what worked here last, if it has made none.
		return path.good >= 0 && d.tried&(1<<path.position) == 0 && d.attempts < utlsFallbackAttempts && !late
	}
	next := f.candidates[path.position].String()
	why, note := F.ToString("failed with ", last, " (", err, ")"), ""
	if stranger {
		why, note = "refused "+last, ": "+f.candidates[d.position].hello().refusedBy()
	}
	if d.attempts >= utlsFallbackAttempts || late {
		f.warn("tls: the handshake with ", destination, " ", why, ", the next connection tries ", next, note)
		return false
	}
	f.warn("tls: the handshake with ", destination, " ", why, ", retrying with ", next, note)
	return true
}

// closedHere tells a handshake whose connection this host closed, as it does with all it has when the
// network changes (route.NetworkManager.ResetNetwork). The end the server makes is another error of a
// socket: EOF, a reset, a broken pipe. Not inside the connection of another outbound, where protocols
// report a stream that the far side has ended the same way (WrapQUIC and WrapH2 of sing's baderror).
func (d *utlsFallbackDial) closedHere(err error) bool {
	return !d.tunnel && !realityVerificationError(err) && (errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed))
}

// connectionEnded tells a handshake that ended with its connection: no alert, no timeout.
func connectionEnded(err error) bool {
	return E.IsClosed(err) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (c *UTLSClientConfig) fingerprintDial(tunnel bool) fingerprintDial {
	if c.fallback == nil || tunnel {
		return nil
	}
	return &utlsFallbackDial{
		fallback:   c.fallback,
		serverName: c.ServerName(),
		other:      -1,
		configuration: func(candidate utlsFallbackCandidate) Config {
			attempt := *c
			attempt.id = candidate.id
			attempt.noMLKEM = candidate.noMLKEM
			return &attempt
		},
	}
}

func (e *RealityClientConfig) fingerprintDial(tunnel bool) fingerprintDial {
	f := e.uClient.fallback
	if f == nil || tunnel && !f.chachaFirst {
		return nil
	}
	return &utlsFallbackDial{
		fallback:     f,
		serverName:   e.uClient.ServerName(),
		refusalsOnly: tunnel || !f.enabled,
		tunnel:       tunnel,
		other:        -1,
		configuration: func(candidate utlsFallbackCandidate) Config {
			uClient := *e.uClient
			uClient.id = candidate.id
			uClient.noMLKEM = candidate.noMLKEM
			// the order is the candidate's: the configuration has the one of a dial the
			// fallback does not follow (suiteOrdersOf)
			uClient.orderReality = candidate.order
			uClient.chachaSeal = candidate.chachaSeal
			attempt := *e
			attempt.uClient = &uClient
			// A ClientHello without the key share REALITY servers ask for since Xray-core
			// v26.9.8 is tried as any other: an older server takes it, and what a newer one
			// answers names it and moves the fallback on.
			attempt.hello = candidate.hello()
			attempt.hello.followed = f.enabled
			return &attempt
		},
	}
}
