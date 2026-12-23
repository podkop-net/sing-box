//go:build with_utls

package tls

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

type localAddrConn struct {
	net.Conn
	local string
}

func (c localAddrConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.local), Port: 40000}
}

// the second candidate of a client configured with chrome, and its name in the cache file
const (
	chromeWithout      = "chrome without X25519MLKEM768"
	chromeWithoutSaved = chromeWithout + " after chrome"
)

func setFallback(t *testing.T, on bool) {
	previous := utlsFallbackEnvironment
	utlsFallbackEnvironment = ""
	if on {
		utlsFallbackEnvironment = "1"
	}
	t.Cleanup(func() { utlsFallbackEnvironment = previous })
}

func quietLog(t *testing.T) {
	interval := utlsFallbackLogInterval
	utlsFallbackLogInterval = 0
	t.Cleanup(func() { utlsFallbackLogInterval = interval })
}

func fallbackClient(t *testing.T, fingerprint string, reality bool) (Config, *warnLog) {
	return fallbackClientIn(t, context.Background(), fingerprint, reality)
}

func fallbackClientIn(t *testing.T, ctx context.Context, fingerprint string, reality bool) (Config, *warnLog) {
	logger, warnings := newWarnLogger(t)
	config, err := NewClient(ctx, logger, "192.0.2.1", realityOptionsForTest(fingerprint, reality))
	require.NoError(t, err)
	return config, warnings
}

func newDialOf(config Config) fingerprintDial {
	return config.(fingerprintFallbackConfig).fingerprintDial(false)
}

func attemptName(t *testing.T, dial fingerprintDial, local string) string {
	name, _ := attemptWatched(t, dial, local)
	return name
}

// attemptWatched makes an attempt of a dial and tells its ClientHello and whether it is
// to be watched.
func attemptWatched(t *testing.T, dial fingerprintDial, local string) (string, bool) {
	config, watched := dial.attempt(localAddrConn{local: local})
	var id utls.ClientHelloID
	var noMLKEM bool
	switch config := config.(type) {
	case *UTLSClientConfig:
		id, noMLKEM = config.id, config.noMLKEM
	case *RealityClientConfig:
		id, noMLKEM = config.uClient.id, config.uClient.noMLKEM
	default:
		t.Fatalf("unexpected configuration %T", config)
	}
	for _, name := range []string{"chrome", "firefox", "safari", "edge", "ios", "qq", "360", "android", "randomized"} {
		if known, _ := uTLSClientHelloID(name); known == id {
			if noMLKEM {
				name += " without X25519MLKEM768"
			}
			return name, watched
		}
	}
	t.Fatalf("unknown fingerprint %v", id)
	return "", false
}

// lost tells a dial that the ClientHello of its last attempt went unanswered, and that
// the dial goes on.
func lost(t *testing.T, dial fingerprintDial) {
	t.Helper()
	again, err := dial.unanswered(fallbackServer)
	require.True(t, again)
	require.NoError(t, err)
}

var fallbackServer = M.ParseSocksaddrHostPort("192.0.2.1", 443)

func namesOf(t *testing.T, config Config) string {
	dialer, hasFallback := config.(fingerprintFallbackConfig)
	require.True(t, hasFallback)
	dial := dialer.fingerprintDial(false)
	if dial == nil {
		return ""
	}
	return dial.(*utlsFallbackDial).fallback.names()
}

// The candidates: the configured fingerprint as it is, without its X25519MLKEM768 key share, and
// firefox; each once. safari and randomized come last with the key share, and so does a random that has
// drawn Safari.
func TestUTLSFallbackCandidates(t *testing.T) {
	setFallback(t, true)
	for _, reality := range []bool{false, true} {
		for _, test := range []struct{ fingerprint, names string }{
			{"chrome", "chrome, " + chromeWithout + ", firefox"},
			{"", "chrome, " + chromeWithout + ", firefox"},
			{"firefox", "firefox, firefox without X25519MLKEM768"},
			{"edge159", "edge159, edge159 without X25519MLKEM768, firefox"},
			{"safari", "safari without X25519MLKEM768, firefox, safari"},
			{"edge", "edge, firefox"},
			{"ios", "ios, firefox"},
			{"randomized", "randomized without X25519MLKEM768, firefox, randomized"},
		} {
			config, _ := fallbackClient(t, test.fingerprint, reality)
			require.Equal(t, test.names, namesOf(t, config))
			require.Equal(t, namesOf(t, config), namesOf(t, config.Clone()))
			fallback := newDialOf(config).(*utlsFallbackDial).fallback
			configured := fallback.candidates[fallback.configured]
			require.Equal(t, test.fingerprint == "", configured.name != test.fingerprint, "its name is in the key of the cache file")
			if !reality {
				require.Equal(t, -1, fallback.keyShare)
				require.False(t, configured.noMLKEM, "as configured while nothing has worked")
				continue
			}
			require.True(t, configured.classic(), "without the key share while nothing has worked")
			require.False(t, fallback.candidates[fallback.keyShare].classic())
		}
	}
	config, _ := fallbackClient(t, "android", false)
	require.Equal(t, "android, firefox", namesOf(t, config))
	// random that took firefox is not tried again as firefox: the same ClientHello
	previous := randomFingerprint
	t.Cleanup(func() { randomFingerprint = previous })
	randomFingerprint, _ = uTLSClientHelloID("firefox")
	config, _ = fallbackClient(t, "random", false)
	require.Equal(t, "random, random without X25519MLKEM768", namesOf(t, config))
	randomFingerprint, _ = uTLSClientHelloID("safari")
	config, _ = fallbackClient(t, "random", false)
	require.Equal(t, "random without X25519MLKEM768, firefox, random", namesOf(t, config))

	setFallback(t, false)
	config, _ = fallbackClient(t, "chrome", false)
	require.Empty(t, namesOf(t, config))
}

// the names of the candidates that put ChaCha20-Poly1305 first, and of the last of their list
const (
	sealedWithChaCha = " (ChaCha20-Poly1305 first, session ID sealed with it)"
	withAESFirst     = " (AES-GCM first)"

	chromeWithoutChaCha = chromeWithout + " (ChaCha20-Poly1305 first)"
	chromeChaCha        = "chrome (ChaCha20-Poly1305 first)"
	edgeChaCha          = "edge (ChaCha20-Poly1305 first)"
	firefoxChaCha       = "firefox (ChaCha20-Poly1305 first)"
)

// ordersOf tells, of each candidate of a REALITY client, whether its hello puts
// ChaCha20-Poly1305 first, and checks that the attempt sends the candidate's hello.
func ordersOf(t *testing.T, config Config) []bool {
	t.Helper()
	dial := newDialOf(config).(*utlsFallbackDial)
	var orders []bool
	for _, candidate := range dial.fallback.candidates {
		attempt := dial.configuration(candidate).(*RealityClientConfig)
		orders = append(orders, attempt.uClient.orderReality.of(attempt.uClient.id) == suitesChaChaFirst)
		require.Equal(t, candidate.noMLKEM, attempt.uClient.noMLKEM, candidate.String())
		require.Equal(t, candidate.chachaSeal, attempt.uClient.chachaSeal, candidate.String())
		require.Equal(t, candidate.id, attempt.uClient.id, candidate.String())
	}
	return orders
}

// On a CPU without AES hardware a REALITY hello of chrome, edge, firefox and randomized puts
// ChaCha20-Poly1305 first (auto): the browser's own hello first, as on every CPU, then without the key
// share the one sealed as the servers of Xray-core v1.8.3 to v25.4.30 want it, the one sealed as the
// others do, and last the one with AES-GCM first. edge has the key share in the hello of edge159,
// randomized, which begins without it, in that of firefox. TLS has the names of a CPU with it.
func TestUTLSFallbackCandidatesWithoutAES(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	hasAESGCMHardware = false
	setFallback(t, true)
	const withoutAES = chromeChaCha + ", " + chromeWithout + sealedWithChaCha + ", " + chromeWithoutChaCha + ", " + chromeWithout + withAESFirst
	config, _ := fallbackClient(t, "chrome", true)
	require.Equal(t, withoutAES, namesOf(t, config))
	require.Equal(t, namesOf(t, config), namesOf(t, config.Clone()))
	require.Equal(t, []bool{true, true, true, false}, ordersOf(t, config))
	require.LessOrEqual(t, len(ordersOf(t, config)), utlsFallbackAttempts, "one dial goes through the list")
	// a dial the fallback does not follow sends a hello every server takes
	require.Equal(t, suitesAESFirst, config.(*RealityClientConfig).uClient.orderReality)
	require.Equal(t, 3, newDialOf(config).(*utlsFallbackDial).fallback.configured, "AES-GCM first while nothing has worked")
	require.Equal(t, 0, newDialOf(config).(*utlsFallbackDial).fallback.keyShare)
	config, _ = fallbackClient(t, "", true)
	require.Equal(t, withoutAES, namesOf(t, config))

	const edgeWithoutAES = edgeChaCha + ", edge" + sealedWithChaCha + ", edge159 (ChaCha20-Poly1305 first), edge" + withAESFirst
	config, _ = fallbackClient(t, "edge", true)
	require.Equal(t, edgeWithoutAES, namesOf(t, config))
	require.Equal(t, []bool{true, true, true, false}, ordersOf(t, config))
	require.Equal(t, 2, newDialOf(config).(*utlsFallbackDial).fallback.keyShare)
	require.Equal(t, suitesAESFirst, config.(*RealityClientConfig).uClient.orderReality)

	// TLS keeps its names and its order, the client's
	config, _ = fallbackClient(t, "chrome", false)
	require.Equal(t, "chrome, "+chromeWithout+", firefox", namesOf(t, config))
	require.Equal(t, suitesChaChaFirst, config.(*UTLSClientConfig).order)
	config, _ = fallbackClient(t, "edge", false)
	require.Equal(t, "edge, firefox", namesOf(t, config))
	config, _ = fallbackClient(t, "firefox", true)
	require.Equal(t, strings.ReplaceAll(withoutAES, "chrome", "firefox"), namesOf(t, config))
	require.Equal(t, []bool{true, true, true, false}, ordersOf(t, config))
	// randomized with the key share froze every path of October 2026: never a candidate
	config, _ = fallbackClient(t, "randomized", true)
	const randomizedWithout = "randomized without X25519MLKEM768"
	require.Equal(t, randomizedWithout+" (ChaCha20-Poly1305 first), "+firefoxChaCha+", "+randomizedWithout+sealedWithChaCha+", "+randomizedWithout+withAESFirst, namesOf(t, config))
	require.Equal(t, 1, newDialOf(config).(*utlsFallbackDial).fallback.keyShare)
	require.Equal(t, []bool{true, true, true, false}, ordersOf(t, config))
	// A fingerprint of one order on every CPU, as before. The firefox it goes on to goes by the CPU,
	// then as up to r34, for the servers that refuse it with ChaCha20-Poly1305 first. They are those that
	// take safari with the key share, which froze a server in every burst: not a candidate here.
	config, _ = fallbackClient(t, "safari", true)
	require.Equal(t, "safari without X25519MLKEM768, "+firefoxChaCha+", firefox"+withAESFirst, namesOf(t, config))
	require.Equal(t, []bool{false, true, false}, ordersOf(t, config))
	require.Equal(t, 0, newDialOf(config).(*utlsFallbackDial).fallback.configured, "nearly every server takes it")
	require.Equal(t, 1, newDialOf(config).(*utlsFallbackDial).fallback.keyShare)
	config, _ = fallbackClient(t, "ios", true)
	require.Equal(t, "ios, "+firefoxChaCha+", firefox"+withAESFirst, namesOf(t, config))
	config, _ = fallbackClient(t, "ios", false)
	require.Equal(t, "ios, firefox", namesOf(t, config), "TLS: the order is no matter of the candidate")
	config, _ = fallbackClient(t, "safari", false)
	require.Equal(t, "safari without X25519MLKEM768, firefox, safari", namesOf(t, config))
	// with AES hardware
	hasAESGCMHardware = true
	config, _ = fallbackClient(t, "chrome", true)
	require.Equal(t, "chrome, "+chromeWithout+", firefox", namesOf(t, config))
	require.Equal(t, []bool{false, false, false}, ordersOf(t, config))
	config, _ = fallbackClient(t, "edge", true)
	require.Equal(t, "edge, firefox", namesOf(t, config))
}

// chacha20_first asks for ChaCha20-Poly1305 first outright: a dial the fallback does not follow
// sends it too, and the fallback has the same candidates as auto on a CPU without AES hardware.
// aes_first sends the order of uTLS everywhere.
func TestUTLSFallbackCipherOrderOption(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	hasAESGCMHardware = true
	setFallback(t, true)
	client := func(fingerprint string, order string) Config {
		logger, _ := newWarnLogger(t)
		options := realityOptionsForTest(fingerprint, true)
		options.UTLS.CipherOrder = order
		config, err := NewClient(context.Background(), logger, "192.0.2.1", options)
		require.NoError(t, err)
		return config
	}
	config := client("chrome", "chacha20_first")
	require.Equal(t, suitesChaChaFirst, config.(*RealityClientConfig).uClient.orderReality)
	forced := namesOf(t, config)
	forcedEdge := namesOf(t, client("edge", "chacha20_first"))
	hasAESGCMHardware = false
	require.Equal(t, namesOf(t, client("chrome", "auto")), forced)
	require.Equal(t, namesOf(t, client("edge", "auto")), forcedEdge)
	config = client("chrome", "aes_first")
	require.Equal(t, "chrome, "+chromeWithout+", firefox", namesOf(t, config))
	require.Equal(t, []bool{false, false, false}, ordersOf(t, config))
	require.Equal(t, suitesAESFirst, config.(*RealityClientConfig).uClient.orderReality)
	// randomized is what the process drew; asked for AES-GCM first it is another hello, and its
	// name says so
	require.Equal(t, "randomized without X25519MLKEM768 (AES-GCM first), firefox, randomized (AES-GCM first)", namesOf(t, client("randomized", "aes_first")))
	hasAESGCMHardware = true
	require.Equal(t, "randomized without X25519MLKEM768, firefox, randomized", namesOf(t, client("randomized", "auto")))
}

// What a choice in the cache file is worth, by the release that kept it. One of r33 or r34, which began
// with the hello without the key share, does not tell that the server refuses the one with it: the
// server is searched again, once, and begins with the browser's own hello. On a CPU without AES hardware
// their choices had AES-GCM first, which is another reason. What this fallback chose itself goes on, and
// so does a choice of a list that begins as before (edge, ios, safari, randomized), but for the full hello
// of safari and randomized, whoever kept it: it freezes a server in a burst, and no start begins with it.
func TestUTLSFallbackChoiceOfEarlierReleases(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	setFallback(t, true)
	quietLog(t)
	const safariWithout = "safari without X25519MLKEM768"
	for _, testCase := range []struct {
		aesHardware        bool
		fingerprint, saved string
		// the candidate the client begins with then, "" for the first one of a new search
		loaded string
	}{
		{false, "chrome", chromeWithout, ""},
		{false, "chrome", "firefox", ""},
		{false, "chrome", "chrome", ""},
		{false, "chrome", chromeWithoutChaCha, ""},
		{false, "chrome", chromeChaCha, chromeChaCha},
		{false, "chrome", chromeWithout + sealedWithChaCha, ""},
		{false, "chrome", chromeWithout + withAESFirst, ""},
		{false, "chrome", chromeWithoutChaCha + " after " + chromeChaCha, chromeWithoutChaCha},
		{false, "chrome", chromeWithout + sealedWithChaCha + " after " + chromeChaCha, chromeWithout + sealedWithChaCha},
		{false, "chrome", chromeWithout + withAESFirst + " after " + chromeChaCha, chromeWithout + withAESFirst},
		{false, "edge", "edge", ""},
		{false, "edge", "firefox", ""},
		{false, "edge", edgeChaCha, edgeChaCha},
		{false, "edge", "edge" + sealedWithChaCha, "edge" + sealedWithChaCha},
		{false, "firefox", "firefox", ""},
		{false, "firefox", "firefox without X25519MLKEM768", ""},
		{false, "safari", safariWithout, safariWithout},
		{false, "safari", "firefox", ""},
		{false, "safari", "safari", ""},
		{false, "ios", "ios", "ios"},
		{false, "ios", "firefox", ""},
		{true, "chrome", chromeWithout, ""},
		{true, "chrome", "firefox", ""},
		{true, "chrome", "chrome", "chrome"},
		{true, "chrome", chromeWithoutSaved, chromeWithout},
		{true, "chrome", "firefox after chrome", "firefox"},
		{true, "firefox", "firefox without X25519MLKEM768", ""},
		{true, "firefox", "firefox", "firefox"},
		{true, "safari", safariWithout, safariWithout},
		{true, "safari", "firefox", "firefox"},
		{true, "safari", safariWithout + " after safari", ""},
		{true, "safari", "safari", ""},
		{true, "edge", "edge", "edge"},
		{true, "edge", "firefox", "firefox"},
		{true, "ios", "firefox", "firefox"},
		{true, "randomized", "randomized without X25519MLKEM768", "randomized without X25519MLKEM768"},
		{true, "randomized", "firefox", "firefox"},
		{true, "randomized", "randomized", ""},
	} {
		hasAESGCMHardware = testCase.aesHardware
		name := testCase.fingerprint + ", " + testCase.saved
		cache := &choiceCache{choices: make(map[string]choiceEntry)}
		key := adapter.DetectOutcomeKey(testCase.fingerprint, "example.org", fallbackServer)
		require.NoError(t, cache.StoreUTLSChoice(key, testCase.saved, time.Now().Add(-time.Hour)))
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
		client := func() *utlsFallbackDial {
			config, _ := fallbackClientIn(t, ctx, testCase.fingerprint, true)
			dial := newDialOf(config).(*utlsFallbackDial)
			require.NoError(t, dial.ready(ctx, fallbackServer))
			dial.attempt(localAddrConn{local: "192.0.2.10"})
			return dial
		}
		dial := client()
		if testCase.loaded != "" {
			require.False(t, dial.probe, name)
			require.Equal(t, testCase.loaded, dial.fallback.candidates[dial.position].String(), name)
			dial.done()
			continue
		}
		require.True(t, dial.probe, name)
		require.Zero(t, dial.position, name)
		// a server that takes the second candidate alone is searched once, not on every start
		require.True(t, dial.failed(ctx, fallbackServer, &realityStrangerError{new(realityVerifyError)}))
		dial.attempt(localAddrConn{local: "192.0.2.10"})
		require.Equal(t, 1, dial.position, name)
		dial.answered(0x1301)
		dial.done()
		cache.wait(t, dial.fallback.choiceName(1))
		dial = client()
		require.False(t, dial.probe, name)
		require.Equal(t, 1, dial.position, name)
		dial.done()
	}
}

// The configuration turns the fallback off or on whatever the environment says; the list
// of fingerprints it may carry is read and not used. The environment is read only for a
// configuration without the option.
func TestUTLSFallbackOption(t *testing.T) {
	in := func(ctx context.Context) string {
		config, _ := fallbackClientIn(t, ctx, "chrome", false)
		return namesOf(t, config)
	}
	names := func(configured *option.UTLSFallbackOptions) string {
		ctx := context.Background()
		if configured != nil {
			ctx = service.ContextWith[*option.UTLSFallbackOptions](ctx, configured)
		}
		return in(ctx)
	}
	const all = "chrome, " + chromeWithout + ", firefox"
	setFallback(t, true)
	require.Equal(t, all, names(nil))
	require.Empty(t, names(&option.UTLSFallbackOptions{}), "enabled: false turns it off whatever the environment says")
	require.Equal(t, all, names(&option.UTLSFallbackOptions{Enabled: true}))
	require.Equal(t, all, names(&option.UTLSFallbackOptions{Enabled: true, Fingerprints: []string{"safari", "randomized", "edge"}}), "the list of earlier revisions is not used")

	setFallback(t, false)
	require.Empty(t, names(nil))
	require.Equal(t, all, names(&option.UTLSFallbackOptions{Enabled: true}))

	// A configuration loaded again without the option is registered as none (box.New), in
	// the registry the one before it was registered in: its option does not stay.
	ctx := service.ContextWith[*option.UTLSFallbackOptions](context.Background(), &option.UTLSFallbackOptions{Enabled: true})
	require.Equal(t, all, in(ctx))
	service.MustRegister[*option.UTLSFallbackOptions](ctx, nil)
	require.Empty(t, in(ctx))
}

// The first candidate is left when its ClientHello goes unanswered on two connections in a
// row; one that has not worked yet, at once. The candidate that was answered is the one the
// next dials begin with, also from another local address. A dial makes four handshakes at
// most; when the whole list went unanswered the fallback rests, on the candidate that worked
// last.
func TestUTLSFallbackDial(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	for _, reality := range []bool{false, true} {
		config, warnings := fallbackClient(t, "chrome", reality)
		newDial := func() fingerprintDial {
			return newDialOf(config)
		}

		dial := newDial()
		require.NoError(t, dial.ready(context.Background(), fallbackServer))
		name, watched := attemptWatched(t, dial, "192.0.2.10")
		require.Equal(t, "chrome", name)
		require.True(t, watched)
		lost(t, dial)
		require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"), "once more with the same ClientHello")
		lost(t, dial)
		require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
		dial.answered(0x1301)
		dial.done()
		lines := warnings.take()
		require.Len(t, lines, 3)
		require.Contains(t, lines[0], "tls: ClientHello to 192.0.2.1:443 unanswered with chrome, trying it once more")
		require.Contains(t, lines[1], "tls: ClientHello to 192.0.2.1:443 unanswered with chrome, retrying with "+chromeWithout)
		require.Contains(t, lines[2], "tls: "+chromeWithout+" is answered where chrome was not; it is used from now on")

		dial = newDial()
		require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
		dial.answered(0x1301)
		require.Empty(t, warnings.take())

		// the clone of a transport shares what was learned
		require.Equal(t, chromeWithout, attemptName(t, newDialOf(config.Clone()), "192.0.2.10"))

		// another local address begins with what was chosen for the server
		dial = newDial()
		require.Equal(t, chromeWithout, attemptName(t, dial, "198.51.100.7"))
		dial = newDial()
		require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))

		// Nothing is answered any more. The second one has worked here: twice; firefox has not: once;
		// the first candidate: twice. Four handshakes, and the dial ends.
		lost(t, dial)
		require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
		lost(t, dial)
		require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
		lost(t, dial)
		require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
		again, err := dial.unanswered(fallbackServer)
		require.False(t, again)
		require.ErrorContains(t, err, "ClientHello unanswered with chrome")
		lines = warnings.take()
		require.Len(t, lines, 4)
		require.Contains(t, lines[0], "unanswered with "+chromeWithout+", trying it once more")
		require.Contains(t, lines[1], "unanswered with "+chromeWithout+", retrying with firefox")
		require.Contains(t, lines[2], "unanswered with firefox, retrying with chrome")
		require.Contains(t, lines[3], "unanswered with chrome, the next connection tries it once more")

		dial = newDial()
		require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
		again, err = dial.unanswered(fallbackServer)
		require.False(t, again)
		require.ErrorContains(t, err, "ClientHello unanswered with all of chrome, "+chromeWithout+", firefox")
		lines = warnings.take()
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], "tls: ClientHello to 192.0.2.1:443 unanswered with all of chrome, "+chromeWithout+", firefox; the fallback rests for 30s, "+chromeWithout+" is used: it worked here last")
		require.False(t, strings.Contains(lines[0], "tls.spoof"))
		for range 2 {
			dial = newDial()
			name, watched = attemptWatched(t, dial, "192.0.2.10")
			require.Equal(t, chromeWithout, name)
			require.False(t, watched, "while the fallback rests a connection is made as without it")
			dial.answered(0x1301)
		}
		require.Empty(t, warnings.take())

		// the configuration itself keeps its fingerprint
		switch config := config.(type) {
		case *UTLSClientConfig:
			require.Equal(t, helloChrome155, config.id)
			require.False(t, config.noMLKEM)
		case *RealityClientConfig:
			require.Equal(t, helloChrome155, config.uClient.id)
			require.False(t, config.uClient.noMLKEM)
		}
	}
}

// While nothing is known of a server, one dial tries the ClientHellos and the others wait
// for it before they connect; then nobody waits. A dial whose caller gives up does not wait
// on. While the fallback rests nobody waits either: the dials go as without it; and no dial
// waits for a probe longer than utlsFallbackProbeWait.
func TestUTLSFallbackProbe(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	config, _ := fallbackClient(t, "chrome", true)
	ctx := context.Background()
	readyLater := func(dial fingerprintDial) chan error {
		result := make(chan error, 1)
		go func() { result <- dial.ready(ctx, fallbackServer) }()
		return result
	}
	waiting := func(result chan error) bool {
		select {
		case err := <-result:
			require.NoError(t, err)
			return false
		case <-time.After(150 * time.Millisecond):
			return true
		}
	}

	first := newDialOf(config)
	require.NoError(t, first.ready(ctx, fallbackServer))
	require.True(t, first.(*utlsFallbackDial).probe)
	second := newDialOf(config)
	secondReady := readyLater(second)
	require.True(t, waiting(secondReady), "the second dial waits for the probe")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, newDialOf(config).ready(cancelled, fallbackServer), context.Canceled)
	// the probe goes on to the second one, which is answered
	require.Equal(t, "chrome", attemptName(t, first, "192.0.2.10"))
	lost(t, first)
	require.Equal(t, "chrome", attemptName(t, first, "192.0.2.10"))
	lost(t, first)
	require.Equal(t, chromeWithout, attemptName(t, first, "192.0.2.10"))
	first.answered(0x1301)
	first.done()
	select {
	case err := <-secondReady:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the second dial is not let go")
	}
	require.False(t, second.(*utlsFallbackDial).probe)
	require.Equal(t, chromeWithout, attemptName(t, second, "192.0.2.10"))
	// known now: nobody waits
	third := newDialOf(config)
	require.False(t, waiting(readyLater(third)))

	// a probe that ends without an answer lets the next dial probe in its turn
	config, _ = fallbackClient(t, "chrome", false)
	first = newDialOf(config)
	require.NoError(t, first.ready(ctx, fallbackServer))
	second = newDialOf(config)
	secondReady = readyLater(second)
	require.True(t, waiting(secondReady))
	require.Equal(t, "chrome", attemptName(t, first, "192.0.2.10"))
	first.done()
	require.False(t, waiting(secondReady))
	require.True(t, second.(*utlsFallbackDial).probe)
	second.done()

	// a probe that goes through the whole list puts the fallback to rest: the dial that
	// waited is let go without probing, and while it rests no dial waits
	config, _ = fallbackClient(t, "chrome", false)
	first = newDialOf(config)
	require.NoError(t, first.ready(ctx, fallbackServer))
	second = newDialOf(config)
	secondReady = readyLater(second)
	require.True(t, waiting(secondReady))
	require.Equal(t, "chrome", attemptName(t, first, "192.0.2.10"))
	lost(t, first)
	require.Equal(t, "chrome", attemptName(t, first, "192.0.2.10"))
	lost(t, first)
	require.Equal(t, chromeWithout, attemptName(t, first, "192.0.2.10"))
	lost(t, first)
	require.Equal(t, "firefox", attemptName(t, first, "192.0.2.10"))
	again, err := first.unanswered(fallbackServer)
	require.False(t, again)
	require.ErrorContains(t, err, "unanswered with all of")
	first.done()
	require.False(t, waiting(secondReady))
	require.False(t, second.(*utlsFallbackDial).probe)
	for range 3 {
		dial := newDialOf(config)
		require.False(t, waiting(readyLater(dial)))
		require.False(t, dial.(*utlsFallbackDial).probe)
	}

	// a probe that takes long (a server that is down, say) holds the others for
	// utlsFallbackProbeWait at most: then they go on their own, none of them a probe
	probeWait := utlsFallbackProbeWait
	utlsFallbackProbeWait = 400 * time.Millisecond
	t.Cleanup(func() { utlsFallbackProbeWait = probeWait })
	config, _ = fallbackClient(t, "chrome", false)
	first = newDialOf(config)
	require.NoError(t, first.ready(ctx, fallbackServer))
	second = newDialOf(config)
	secondReady = readyLater(second)
	require.True(t, waiting(secondReady))
	select {
	case err := <-secondReady:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the second dial waits on past utlsFallbackProbeWait")
	}
	require.False(t, second.(*utlsFallbackDial).probe)
	first.done()
}

// A REALITY server since Xray-core v26.9.8 answers the ClientHello without the
// X25519MLKEM768 key share, which randomized and edge begin with, as a stranger's, with the
// certificate of its target. The failure names the ClientHello, and the fallback goes on with
// firefox at once: also when the first candidate has worked, as with a server that was updated since. A ClientHello with the key share
// is left for a stranger's answer as well: a server of up to v25.4.30 gives it once its target takes
// X25519MLKEM768.
func TestUTLSFallbackRealityRefused(t *testing.T) {
	certificate, trusted := trustedServerCertificate()
	if !trusted {
		if runtime.GOOS == "linux" {
			t.Fatal("the system roots of this process cannot be set: were they loaded by an earlier test?")
		}
		t.Skip("the system roots of this process cannot be set")
	}
	setFallback(t, true)
	quietLog(t)
	// The clients of this test ask for a name the certificate of the target is not for: the
	// handshake with the target fails on the certificate. With a certificate that is valid
	// here it fails after it, and a request to the target is then made on the connection
	// (realityClientFallback), in a goroutine a test cannot wait for.
	var config Config
	var warnings *warnLog
	client := func(fingerprint string) {
		logger, writer := newWarnLogger(t)
		options := realityOptionsForTest(fingerprint, true)
		options.ServerName = "other.example"
		created, err := NewClient(context.Background(), logger, "192.0.2.1", options)
		require.NoError(t, err)
		config, warnings = created, writer
	}
	attempt := func(dial fingerprintDial) *RealityClientConfig {
		attempt, _ := dial.attempt(localAddrConn{local: "192.0.2.10"})
		return attempt.(*RealityClientConfig)
	}
	// the handshake of an attempt with a server that answers as the target does
	asStranger := func(attempt Config) error {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		conn, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		defer conn.Close()
		server, err := listener.Accept()
		require.NoError(t, err)
		plainTLSServer(t, server, certificate)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err = ClientHandshake(ctx, conn, attempt)
		require.Error(t, err)
		return err
	}
	ctx := context.Background()
	var stranger *realityStrangerError
	const randomizedWithout = "randomized without X25519MLKEM768"
	const refusal = "reality verification failed, possibly because of the uTLS fingerprint " + randomizedWithout + ": REALITY servers since Xray-core v26.9.8 reject a Client Hello without an X25519MLKEM768 key share; or because of a wrong public_key, short_id or server_name"

	// a newer server: the first candidate is refused, firefox is tried at once
	client("randomized")
	dial := newDialOf(config)
	first := attempt(dial)
	require.True(t, first.uClient.noMLKEM)
	require.Equal(t, realityHello{name: randomizedWithout, classic: true, followed: true}, first.hello)
	err := asStranger(first)
	require.ErrorAs(t, err, &stranger)
	require.True(t, strings.HasPrefix(err.Error(), refusal+": x509: "), err.Error())
	warnings.take()
	require.True(t, dial.failed(ctx, fallbackServer, err))
	lines := warnings.take()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "tls: the handshake with 192.0.2.1:443 refused "+randomizedWithout+", retrying with firefox: REALITY servers since Xray-core v26.9.8 reject a Client Hello without an X25519MLKEM768 key share")
	firefoxID, err := uTLSClientHelloID("firefox")
	require.NoError(t, err)
	second := attempt(dial)
	require.Equal(t, firefoxID, second.uClient.id)
	require.False(t, second.uClient.noMLKEM)
	require.Equal(t, realityHello{name: "firefox", followed: true}, second.hello)
	dial.answered(0x1301)
	require.Equal(t, "firefox", attemptName(t, newDialOf(config), "192.0.2.10"))
	// the configuration itself is as it was
	require.Equal(t, realityHello{name: "randomized"}, config.(*RealityClientConfig).hello)
	require.False(t, config.(*RealityClientConfig).uClient.noMLKEM)

	// an older server takes the first candidate; when it is updated, the first candidate is
	// left at the first refusal, though it has worked
	client("randomized")
	dial = newDialOf(config)
	require.Equal(t, randomizedWithout, attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	require.Empty(t, warnings.take(), "the first candidate answered is told at the info level")
	dial = newDialOf(config)
	require.False(t, dial.failed(ctx, fallbackServer, attemptAndFail(t, dial, E.New("remote error: tls: handshake failure"))), "another failure is the server's business")
	dial = newDialOf(config)
	require.True(t, dial.failed(ctx, fallbackServer, asStranger(attempt(dial))))
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))

	// with the key share too, a stranger's answer moves the fallback on, whatever worked before
	client("firefox")
	for _, worked := range []bool{false, true} {
		dial = newDialOf(config)
		configured := attempt(dial)
		require.Equal(t, firefoxID, configured.uClient.id)
		require.False(t, configured.uClient.noMLKEM)
		require.False(t, configured.hello.classic)
		if !worked {
			dial.answered(0x1301)
			continue
		}
		err = asStranger(configured)
		require.ErrorIs(t, err, ErrRealityVerification)
		require.False(t, errors.As(err, &stranger))
		warnings.take()
		require.True(t, dial.failed(ctx, fallbackServer, err))
		lines = warnings.take()
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], "refused firefox, retrying with firefox without X25519MLKEM768: REALITY servers up to Xray-core v25.4.30 reject a Client Hello with an X25519MLKEM768 key share when their target takes it")
		require.Equal(t, "firefox without X25519MLKEM768", attemptName(t, dial, "192.0.2.10"))
	}

	// A configured fingerprint without the key share is the first candidate as it is, and a
	// refusal moves it on to firefox.
	client("edge")
	warnings.take()
	dial = newDialOf(config)
	edge := attempt(dial)
	require.Equal(t, utls.HelloEdge_Auto, edge.uClient.id)
	require.False(t, edge.uClient.noMLKEM)
	require.Equal(t, "edge", edge.hello.name)
	err = asStranger(edge)
	require.ErrorAs(t, err, &stranger)
	require.True(t, dial.failed(ctx, fallbackServer, err))
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
}

// attemptAndFail makes an attempt of a dial and returns err, the failure of its handshake.
func attemptAndFail(t *testing.T, dial fingerprintDial, err error) error {
	attemptName(t, dial, "192.0.2.10")
	return err
}

// A ClientHello that fails in another way before it has completed a handshake is left, the
// first candidate too; one that has worked stays
// through such a failure, as without the fallback. A handshake that waited out its whole
// time ends the dial.
func TestUTLSFallbackLeavesWhatFails(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	config, warnings := fallbackClient(t, "chrome", false)
	refused := E.New("remote error: tls: handshake failure")
	ctx := context.Background()

	dial := newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	require.True(t, dial.failed(ctx, fallbackServer, refused), "the first candidate, never answered, is left")
	first := warnings.take()
	require.Len(t, first, 1)
	require.Contains(t, first[0], "failed with chrome (remote error: tls: handshake failure), retrying with "+chromeWithout)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	// once answered here it stays through such a failure
	config, warnings = fallbackClient(t, "chrome", false)
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	require.False(t, dial.failed(ctx, fallbackServer, refused), "a candidate that has worked fails as without the fallback")
	warnings.take()

	config, warnings = fallbackClient(t, "chrome", false)
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	warnings.take()
	// a dial its caller has given up tells nothing
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	other := newDialOf(config)
	require.Equal(t, chromeWithout, attemptName(t, other, "192.0.2.10"))
	require.False(t, other.failed(cancelled, fallbackServer, context.Canceled))
	require.Empty(t, warnings.take())
	// answered and refused: the next one
	require.True(t, dial.failed(ctx, fallbackServer, refused))
	lines := warnings.take()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "tls: the handshake with 192.0.2.1:443 failed with "+chromeWithout+" (remote error: tls: handshake failure), retrying with firefox")
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	lines = warnings.take()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "tls: firefox is answered where chrome was not; it is used from now on")

	// A handshake that waited out its whole time moves the path on, and the dial ends there:
	// it is not made longer by one more such wait.
	config, warnings = fallbackClient(t, "chrome", false)
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	warnings.take()
	require.False(t, dial.failed(ctx, fallbackServer, E.Cause(context.DeadlineExceeded, "tls handshake")))
	lines = warnings.take()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "failed with "+chromeWithout+" (tls handshake: context deadline exceeded), the next connection tries firefox")
	// a list of which a part went unanswered and a part was refused says so
	dial = newDialOf(config)
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
	require.False(t, dial.failed(ctx, fallbackServer, refused))
	lines = warnings.take()
	require.Contains(t, lines[len(lines)-1], "tls: none of chrome, "+chromeWithout+", firefox got through to 192.0.2.1:443 (1 unanswered, 2 refused; firefox: remote error: tls: handshake failure); the fallback rests for 30s, chrome is used as configured")
}

// A candidate whose ClientHello went unanswered and is answered on the next connection may
// not be what the path dropped: the fallback rests, on the candidate it was using.
func TestUTLSFallbackAnsweredAgain(t *testing.T) {
	setFallback(t, true)
	rest, interval := utlsFallbackRest, utlsFallbackLogInterval
	utlsFallbackRest, utlsFallbackLogInterval = 200*time.Millisecond, 0
	t.Cleanup(func() { utlsFallbackRest, utlsFallbackLogInterval = rest, interval })
	config, warnings := fallbackClient(t, "chrome", false)

	dial := newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	lines := warnings.take()
	require.Len(t, lines, 2)
	require.Contains(t, lines[1], "tls: chrome is answered after its ClientHello was not: a loss on the way, or something that does not choose by the ClientHello; the fallback rests for 200ms")
	for range 3 {
		dial = newDialOf(config)
		name, watched := attemptWatched(t, dial, "192.0.2.10")
		require.Equal(t, "chrome", name)
		require.False(t, watched)
		// what happens to a connection that is not watched changes nothing
		dial.answered(0x1301)
		require.False(t, dial.failed(context.Background(), fallbackServer, context.DeadlineExceeded))
	}
	require.Empty(t, warnings.take())

	// after the rest the path is watched again; the candidate is left in the end
	time.Sleep(250 * time.Millisecond)
	dial = newDialOf(config)
	name, watched := attemptWatched(t, dial, "192.0.2.10")
	require.Equal(t, "chrome", name)
	require.True(t, watched)
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	warnings.take()
}

// The ClientHellos of a burst wait in the queue of a slow uplink, or meet the same moment of loss. The first
// that is answered after all puts the fallback to rest; the dials that began before make their connections
// again, as those of the rest do, and do not fail after a single one.
func TestUTLSFallbackRestBegunByAnotherDial(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	for _, reality := range []bool{false, true} {
		config, warnings := fallbackClient(t, "chrome", reality)
		known := newDialOf(config)
		hello := attemptName(t, known, "192.0.2.10")
		known.answered(0x1301)
		first, second, third := newDialOf(config), newDialOf(config), newDialOf(config)
		for _, dial := range []fingerprintDial{first, second, third} {
			require.Equal(t, hello, attemptName(t, dial, "192.0.2.10"))
		}
		lost(t, first)
		attemptName(t, first, "192.0.2.10")
		first.answered(0x1301)
		warnings.take()

		again, _ := second.unanswered(fallbackServer)
		require.True(t, again, "reality %v: the dial ends after one connection", reality)
		name, watched := attemptWatched(t, second, "192.0.2.10")
		require.Equal(t, hello, name)
		require.False(t, watched, "the rest goes on")
		second.answered(0x1301)
		require.Empty(t, warnings.take())

		// one that is not answered then either is left to the dialer, which makes one more
		again, _ = third.unanswered(fallbackServer)
		require.True(t, again)
		attemptName(t, third, "192.0.2.10")
		again, err := third.unanswered(fallbackServer)
		require.False(t, again)
		require.Error(t, err)

		// a dial of the rest says nothing new: the dialer makes its connection again, once
		fourth := newDialOf(config)
		attemptName(t, fourth, "192.0.2.10")
		again, err = fourth.unanswered(fallbackServer)
		require.False(t, again)
		require.Error(t, err)
	}
}

// When no candidate is answered, what drops the ClientHello does not choose by it, and the
// fallback rests on the configured fingerprint as it is; twice as long when the next rest
// begins soon after.
func TestUTLSFallbackRests(t *testing.T) {
	setFallback(t, true)
	rest, interval := utlsFallbackRest, utlsFallbackLogInterval
	utlsFallbackRest, utlsFallbackLogInterval = 400*time.Millisecond, 0
	t.Cleanup(func() { utlsFallbackRest, utlsFallbackLogInterval = rest, interval })
	config, warnings := fallbackClient(t, "firefox", false)
	const firefoxWithout = "firefox without X25519MLKEM768"
	wholeList := func() string {
		dial := newDialOf(config)
		name, watched := attemptWatched(t, dial, "192.0.2.10")
		require.Equal(t, "firefox", name)
		require.True(t, watched)
		lost(t, dial)
		require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
		lost(t, dial)
		require.Equal(t, firefoxWithout, attemptName(t, dial, "192.0.2.10"))
		again, err := dial.unanswered(fallbackServer)
		require.False(t, again)
		require.ErrorContains(t, err, "ClientHello unanswered with all of firefox, "+firefoxWithout)
		lines := warnings.take()
		require.Len(t, lines, 3)
		return lines[2]
	}
	require.Contains(t, wholeList(), "unanswered with all of firefox, "+firefoxWithout+"; the fallback rests for 400ms, firefox is used as configured")
	for range 3 {
		dial := newDialOf(config)
		name, watched := attemptWatched(t, dial, "192.0.2.10")
		require.Equal(t, "firefox", name)
		require.False(t, watched)
	}
	// another local address is another network: it has its own list
	name, watched := attemptWatched(t, newDialOf(config), "198.51.100.7")
	require.Equal(t, "firefox", name)
	require.True(t, watched)
	time.Sleep(450 * time.Millisecond)
	require.Contains(t, wholeList(), "the fallback rests for 800ms")
	time.Sleep(1700 * time.Millisecond)
	require.Contains(t, wholeList(), "the fallback rests for 400ms")
}

// choiceCache is the part of a cache file that keeps the choice of the fallback.
type choiceCache struct {
	adapter.CacheFile
	access  sync.Mutex
	choices map[string]choiceEntry
	writes  int
	// the block detector's outcomes, and the writes of them
	outcomes      map[string]outcomeEntry
	outcomeWrites int
}

type outcomeEntry struct {
	flags       byte
	fingerprint string
	at          time.Time
}

type choiceEntry struct {
	choice string
	at     time.Time
}

func (c *choiceCache) LoadUTLSChoice(key string) (string, time.Time, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	entry, loaded := c.choices[key]
	return entry.choice, entry.at, loaded
}

func (c *choiceCache) StoreUTLSChoice(key string, choice string, at time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.choices[key] = choiceEntry{choice, at}
	c.writes++
	return nil
}

func (c *choiceCache) LoadDetectOutcome(key string) (byte, string, time.Time, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	entry, loaded := c.outcomes[key]
	return entry.flags, entry.fingerprint, entry.at, loaded
}

func (c *choiceCache) StoreDetectOutcome(key string, flags byte, fingerprint string, at time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.outcomes == nil {
		c.outcomes = make(map[string]outcomeEntry)
	}
	c.outcomes[key] = outcomeEntry{flags, fingerprint, at}
	c.outcomeWrites++
	return nil
}

// wait returns the only entry once it holds the choice: the fallback writes in the
// background.
func (c *choiceCache) wait(t *testing.T, choice string) (string, choiceEntry) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		c.access.Lock()
		if len(c.choices) == 1 {
			for key, entry := range c.choices {
				if entry.choice == choice {
					c.access.Unlock()
					return key, entry
				}
			}
		}
		c.access.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("the cache has %v, not the choice %s", c.choices, choice)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *choiceCache) writeCount() int {
	c.access.Lock()
	defer c.access.Unlock()
	return c.writes
}

func (c *choiceCache) only(t *testing.T) (string, choiceEntry) {
	c.access.Lock()
	defer c.access.Unlock()
	require.Len(t, c.choices, 1)
	for key, entry := range c.choices {
		return key, entry
	}
	return "", choiceEntry{}
}

// The choice is kept in the cache file: a client made again (a restart) begins with it and
// does not probe. A choice older than a day is not read; while the client runs, a choice
// older than a day is checked by one dial with the first candidate.
func TestUTLSFallbackCache(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	cache := &choiceCache{choices: make(map[string]choiceEntry)}
	ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
	config, _ := fallbackClientIn(t, ctx, "chrome", true)
	dial := newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	dial.done()
	key, entry := cache.wait(t, chromeWithoutSaved)
	require.Equal(t, "chrome example.org 192.0.2.1:443", key)
	require.Equal(t, chromeWithoutSaved, entry.choice)
	require.WithinDuration(t, time.Now(), entry.at, time.Minute)

	// made again: it begins with the choice, and nobody waits for a probe
	config, _ = fallbackClientIn(t, ctx, "chrome", true)
	dial = newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	require.False(t, dial.(*utlsFallbackDial).probe)
	name, watched := attemptWatched(t, dial, "192.0.2.10")
	require.Equal(t, chromeWithout, name)
	require.True(t, watched)
	dial.answered(0x1301)

	// The choice gets old while the client runs: one dial tries the first candidate, the
	// others go on with the choice. Unanswered: the dial goes on with it too, it is kept for
	// another day.
	path := dial.(*utlsFallbackDial).path
	path.chosen = time.Now().Add(-25 * time.Hour)
	recheck := newDialOf(config)
	require.NoError(t, recheck.ready(ctx, fallbackServer))
	require.Equal(t, "chrome", attemptName(t, recheck, "192.0.2.10"))
	require.Equal(t, chromeWithout, attemptName(t, newDialOf(config), "192.0.2.10"), "only one dial checks")
	lost(t, recheck)
	require.Equal(t, chromeWithout, attemptName(t, recheck, "192.0.2.10"))
	recheck.answered(0x1301)
	recheck.done()
	_, entry = cache.wait(t, chromeWithoutSaved)
	require.Equal(t, chromeWithoutSaved, entry.choice)
	require.WithinDuration(t, time.Now(), entry.at, time.Minute)
	require.WithinDuration(t, time.Now(), path.chosen, time.Minute)
	// answered: the first candidate is used from now on
	path.chosen = time.Now().Add(-25 * time.Hour)
	recheck = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, recheck, "192.0.2.10"))
	recheck.answered(0x1301)
	recheck.done()
	require.Equal(t, "chrome", attemptName(t, newDialOf(config), "192.0.2.10"))
	_, entry = cache.wait(t, "chrome")
	require.Equal(t, "chrome", entry.choice)

	// box.New registers the cache file after it has made the outbounds: it is found at the
	// first dial
	late := service.ContextWithDefaultRegistry(context.Background())
	config, _ = fallbackClientIn(t, late, "chrome", true)
	service.MustRegister[adapter.CacheFile](late, adapter.CacheFile(cache))
	dial = newDialOf(config)
	require.NoError(t, dial.ready(late, fallbackServer))
	require.False(t, dial.(*utlsFallbackDial).probe)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))

	// a choice older than a day is not read: the client made again probes
	require.NoError(t, cache.StoreUTLSChoice(key, chromeWithoutSaved, time.Now().Add(-25*time.Hour)))
	config, _ = fallbackClientIn(t, ctx, "chrome", true)
	dial = newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	require.True(t, dial.(*utlsFallbackDial).probe)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	dial.done()
}

// The ClientHello without the X25519MLKEM768 key share: the group is gone from the supported
// groups and the key shares, X25519 stays, and the ClientHello fits a segment.
func TestDropMLKEM(t *testing.T) {
	uConn, err := newUClient(nil, &utls.Config{ServerName: "example.org"}, helloChrome155, suitesOfFingerprint, false)
	require.NoError(t, err)
	require.NoError(t, uConn.BuildHandshakeState())
	groups := func() (shares []utls.CurveID, supported []utls.CurveID) {
		for _, extension := range uConn.Extensions {
			switch extension := extension.(type) {
			case *utls.KeyShareExtension:
				for _, share := range extension.KeyShares {
					shares = append(shares, share.Group)
				}
			case *utls.SupportedCurvesExtension:
				supported = append(supported, extension.Curves...)
			}
		}
		return
	}
	shares, supported := groups()
	require.Contains(t, shares, utls.X25519MLKEM768)
	require.Contains(t, supported, utls.X25519MLKEM768)
	full := len(uConn.HandshakeState.Hello.Raw)
	require.Greater(t, full, 1200)
	dropMLKEM(uConn)
	require.NoError(t, uConn.BuildHandshakeState())
	shares, supported = groups()
	require.NotContains(t, shares, utls.X25519MLKEM768)
	require.NotContains(t, supported, utls.X25519MLKEM768)
	require.Contains(t, shares, utls.X25519)
	require.Less(t, len(uConn.HandshakeState.Hello.Raw), 800)
}

// With tls.spoof the fallback works the same way, and the report of a list nobody answered
// names tls.spoof as a possible cause.
func TestUTLSFallbackWithSpoof(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	if !tlsspoof.PlatformSupported {
		t.Skip("tls spoof is not supported here")
	}
	logger, warnings := newWarnLogger(t)
	options := realityOptionsForTest("chrome", false)
	options.Spoof = "packagist.org"
	config, err := NewClient(context.Background(), logger, "192.0.2.1", options)
	require.NoError(t, err)
	dial := newDialOf(config)
	for _, name := range []string{"chrome", "chrome", chromeWithout} {
		require.Equal(t, name, attemptName(t, dial, "192.0.2.10"))
		lost(t, dial)
	}
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
	again, err := dial.unanswered(fallbackServer)
	require.False(t, again)
	require.ErrorContains(t, err, "; tls.spoof is enabled and may be the cause")
	lines := warnings.take()
	require.Contains(t, lines[len(lines)-1], "unanswered with all of chrome, "+chromeWithout+", firefox; tls.spoof is enabled and may be the cause; the fallback rests for 30s, chrome is used as configured")
}

// A line that repeats is written once in a while, then with the number of times it came.
func TestUTLSFallbackWarnsOnce(t *testing.T) {
	setFallback(t, true)
	interval := utlsFallbackLogInterval
	utlsFallbackLogInterval = 300 * time.Millisecond
	t.Cleanup(func() { utlsFallbackLogInterval = interval })
	config, warnings := fallbackClient(t, "chrome", false)
	fallback := newDialOf(config).(*utlsFallbackDial).fallback
	warn := func(message ...any) {
		fallback.access.Lock()
		defer fallback.access.Unlock()
		fallback.warn(message...)
	}
	for range 5 {
		warn("tls: the same line ", 1)
	}
	warn("tls: another line")
	lines := warnings.take()
	require.Len(t, lines, 2)
	require.Contains(t, lines[0], "tls: the same line 1")
	require.NotContains(t, lines[0], "more")
	time.Sleep(350 * time.Millisecond)
	warn("tls: the same line ", 1)
	lines = warnings.take()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], "tls: the same line 1 (4 more in the last ")
	// the lines kept are bounded
	for index := range 3 * utlsFallbackLines {
		warn("tls: line ", index)
	}
	fallback.access.Lock()
	require.LessOrEqual(t, len(fallback.lines), utlsFallbackLines)
	fallback.access.Unlock()
}

// The choice is written when the choice of a path changes or gets old, in the background:
// two paths with choices of their own do not write by turns, and what a dial made during a
// rest got through with is not written.
func TestUTLSFallbackStores(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	cache := &choiceCache{choices: make(map[string]choiceEntry)}
	ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
	config, _ := fallbackClientIn(t, ctx, "chrome", false)
	dial := newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	dial.answered(0x1301)
	dial.done()
	cache.wait(t, "chrome")
	// another local address, where the first candidate goes unanswered: the second one
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "198.51.100.7"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "198.51.100.7"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "198.51.100.7"))
	dial.answered(0x1301)
	// kept once the next dial there has not got through with the first one either
	time.Sleep(20 * time.Millisecond)
	cache.wait(t, "chrome")
	dial = newDialOf(config)
	require.Equal(t, "chrome", attemptName(t, dial, "198.51.100.7"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "198.51.100.7"))
	dial.answered(0x1301)
	cache.wait(t, chromeWithoutSaved)
	writes := cache.writeCount()
	require.Equal(t, 2, writes)
	for range 5 {
		for _, local := range []string{"192.0.2.10", "198.51.100.7"} {
			dial = newDialOf(config)
			attemptName(t, dial, local)
			dial.answered(0x1301)
		}
	}
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, writes, cache.writeCount(), "dials by turns on the two paths write")

	// nothing answered, the fallback rests on chrome as configured; a dial of the rest gets
	// through with it, and nothing is written
	rest := utlsFallbackRest
	utlsFallbackRest = time.Minute
	t.Cleanup(func() { utlsFallbackRest = rest })
	cache = &choiceCache{choices: make(map[string]choiceEntry)}
	ctx = service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
	config, _ = fallbackClientIn(t, ctx, "chrome", false)
	dial = newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "chrome", attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, chromeWithout, attemptName(t, dial, "192.0.2.10"))
	lost(t, dial)
	require.Equal(t, "firefox", attemptName(t, dial, "192.0.2.10"))
	again, err := dial.unanswered(fallbackServer)
	require.False(t, again)
	require.Error(t, err)
	dial.done()
	dial = newDialOf(config)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	name, watched := attemptWatched(t, dial, "192.0.2.10")
	require.Equal(t, "chrome", name)
	require.False(t, watched)
	dial.answered(0x1301)
	dial.done()
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, cache.writeCount())
}

// A candidate that got through where one before it had worked is used, and it is no choice until the
// next dial has tried those before it: a path that was gone for a few seconds, and a server that
// refused one handshake, take the same as before. Once a day; and where nothing had worked before,
// what got through is the choice.
func TestUTLSFallbackDoubt(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	for _, reality := range []bool{false, true} {
		var (
			cache  *choiceCache
			ctx    context.Context
			config Config
		)
		client := func() {
			cache = &choiceCache{choices: make(map[string]choiceEntry)}
			ctx = service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
			config, _ = fallbackClientIn(t, ctx, "chrome", reality)
		}
		next := func(names ...string) {
			t.Helper()
			dial := newDialOf(config)
			require.NoError(t, dial.ready(ctx, fallbackServer))
			for index, name := range names {
				require.Equal(t, name, attemptName(t, dial, "192.0.2.10"))
				if index < len(names)-1 {
					lost(t, dial)
				}
			}
			dial.answered(0x1301)
			dial.done()
		}
		client()
		next("chrome")
		cache.wait(t, "chrome")
		// the path is gone for as long as two ClientHellos take
		next("chrome", "chrome", chromeWithout)
		time.Sleep(20 * time.Millisecond)
		cache.wait(t, "chrome")
		next("chrome")
		next("chrome")
		cache.wait(t, "chrome")
		// the same again within the day: another one is used until the choice is old
		next("chrome", "chrome", chromeWithout)
		cache.wait(t, chromeWithoutSaved)
		next(chromeWithout)

		// the path lets the first one through no more
		client()
		next("chrome")
		next("chrome", "chrome", chromeWithout)
		next("chrome", chromeWithout)
		next(chromeWithout)

		cache.wait(t, chromeWithoutSaved)

		// nothing had worked
		client()
		next("chrome", "chrome", chromeWithout)
		next(chromeWithout)
	}
}

// refuseAttempt tells a dial that a REALITY server took its last ClientHello for a stranger's, and
// returns whether it goes on.
func refuseAttempt(ctx context.Context, dial *utlsFallbackDial, attempt Config) bool {
	return dial.failed(ctx, fallbackServer, attempt.(*RealityClientConfig).verificationFailed(nil))
}

// On a CPU without AES hardware the fallback goes on to the hello the server takes, by its age,
// and the block detector is told what that says: a server that takes a hello without the key share
// is none since Xray-core v26.9.8, whatever it refused before (the order of the suites with the
// session ID sealed the other way), one that takes only a hello with it is. The fingerprint it is
// told is the browser's, the order left out.
func TestUTLSFallbackServersWithoutAES(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	hasAESGCMHardware = false
	setFallback(t, true)
	quietLog(t)
	for _, testCase := range []struct {
		fingerprint string
		walk        []string
		flags       byte
		told        string
	}{
		{"chrome", []string{chromeChaCha}, 0, "chrome"},
		{"chrome", []string{chromeChaCha, chromeWithout + sealedWithChaCha}, 0, chromeWithout},
		{"chrome", []string{chromeChaCha, chromeWithout + sealedWithChaCha, chromeWithoutChaCha}, 0, chromeWithout},
		{"chrome", []string{chromeChaCha, chromeWithout + sealedWithChaCha, chromeWithoutChaCha, chromeWithout + withAESFirst}, 0, chromeWithout},
		{"edge", []string{edgeChaCha, "edge" + sealedWithChaCha}, 0, "edge"},
		{"edge", []string{edgeChaCha, "edge" + sealedWithChaCha, "edge159 (ChaCha20-Poly1305 first)"}, adapter.DetectRefused, "edge159"},
		{"randomized", []string{"randomized without X25519MLKEM768 (ChaCha20-Poly1305 first)", firefoxChaCha}, adapter.DetectRefused, "firefox"},
	} {
		cache := &choiceCache{choices: make(map[string]choiceEntry)}
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
		config, _ := fallbackClientIn(t, ctx, testCase.fingerprint, true)
		dial := newDialOf(config).(*utlsFallbackDial)
		require.NoError(t, dial.ready(ctx, fallbackServer))
		for index, name := range testCase.walk {
			attempt, _ := dial.attempt(localAddrConn{local: outcomeLocal})
			require.Equal(t, name, dial.fallback.candidates[dial.position].String())
			if index == len(testCase.walk)-1 {
				dial.answered(0x1301)
				break
			}
			require.True(t, refuseAttempt(ctx, dial, attempt), name)
		}
		dial.done()
		entry := outcomeOf(t, cache, writerOf(config))
		require.Equal(t, testCase.flags, entry.flags, testCase.walk)
		require.Equal(t, testCase.told, entry.fingerprint)
		cache.wait(t, dial.fallback.choiceName(len(testCase.walk)-1))
	}
}

// The choice of a list with ChaCha20-Poly1305 first is tried again after its day from the first
// candidate on: refused, each makes way for the next before the choice, so a choice of AES-GCM does
// not outlive its day once the server takes better. A ClientHello that goes unanswered ends the
// try, with the choice: more of them would only wait longer.
func TestUTLSFallbackRecheckWithoutAES(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	hasAESGCMHardware = false
	setFallback(t, true)
	quietLog(t)
	ctx := context.Background()
	const last = chromeWithout + withAESFirst
	old := func(position int) (*utlsFallback, Config) {
		config, _ := fallbackClient(t, "chrome", true)
		f := config.(*RealityClientConfig).uClient.fallback
		f.known, f.saved, f.savedAt = true, position, time.Now().Add(-utlsFallbackRecheck-time.Minute)
		return f, config
	}
	names := func(f *utlsFallback) (all []string) {
		for _, candidate := range f.candidates {
			all = append(all, candidate.String())
		}
		return
	}
	next := func(dial *utlsFallbackDial) (string, Config) {
		attempt, searching := dial.attempt(localAddrConn{local: "192.0.2.10"})
		require.True(t, searching)
		return dial.fallback.candidates[dial.position].String(), attempt
	}

	f, config := old(3)
	dial := newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	for index, expected := range names(f) {
		name, attempt := next(dial)
		require.Equal(t, expected, name)
		if index < 3 {
			require.True(t, refuseAttempt(ctx, dial, attempt), name)
		}
	}
	// another dial meanwhile goes on with the choice, and does not try again itself
	other := newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, other.ready(ctx, fallbackServer))
	name, _ := next(other)
	require.Equal(t, last, name)
	other.answered(0x1301)
	other.done()
	dial.answered(0x1301)
	dial.done()
	dial = newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	name, _ = next(dial)
	require.Equal(t, last, name, "good for another day")
	dial.done()

	// the third takes
	f, config = old(3)
	dial = newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	for range 2 {
		_, attempt := next(dial)
		require.True(t, refuseAttempt(ctx, dial, attempt))
	}
	name, _ = next(dial)
	require.Equal(t, names(f)[2], name)
	dial.answered(0x1301)
	dial.done()
	dial = newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	name, _ = next(dial)
	require.Equal(t, names(f)[2], name)
	dial.done()

	// unanswered
	_, config = old(3)
	dial = newDialOf(config).(*utlsFallbackDial)
	require.NoError(t, dial.ready(ctx, fallbackServer))
	_, attempt := next(dial)
	require.True(t, refuseAttempt(ctx, dial, attempt))
	next(dial)
	lost(t, dial)
	name, _ = next(dial)
	require.Equal(t, last, name)
	dial.done()
}

// With the fallback off a REALITY client whose hello has ChaCha20-Poly1305 first goes through the
// orders of its own fingerprint, ending with the hello it had up to r34; nothing else is searched
// for. Inside the connection of another outbound it goes through its list, after refusals alone.
func TestUTLSFallbackOffWithoutAES(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	names := func(config Config, tunnel bool) string {
		dial := config.(fingerprintFallbackConfig).fingerprintDial(tunnel)
		if dial == nil {
			return ""
		}
		require.Equal(t, !tunnel && dial.(*utlsFallbackDial).fallback.enabled, dial.watches())
		return dial.(*utlsFallbackDial).fallback.names()
	}
	for _, test := range []struct {
		fingerprint string
		off, on     string
	}{
		{"chrome", chromeChaCha + ", chrome" + sealedWithChaCha + ", chrome" + withAESFirst,
			chromeChaCha + ", " + chromeWithout + sealedWithChaCha + ", " + chromeWithoutChaCha + ", " + chromeWithout + withAESFirst},
		{"edge", edgeChaCha + ", edge" + sealedWithChaCha + ", edge" + withAESFirst,
			edgeChaCha + ", edge" + sealedWithChaCha + ", edge159 (ChaCha20-Poly1305 first), edge" + withAESFirst},
		{"randomized", "randomized (ChaCha20-Poly1305 first), randomized" + sealedWithChaCha + ", randomized" + withAESFirst,
			"randomized without X25519MLKEM768 (ChaCha20-Poly1305 first), " + firefoxChaCha + ", randomized without X25519MLKEM768" + sealedWithChaCha + ", randomized without X25519MLKEM768" + withAESFirst},
	} {
		hasAESGCMHardware = false
		setFallback(t, false)
		config, _ := fallbackClient(t, test.fingerprint, true)
		require.Equal(t, test.off, names(config, false))
		require.Equal(t, test.off, names(config, true))
		config, _ = fallbackClient(t, test.fingerprint, false)
		require.Empty(t, names(config, false), "TLS")
		setFallback(t, true)
		config, _ = fallbackClient(t, test.fingerprint, true)
		require.Equal(t, test.on, names(config, false))
		require.Equal(t, test.on, names(config, true))
		config, _ = fallbackClient(t, test.fingerprint, false)
		require.Empty(t, names(config, true), "TLS through a tunnel")

		hasAESGCMHardware = true
		config, _ = fallbackClient(t, test.fingerprint, true)
		require.Empty(t, names(config, true))
		setFallback(t, false)
		config, _ = fallbackClient(t, test.fingerprint, true)
		require.Empty(t, names(config, false))
		require.Empty(t, names(config, true))
	}
	hasAESGCMHardware = false
	for _, fallback := range []bool{false, true} {
		setFallback(t, fallback)
		config, _ := fallbackClient(t, "safari", true)
		require.Empty(t, names(config, true), "a fingerprint of one order")
	}
}
