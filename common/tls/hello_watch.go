package tls

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The uTLS fingerprint fallback (podkop-engine).
//
// Since 2026 the Russian DPI freezes the connections of some browser ClientHellos to a
// server when many are made to it at once: Chrome 133 with the X25519MLKEM768 key share
// (chrome up to podkop-engine r33), safari and randomized among them. Chrome 133 without the
// key share and the Firefox 148 of firefox then passed (measured in October 2026; safari and
// randomized without it were not measured). In December 2026 a freeze held every ClientHello
// to that server for 4.5 to 5 minutes, whatever its fingerprint, and the hellos of Chrome 155,
// Edge 159 and Firefox 162 set none off (four routers on four lines). A frozen ClientHello is
// never acknowledged; the handshake waits out its whole timeout, and so does every connection
// after it for a while. With the fallback on, a client tries its ClientHellos in this order
// and keeps the first that a server takes and the path lets through:
//
//  1. the configured fingerprint as it is, what the browser sends;
//  2. the same without its X25519MLKEM768 key share, as stock sing-box sent it under REALITY up
//     to 1.14.4: for a path that drops the large ClientHello, and for a REALITY server of up to
//     Xray-core v25.4.30 whose target takes that key exchange;
//  3. firefox, with the key share: REALITY servers since Xray-core v26.9.8 refuse a
//     ClientHello without it (they answer it as a stranger's).
//
// A fingerprint without the key share has no second one. safari and randomized, which were frozen with
// it in every burst of October 2026, and safari again on 2026-12-23, begin with the second and have the
// first at the end, if at all (newUTLSFallback).
//
// The dialer watches the connection while the handshake runs; when the ClientHello stays
// unacknowledged it gives the connection up at once and dials again: with the same
// ClientHello once more, then with the next one. A server that answers the ClientHello as a
// stranger's moves the client on at once. While nothing is known of a server, one dial
// tries the ClientHellos and the others wait for it: a burst of connections would
// otherwise freeze the path or pile up refusals on the server. The choice is kept for the
// local address it was made from (another address is another network) and in the cache
// file, for a day; then one dial tries the first ClientHello again. When none gets through,
// what drops the ClientHello does not choose by it: the fallback then rests, and
// connections are made with the ClientHello that worked last, the configured fingerprint
// when none has. It rests as well when the ClientHello that was not answered is answered on
// the next connection, a loss on the way; when that keeps happening it is left after all,
// since what drops only a part of the ClientHellos of one kind looks the same.
//
// The fallback is turned on by the option experimental.utls_fallback of the configuration,
// or else by the environment variable SING_BOX_UTLS_FALLBACK; the list of fingerprints the
// option may carry is no longer used. It concerns the TLS clients with a uTLS fingerprint,
// REALITY included, dialed over a TCP socket of the kernel on Linux: not a client with ECH taken
// from DNS or with kernel TLS, whose configuration is wrapped in another.
//
// A REALITY client whose hello puts ChaCha20-Poly1305 first (a CPU without AES hardware) has its
// own list, with a hello for the servers of every time (chachaCandidates), since none with that
// order is taken by all of them. It goes through its list also where a ClientHello cannot be
// watched, inside the connection of another outbound, and with the option off, there by the
// orders of the configured fingerprint alone: only a server that refuses a ClientHello moves it
// on then, no connection waits for another, and none is given up before its time. Every other
// client is dialed there as by stock sing-box, once, with the fingerprint as configured.

// fingerprintFallbackConfig is a client configuration that can go on with another
// fingerprint.
type fingerprintFallbackConfig interface {
	// fingerprintDial returns the fallback of one dial, nil when the configuration has
	// none for it. tunnel: the connection is made inside that of another outbound
	// (throughTunnel).
	fingerprintDial(tunnel bool) fingerprintDial
}

// fingerprintDial follows the attempts of one dial.
type fingerprintDial interface {
	// watches tells whether the ClientHellos of the dial are watched, and with them all it
	// meets is told to the block detector. unanswered is asked only then.
	watches() bool
	// ready waits, before the connection is made, while another dial tries the
	// ClientHellos of a server nothing is known of.
	ready(ctx context.Context, destination M.Socksaddr) error
	// done ends the dial: what it held for the others is released.
	done()
	// attempt returns the configuration for the handshake over conn, and whether the
	// search follows the attempt: not while it rests. The ClientHello is watched either
	// way (dial_fallback.go).
	attempt(conn net.Conn) (config Config, searching bool)
	// answered tells that the handshake of the last attempt succeeded, with the cipher suite the
	// server took.
	answered(cipherSuite uint16)
	// unanswered tells that the ClientHello of the last attempt got no acknowledgment.
	// It reports whether to dial again, and the error of the dial when not. Of an attempt
	// the search did not follow it asks for none: the dial makes the connection once more
	// by itself.
	unanswered(destination M.Socksaddr) (again bool, err error)
	// failed tells that the handshake of the last attempt failed with err though its
	// ClientHello was not left unanswered. It reports whether to dial again.
	failed(ctx context.Context, destination M.Socksaddr, err error) (again bool)
}

// throughTunnel tells whether a dialer makes its connections inside those of another
// outbound. Such a connection is not a socket to the server: its first flight is the
// tunnel's, and some protocols send theirs only with the first payload, the ClientHello.
// A detour to a direct outbound (another uplink, by its interface or mark) is a socket
// to the server as any other. It is asked at the dial, not before: a dialer finds the
// outbound of its detour at the first use, and keeps what it found.
func throughTunnel(outboundDialer N.Dialer) bool {
	detour, isDetour := common.Cast[*dialer.DetourDialer](outboundDialer)
	if !isDetour {
		return false
	}
	target, err := detour.Dialer()
	if err != nil {
		// nothing is dialed through it: the dial returns this error
		return false
	}
	_, isDirect := target.(dialer.DirectDialer)
	return !isDirect
}

// helloWatch watches a connection for a ClientHello that the server does not acknowledge.
type helloWatch struct {
	stopped    chan struct{}
	finished   chan struct{}
	unanswered atomic.Bool
}

// stop ends the watch and reports whether it has closed the connection, the ClientHello
// having got no acknowledgment.
func (w *helloWatch) stop() bool {
	if w == nil {
		return false
	}
	close(w.stopped)
	<-w.finished
	return w.unanswered.Load()
}
