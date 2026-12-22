package tls

import (
	"context"
	"crypto/tls"
	"errors"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// The dial of a TLS client (podkop-engine): what sing-box does in defaultDialer.dialContext,
// a connection and a handshake, with what this fork adds around it. It is in a file of its
// own so that a change of upstream's function meets one line.
//
// Two things are kept apart here that were one before.
//
// The watch of the ClientHello belongs to the connection. A ClientHello the path drops gets
// no acknowledgment; the watch (hello_watch_linux.go) sees that within about a second and
// gives the connection up, where the handshake would wait for its timeout, 15 s, and fail.
// The dial then makes the connection again.
//
// The search for a ClientHello that gets through (utls_fallback.go) is told what each
// attempt met and says which ClientHello the next one sends. It rests at times, for 30 s and
// longer: when what leaves a ClientHello unanswered does not choose by the ClientHello,
// another one does not help. While it rested the ClientHello was not watched at all, and one
// that was dropped then, as some 2 % of them are on a path that cuts them (with the hello
// cut in use), waited for the whole timeout. Now the watch goes on through a rest: a
// ClientHello that goes unanswered while the search does not follow the attempt is sent
// once more over a new connection, the same one. A cut ClientHello is cut at other places
// each time, and a loss is seldom met twice in a row.

func (d *defaultDialer) dialFallback(ctx context.Context, destination M.Socksaddr, baseConfig Config) (Conn, error) {
	// Inside the connection of another outbound the socket is not the server's: there is
	// no ClientHello of this client to watch on it, and a forged one would be sent to the
	// server of the tunnel, into its connection.
	tunnel := throughTunnel(d.dialer)
	var fallback fingerprintDial
	// the configuration of this dial: DialTLSContext retries an ECH rejection with a clone that
	// carries the server's ECH configuration, and the candidates are made of it
	if fallbackConfig, hasFallback := baseConfig.(fingerprintFallbackConfig); hasFallback {
		fallback = fallbackConfig.fingerprintDial(tunnel)
	}
	watches := fallback != nil && fallback.watches()
	// Without the watch nothing else records the outcome for the block detector: of the whole
	// dial, not of each ClientHello a server refused on the way. Only for a direct dial: a
	// handshake through a detour times out on the tunnel, not on the server's path, so recording
	// it would feed the detector a false failure.
	record := func(err error) {
		if watches || tunnel {
			return
		}
		if recorder, ok := d.config.(detectRecorder); ok {
			recorder.recordDetectOutcome(ctx, destination, err)
		}
	}
	if tunnel {
		if spoofing, canSpoof := d.config.(spoofingConfig); canSpoof && spoofing.spoofs() {
			return nil, E.New("tls.spoof does not work through a detour to a proxy outbound")
		}
	}
	if fallback != nil {
		err := fallback.ready(ctx, destination)
		if err != nil {
			return nil, err
		}
		defer fallback.done()
	}
	// the one connection made again for a ClientHello that went unanswered while the search
	// did not follow the attempt
	var again bool
	for {
		conn, err := d.dialer.DialContext(ctx, N.NetworkTCP, destination)
		if err != nil {
			return nil, err
		}
		config := baseConfig
		var (
			watch     *helloWatch
			searching bool
		)
		if fallback != nil {
			config, searching = fallback.attempt(conn)
		}
		if watches {
			// whether the search follows the attempt or rests
			watch = watchClientHello(conn)
		}
		tlsConn, err := aTLS.ClientHandshake(ctx, conn, config)
		unanswered := watch.stop()
		// a handshake that completed in the instant the watch gave the connection up has
		// a closed socket under it
		if err == nil && !unanswered {
			if fallback != nil {
				fallback.answered(tlsConn.ConnectionState().CipherSuite)
			}
			record(nil)
			return withReadWait(tlsConn), nil
		}
		// after a failed REALITY verification the connection belongs to the request a browser
		// would make, which runs in the background and closes it (upstream 1.14.7)
		if unanswered || !errors.Is(err, ErrRealityVerification) {
			conn.Close()
		}
		if unanswered {
			next, fallbackErr := fallback.unanswered(destination)
			if next {
				continue
			}
			if !searching && !again && ctx.Err() == nil {
				again = true
				continue
			}
			return nil, fallbackErr
		}
		// an ECH rejection is no matter of the fingerprint: DialTLSContext retries it with a
		// clone of the configuration that carries the server's ECH configuration
		var echErr *tls.ECHRejectionError
		if errors.As(err, &echErr) && len(echErr.RetryConfigList) > 0 {
			record(err)
			return nil, err
		}
		if fallback != nil && fallback.failed(ctx, destination, err) {
			continue
		}
		record(err)
		return nil, err
	}
}
