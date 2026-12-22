//go:build with_utls

package tls

import (
	"bytes"
	"encoding/binary"
	"net"
	"runtime"
	"slices"
	"testing"
	"testing/cryptotest"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// the fingerprints whose specification is uTLS's own (chrome, edge159, firefox and safari
// have specifications of ours: TestHellosAsBrowsersSendThem)
var specFingerprints = []string{"edge", "ios", "qq", "360", "android"}

// A hello built from the specification of a fingerprint is the hello uTLS builds from the
// fingerprint's ID: the same random stream gives the same bytes. One extension is compared
// by its form: GREASE ECH. Its key comes
// from a key generation of ours instead of uTLS's HPKE setup (fillGREASEECHKey), drawn after
// the preset, so the random bytes of this one extension differ (the key, the configuration
// ID, the choice of the cipher suite and of the payload's length, the payload) and nothing
// else does.
func TestNewUClientHelloUnchanged(t *testing.T) {
	// a key share made from a caller's random source reads, at random, one byte more of it
	// (the Go version of the module keeps that behavior): two hellos by ID then differ
	t.Setenv("GODEBUG", "cryptocustomrand=0")
	for _, name := range specFingerprints {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		build := func(create func(conn net.Conn, config *utls.Config) *utls.UConn) []byte {
			cryptotest.SetGlobalRandom(t, 20261008)
			uConn := create(nil, &utls.Config{ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}})
			require.NoError(t, uConn.BuildHandshakeState(), name)
			return uConn.HandshakeState.Hello.Raw
		}
		makeByID := func(conn net.Conn, config *utls.Config) *utls.UConn {
			return utls.UClient(conn, config, id)
		}
		makeBySpec := func(conn net.Conn, config *utls.Config) *utls.UConn {
			uConn, err := newUClient(conn, config, id, suitesOfFingerprint, false)
			require.NoError(t, err, name)
			return uConn
		}
		byID := build(makeByID)
		require.NotEmpty(t, byID, name)
		for range 8 {
			again := build(makeByID)
			require.True(t, bytes.Equal(byID, again), "%s: the test is not deterministic, two hellos by ID differ: %d and %d bytes, first difference at byte %d", name, len(byID), len(again), firstDifference(byID, again))
			bySpec := build(makeBySpec)
			requireSameHello(t, name, byID, bySpec)
		}
	}
}

// helloHead is what stands in a ClientHello message before its extensions, without the
// length of the message (parseHello of utls_cipher_order_test.go gives the extensions).
func helloHead(t *testing.T, name string, raw []byte) []byte {
	require.Greater(t, len(raw), 4+2+32+1, name)
	at := 4 + 2 + 32
	at += 1 + int(raw[at])                           // session ID
	at += 2 + int(binary.BigEndian.Uint16(raw[at:])) // cipher suites
	at += 1 + int(raw[at])                           // compression methods
	return raw[4:at]
}

// greaseECH checks the form of a GREASE ECH extension (an outer ECH of draft-ietf-tls-esni:
// type, KDF, AEAD, configuration ID, a 32-byte encapsulated key, the payload) and returns
// its key and the payload's length.
func greaseECH(t *testing.T, name string, data []byte) (key []byte, payload int) {
	require.Greater(t, len(data), 1+2+2+1+2+32+2, name)
	require.Equal(t, byte(0), data[0], "%s: ECH type outer", name)
	require.Equal(t, uint16(1), binary.BigEndian.Uint16(data[1:]), "%s: HKDF-SHA256", name)
	require.Contains(t, []uint16{1, 3}, binary.BigEndian.Uint16(data[3:]), "%s: AES-128-GCM or ChaCha20-Poly1305", name)
	require.Equal(t, uint16(32), binary.BigEndian.Uint16(data[6:]), "%s: the encapsulated key of DHKEM(X25519)", name)
	key = data[8:40]
	payload = int(binary.BigEndian.Uint16(data[40:]))
	require.Equal(t, len(data)-42, payload, name)
	return
}

func requireSameHello(t *testing.T, name string, byID []byte, bySpec []byte) {
	headByID, headBySpec := helloHead(t, name, byID), helloHead(t, name, bySpec)
	_, extensionsByID := parseHello(t, byID)
	_, extensionsBySpec := parseHello(t, bySpec)
	require.True(t, bytes.Equal(headByID, headBySpec), "%s: the hello differs before its extensions, first at byte %d", name, 4+firstDifference(headByID, headBySpec))
	require.Equal(t, len(extensionsByID), len(extensionsBySpec), name)
	for i, extension := range extensionsByID {
		require.Equal(t, extension.kind, extensionsBySpec[i].kind, "%s: extension %d", name, i)
		if extension.kind == extensionECH {
			keyByID, payloadByID := greaseECH(t, name, extension.data)
			keyBySpec, payloadBySpec := greaseECH(t, name, extensionsBySpec[i].data)
			require.False(t, bytes.Equal(keyByID, keyBySpec), "%s: the GREASE ECH key is uTLS's own: fillGREASEECHKey did not act", name)
			// both lengths are of the fingerprint's list (uTLS adds the AEAD's tag)
			require.Zero(t, (payloadByID-payloadBySpec)%32, name)
			continue
		}
		require.True(t, bytes.Equal(extension.data, extensionsBySpec[i].data), "%s: extension %d (type %#x) differs", name, i, extension.kind)
	}
}

func extensionOf[T utls.TLSExtension](uConn *utls.UConn) (found T, ok bool) {
	for _, extension := range uConn.Extensions {
		if typed, isTyped := extension.(T); isTyped {
			return typed, true
		}
	}
	return
}

// The GREASE ECH key is filled before uTLS would make it with an HPKE setup: 32 bytes, new
// on every connection, and the hello carries it.
func TestGREASEECHKeyFilled(t *testing.T) {
	for _, name := range []string{"chrome", "firefox", "chrome_pq", "edge159"} {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		var keys [][]byte
		for range 3 {
			uConn, err := newUClient(nil, &utls.Config{ServerName: "example.com"}, id, suitesOfFingerprint, false)
			require.NoError(t, err, name)
			grease, has := extensionOf[*utls.GREASEEncryptedClientHelloExtension](uConn)
			require.True(t, has, "%s: no GREASE ECH extension", name)
			require.Len(t, grease.EncapsulatedKey, 32, name)
			require.NotEqual(t, make([]byte, 32), grease.EncapsulatedKey, name)
			key := bytes.Clone(grease.EncapsulatedKey)
			require.NoError(t, uConn.BuildHandshakeState(), name)
			_, extensions := parseHello(t, uConn.HandshakeState.Hello.Raw)
			var sent []byte
			for _, extension := range extensions {
				if extension.kind == extensionECH {
					sent, _ = greaseECH(t, name, extension.data)
				}
			}
			require.Equal(t, key, sent, "%s: the hello does not carry the filled key", name)
			for _, earlier := range keys {
				require.NotEqual(t, earlier, key, "%s: a GREASE ECH key came twice", name)
			}
			keys = append(keys, key)
		}
	}
}

// The GREASE ECH key of the hellos of Firefox is random bytes, as Firefox sends it; the one of
// the Chrome family an X25519 key, as BoringSSL sends it. The top bit of the last byte tells
// them apart: never set in an X25519 key, set in half of the random keys (all 64 keys of
// firefox alike by chance: once in 2^63).
func TestGREASEECHKeyOfFirefoxIsRandom(t *testing.T) {
	for _, name := range []string{"firefox", "chrome", "edge159", "chrome_pq"} {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		var set int
		for range 64 {
			uConn, err := newUClient(nil, &utls.Config{ServerName: "example.com"}, id, suitesOfFingerprint, false)
			require.NoError(t, err, name)
			grease, has := extensionOf[*utls.GREASEEncryptedClientHelloExtension](uConn)
			require.True(t, has, "%s: no GREASE ECH extension", name)
			require.Len(t, grease.EncapsulatedKey, 32, name)
			if grease.EncapsulatedKey[31]&0x80 != 0 {
				set++
			}
		}
		if name == "firefox" {
			require.NotZero(t, set, "%s: the key is an X25519 key", name)
			require.NotEqual(t, 64, set, name)
		} else {
			require.Zero(t, set, "%s: the key is not an X25519 key", name)
		}
	}
}

// Firefox sends one X25519 key twice: in the X25519MLKEM768 key share and in the X25519 one.
// uTLS makes it once from the mark in the specification.
func TestFirefoxKeyShareReuse(t *testing.T) {
	uConn, err := newUClient(nil, &utls.Config{ServerName: "example.com"}, helloFirefox162, suitesOfFingerprint, false)
	require.NoError(t, err)
	require.NoError(t, uConn.BuildHandshakeState())
	keyShares, has := extensionOf[*utls.KeyShareExtension](uConn)
	require.True(t, has)
	require.Len(t, keyShares.KeyShares, 3)
	hybrid, classical := keyShares.KeyShares[0], keyShares.KeyShares[1]
	require.Equal(t, utls.X25519MLKEM768, hybrid.Group)
	require.Equal(t, utls.X25519, classical.Group)
	require.Equal(t, utls.CurveP256, keyShares.KeyShares[2].Group)
	require.Len(t, hybrid.Data, 1184+32)
	require.Len(t, classical.Data, 32)
	require.Equal(t, hybrid.Data[1184:], classical.Data, "the X25519 key share is not the hybrid's X25519 key")
	keys := uConn.HandshakeState.State13.KeyShareKeys
	require.NotNil(t, keys)
	require.NotNil(t, keys.Mlkem)
	require.NotNil(t, keys.MlkemEcdhe)
	require.Same(t, keys.MlkemEcdhe, keys.Ecdhe)
	require.Equal(t, classical.Data, keys.Ecdhe.PublicKey().Bytes())
}

// The hello without X25519MLKEM768 made from the specification: no ML-KEM key and no X25519
// key of the hybrid share are generated, the X25519 key share has a key of its own (Firefox:
// its reuse mark is gone), and the hello has the form of the one made the old way, by
// dropping the group from a built hello (dropMLKEM), which callers still run and which now
// changes nothing.
func TestNewUClientWithoutMLKEM(t *testing.T) {
	for _, name := range []string{"chrome", "firefox", "safari", "edge", "ios", "edge159"} {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		cryptotest.SetGlobalRandom(t, 20261216)
		uConn, err := newUClient(nil, &utls.Config{ServerName: "example.org"}, id, suitesOfFingerprint, true)
		require.NoError(t, err, name)
		require.NoError(t, uConn.BuildHandshakeState(), name)
		keys := uConn.HandshakeState.State13.KeyShareKeys
		require.NotNil(t, keys, name)
		require.Nil(t, keys.Mlkem, "%s: an ML-KEM key was generated", name)
		require.Nil(t, keys.MlkemEcdhe, "%s: the hybrid share's X25519 key was generated", name)
		require.NotNil(t, keys.Ecdhe, name)
		curves, has := extensionOf[*utls.SupportedCurvesExtension](uConn)
		require.True(t, has, name)
		require.NotContains(t, curves.Curves, utls.X25519MLKEM768, name)
		keyShares, has := extensionOf[*utls.KeyShareExtension](uConn)
		require.True(t, has, name)
		var classical []byte
		for _, share := range keyShares.KeyShares {
			require.NotEqual(t, utls.X25519MLKEM768, share.Group, name)
			if share.Group == utls.X25519 {
				classical = share.Data
			}
		}
		require.Len(t, classical, 32, name)
		require.Equal(t, classical, keys.Ecdhe.PublicKey().Bytes(), name)
		fromSpec := bytes.Clone(uConn.HandshakeState.Hello.Raw)
		require.Less(t, len(fromSpec), 800, name)
		dropMLKEM(uConn)
		require.NoError(t, uConn.BuildHandshakeState(), name)
		require.True(t, bytes.Equal(fromSpec, uConn.HandshakeState.Hello.Raw), "%s: dropMLKEM changed a hello made without the group", name)

		cryptotest.SetGlobalRandom(t, 20261216)
		old, err := newUClient(nil, &utls.Config{ServerName: "example.org"}, id, suitesOfFingerprint, false)
		require.NoError(t, err, name)
		require.NoError(t, old.BuildHandshakeState(), name)
		dropMLKEM(old)
		require.NoError(t, old.BuildHandshakeState(), name)
		require.Equal(t, len(helloHead(t, name, old.HandshakeState.Hello.Raw)), len(helloHead(t, name, fromSpec)), name)
		_, extensionsOld := parseHello(t, old.HandshakeState.Hello.Raw)
		_, extensionsNew := parseHello(t, fromSpec)
		// the padding of a hello of 256 to 511 bytes (edge159) goes by its length, which the
		// payload of the GREASE ECH extension, drawn for each hello, changes
		withoutPadding := func(extensions []helloExtension) []helloExtension {
			return slices.DeleteFunc(extensions, func(extension helloExtension) bool {
				return extension.kind == 0x0015
			})
		}
		extensionsOld, extensionsNew = withoutPadding(extensionsOld), withoutPadding(extensionsNew)
		require.Equal(t, len(extensionsOld), len(extensionsNew), name)
		for i, extension := range extensionsOld {
			require.Equal(t, extension.kind, extensionsNew[i].kind, "%s: extension %d", name, i)
			if extension.kind == extensionECH {
				_, payloadOld := greaseECH(t, name, extension.data)
				_, payloadNew := greaseECH(t, name, extensionsNew[i].data)
				require.Zero(t, (payloadOld-payloadNew)%32, name)
				continue
			}
			require.Equal(t, len(extension.data), len(extensionsNew[i].data), "%s: extension %d (type %#x)", name, i, extension.kind)
		}
	}
}

func firstDifference(a []byte, b []byte) int {
	first := 0
	for first < len(a) && first < len(b) && a[first] == b[first] {
		first++
	}
	return first
}

// Once the handshake state is released, a connection made from the specification holds less
// than one made by ID. For the Chrome 133 of chrome up to podkop-engine r33, 2000 connections on
// nexus: with utls v1.9.0-alpha.1 (sing-box 1.14.5 and later) 1172 to 1191 bytes less a
// connection over 10 runs of both tag sets (4126 to 4139 by ID, 2951 to 2953 by specification);
// with v1.8.7 (r29) 2847 to 2855 less, the X25519MLKEM768 key share (1216 bytes) among them.
// chrome has no ID in uTLS since: its specification is ours and never kept.
func TestNewUClientSpecReleased(t *testing.T) {
	const connections = 2000
	held := func(name string, create func(config *utls.Config) *utls.UConn) int {
		conns := make([]*utls.UConn, connections)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := range conns {
			uConn := create(&utls.Config{ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}})
			require.NoError(t, uConn.BuildHandshakeState(), name)
			releaseHandshakeState(uConn)
			conns[i] = uConn
		}
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&after)
		runtime.KeepAlive(conns)
		return (int(after.HeapAlloc) - int(before.HeapAlloc)) / connections
	}
	for _, name := range specFingerprints {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		byID := held(name, func(config *utls.Config) *utls.UConn {
			return utls.UClient(nil, config, id)
		})
		bySpec := held(name, func(config *utls.Config) *utls.UConn {
			uConn, err := newUClient(nil, config, id, suitesOfFingerprint, false)
			require.NoError(t, err, name)
			return uConn
		})
		t.Logf("%s: %d bytes held per connection by ID, %d by specification, %d less", name, byID, bySpec, byID-bySpec)
		require.Less(t, bySpec, byID, name)
	}
}
