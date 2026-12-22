//go:build with_utls

package tls

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// The hellos of chrome, edge159 and firefox are the ones the browsers sent: Chrome
// 159.0.8154.107, Edge 159.0.4402.55 and Firefox 162.0.1 on Linux (x86-64, AES hardware),
// each the first TLS record of a new profile's connection to www.example.com, recorded on
// 2026-12-17 (testdata/hello-*.hex, lab/fp/trap.py). What a browser draws anew on every
// connection is compared by its form: the GREASE values, the random, the session ID, the
// keys of the key shares, the GREASE ECH extension (its configuration ID, key, payload, the
// AEAD Firefox draws and the payload's length Chrome draws), and the order of the
// extensions of Chrome and Edge, which they shuffle.
func TestHellosAsBrowsersSendThem(t *testing.T) {
	for _, test := range []struct {
		name     string
		recorded string
		shuffled bool
	}{
		{"chrome", "hello-chrome159.hex", true},
		{"edge159", "hello-edge159.hex", true},
		{"firefox", "hello-firefox162.hex", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			content, err := os.ReadFile("testdata/" + test.recorded)
			require.NoError(t, err)
			record, err := hex.DecodeString(strings.TrimSpace(string(content)))
			require.NoError(t, err)
			require.Greater(t, len(record), 5)
			require.Equal(t, byte(22), record[0], "a handshake record")
			browser := helloForm(t, record[5:], test.shuffled)

			id, err := uTLSClientHelloID(test.name)
			require.NoError(t, err)
			for range 16 {
				uConn, err := newUClient(nil, &utls.Config{ServerName: "www.example.com"}, id, suitesOfFingerprint, false)
				require.NoError(t, err)
				require.NoError(t, uConn.BuildHandshakeState())
				raw := uConn.HandshakeState.Hello.Raw
				ours := helloForm(t, raw, test.shuffled)
				require.Equal(t, browser, ours)
				if test.shuffled {
					// the two GREASE extensions stay first and last
					_, extensions := parseHello(t, raw)
					require.True(t, isGREASE(extensions[0].kind))
					require.True(t, isGREASE(extensions[len(extensions)-1].kind))
				}
			}
		})
	}
}

// helloForm describes a Client Hello message line by line with what a browser draws anew
// on every connection left out (see TestHellosAsBrowsersSendThem); the lines of the
// extensions are sorted when the client shuffles them.
func helloForm(t *testing.T, raw []byte, shuffled bool) []string {
	t.Helper()
	require.Greater(t, len(raw), 4+2+32+1)
	version := binary.BigEndian.Uint16(raw[4:])
	session := int(raw[4+2+32])
	suites, extensions := parseHello(t, raw)
	form := []string{
		fmt.Sprintf("version %#04x, session ID of %d bytes", version, session),
		"suites " + greaseList(suites),
	}
	var lines []string
	for _, extension := range extensions {
		lines = append(lines, extensionForm(t, extension, shuffled))
	}
	if shuffled {
		slices.Sort(lines)
	}
	return append(form, lines...)
}

func greaseList(values []uint16) string {
	names := make([]string, len(values))
	for i, value := range values {
		if isGREASE(value) {
			names[i] = "GREASE"
		} else {
			names[i] = fmt.Sprintf("%#04x", value)
		}
	}
	return strings.Join(names, " ")
}

func uint16List(t *testing.T, data []byte) []uint16 {
	t.Helper()
	require.Zero(t, len(data)%2)
	values := make([]uint16, len(data)/2)
	for i := range values {
		values[i] = binary.BigEndian.Uint16(data[2*i:])
	}
	return values
}

// extensionForm describes an extension; chromium: of the hello of Chrome or Edge.
func extensionForm(t *testing.T, extension helloExtension, chromium bool) string {
	t.Helper()
	data := extension.data
	kind := fmt.Sprintf("%#04x", extension.kind)
	if isGREASE(extension.kind) {
		kind = "GREASE"
	}
	switch extension.kind {
	case 10, 13: // supported_groups, signature_algorithms: a list of two bytes' length
		require.GreaterOrEqual(t, len(data), 2)
		return kind + " " + greaseList(uint16List(t, data[2:]))
	case 43: // supported_versions: a list of one byte's length
		require.GreaterOrEqual(t, len(data), 1)
		return kind + " " + greaseList(uint16List(t, data[1:]))
	case 51: // key_share: the groups and the lengths of their keys
		require.GreaterOrEqual(t, len(data), 2)
		var shares []string
		for at := 2; at < len(data); {
			require.GreaterOrEqual(t, len(data), at+4)
			group := binary.BigEndian.Uint16(data[at:])
			length := int(binary.BigEndian.Uint16(data[at+2:]))
			shares = append(shares, fmt.Sprintf("%s:%d", greaseList([]uint16{group}), length))
			at += 4 + length
		}
		return kind + " " + strings.Join(shares, " ")
	case extensionECH:
		// outer(1) kdf(2) aead(2) config(1) key(2+32) payload(2+n), HKDF-SHA256 with
		// AES-128-GCM or ChaCha20-Poly1305 (greaseECH): Firefox draws one of the two,
		// BoringSSL takes one by the hardware. BoringSSL draws the payload's length among
		// four; Firefox's follows the length of the server name.
		_, payload := greaseECH(t, kind, data)
		if chromium {
			require.Contains(t, []int{128 + 16, 160 + 16, 192 + 16, 224 + 16}, payload, "a GREASE ECH payload of BoringSSL")
			return kind + " outer, HKDF-SHA256, a key of 32 bytes, a payload of BoringSSL's"
		}
		return fmt.Sprintf("%s outer, HKDF-SHA256, a key of 32 bytes, a payload of %d bytes", kind, payload)
	}
	return kind + " " + hex.EncodeToString(data)
}
