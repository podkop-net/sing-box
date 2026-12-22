//go:build with_utls

package tls

import (
	"fmt"
	"math"
	"strings"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// The extensions of the hellos of chrome and edge159 come in every order with equal chances,
// as BoringSSL draws them: each extension that moves stands at each of the places between the
// two GREASE extensions in one hello of n (17 extensions with trust_anchors, 16 without; the
// padding stays after the last GREASE extension). A
// count is binomial; the test allows six standard deviations, which one of the 545 counts of
// a fair shuffle exceeds in about one run of a million. The shuffle of uTLS
// (utls.ShuffleChromeTLSExtensions) puts the server name first in 11.0% of the hellos instead
// of 5.9%, some forty deviations off.
func TestChromiumExtensionOrderUniform(t *testing.T) {
	for _, trustAnchors := range []bool{true, false} {
		spec, err := chromium155Spec(trustAnchors)
		require.NoError(t, err)
		places := len(spec.Extensions) - 3
		const perPlace = 2000
		draws := places * perPlace
		counts := make(map[string][]int)
		for range draws {
			spec, err := chromium155Spec(trustAnchors)
			require.NoError(t, err)
			extensions := spec.Extensions
			require.Len(t, extensions, places+3)
			require.IsType(t, &utls.UtlsGREASEExtension{}, extensions[0])
			require.IsType(t, &utls.UtlsGREASEExtension{}, extensions[len(extensions)-2])
			require.IsType(t, &utls.UtlsPaddingExtension{}, extensions[len(extensions)-1])
			for place, extension := range extensions[1 : len(extensions)-2] {
				kind := fmt.Sprintf("%T", extension)
				if counts[kind] == nil {
					counts[kind] = make([]int, places)
				}
				counts[kind][place]++
			}
		}
		require.Len(t, counts, places, "an extension type twice: the counts would mix")
		p := 1 / float64(places)
		deviation := math.Sqrt(float64(draws) * p * (1 - p))
		for kind, byPlace := range counts {
			for place, count := range byPlace {
				require.InDelta(t, perPlace, count, 6*deviation, "trust_anchors %v: %s at place %d of %d", trustAnchors, kind, place+1, places)
			}
		}
	}
}

// What uTLS keeps in place stays in place: the GREASE extensions, the padding, pre_shared_key;
// the others move.
func TestShuffleChromiumExtensionsKeepsTheFixed(t *testing.T) {
	makeList := func() []utls.TLSExtension {
		return []utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.SNIExtension{},
			&utls.ALPNExtension{},
			&utls.SCTExtension{},
			&utls.UtlsGREASEExtension{},
			&utls.StatusRequestExtension{},
			&utls.UtlsPaddingExtension{},
			&utls.UtlsPreSharedKeyExtension{},
		}
	}
	original := makeList()
	moved := make(map[string]bool)
	for range 200 {
		extensions := makeList()
		require.NoError(t, shuffleChromiumExtensions(extensions))
		for _, fixed := range []int{0, 4, 6, 7} {
			require.IsType(t, original[fixed], extensions[fixed], "place %d", fixed)
		}
		for _, place := range []int{1, 2, 3, 5} {
			if fmt.Sprintf("%T", extensions[place]) != fmt.Sprintf("%T", original[place]) {
				moved[fmt.Sprintf("%T", original[place])] = true
			}
		}
	}
	require.Len(t, moved, 4, "every extension that may move moved at least once in 200 draws")
}

// A hello of 256 to 511 bytes is padded as BoringSSL pads it (RFC 7685): to 512 bytes, with zeros,
// the padding extension after the last GREASE one. Such a hello is edge159 without its
// X25519MLKEM768 key share with a short name. The hellos with the key share, and chrome without
// it (trust_anchors), are longer and have none.
func TestChromiumHelloPadding(t *testing.T) {
	const extensionPadding = 0x0015
	padded := 0
	for _, id := range []utls.ClientHelloID{helloChrome155, helloEdge159} {
		for nameLength := 1; nameLength <= 60; nameLength++ {
			serverName := strings.Repeat("a", nameLength) + ".test"
			for _, noMLKEM := range []bool{false, true} {
				// the GREASE ECH payload is drawn among four lengths
				for range 4 {
					uConn, err := newUClient(nil, &utls.Config{ServerName: serverName}, id, suitesOfFingerprint, noMLKEM)
					require.NoError(t, err)
					require.NoError(t, uConn.BuildHandshakeState())
					raw := uConn.HandshakeState.Hello.Raw
					_, extensions := parseHello(t, raw)
					paddingAt, lastGREASE := -1, -1
					for index, extension := range extensions {
						switch {
						case extension.kind == extensionPadding:
							paddingAt = index
						case isGREASE(extension.kind):
							lastGREASE = index
						}
					}
					unpadded := len(raw)
					if paddingAt >= 0 {
						unpadded -= 4 + len(extensions[paddingAt].data)
					}
					name := fmt.Sprintf("%s without X25519MLKEM768 %v, %d bytes unpadded", id.Client, noMLKEM, unpadded)
					if unpadded < 256 || unpadded > 511 {
						require.Equal(t, -1, paddingAt, name)
						require.True(t, noMLKEM || unpadded > 1200, name)
						continue
					}
					padded++
					require.Equal(t, len(extensions)-1, paddingAt, name)
					require.Equal(t, lastGREASE+1, paddingAt, name)
					require.Equal(t, max(512, unpadded+5), len(raw), name)
					require.Equal(t, make([]byte, len(extensions[paddingAt].data)), extensions[paddingAt].data, name)
				}
			}
		}
	}
	require.NotZero(t, padded, "no hello in the window")
}
