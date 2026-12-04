//go:build with_utls

package tls

import (
	"runtime"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"

	utls "github.com/metacubex/utls"
	"github.com/metacubex/utls/dicttls"
	"golang.org/x/sys/cpu"
)

// The values of utls.cipher_order: how a fingerprint of the Chrome family orders its
// cipher suites.
const (
	// the empty value too: by the CPU, as the browser; with REALITY only while the
	// fingerprint fallback is on (see chachaFirstOf)
	cipherOrderAuto        = "auto"
	cipherOrderAESFirst    = "aes_first"
	cipherOrderChaChaFirst = "chacha20_first"
)

// hasAESGCMHardware tells a CPU on which AES-GCM is fast, as crypto/tls and uTLS tell it
// (cipher_suites.go, hasAESGCMHardwareSupport): the AEAD of the connection is uTLS's, so
// its speed is what the order of the suites has to follow. golang.org/x/sys/cpu does not
// read the features of an Apple CPU, which has them all.
var hasAESGCMHardware = cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 ||
	cpu.ARM64.HasAES && cpu.ARM64.HasPMULL ||
	runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" ||
	cpu.S390X.HasAES && cpu.S390X.HasAESCBC && cpu.S390X.HasAESCTR && (cpu.S390X.HasGHASH || cpu.S390X.HasAESGCM) ||
	runtime.GOARCH == "ppc64" || runtime.GOARCH == "ppc64le"

// chachaFirstOf reads utls.cipher_order: whether a fingerprint of the Chrome family is the
// one the browser sends on a CPU without AES hardware, for a TLS connection and for a
// REALITY one. fallback: the fingerprint fallback follows the dial, which then sends the
// hellos of its candidates (newUTLSFallback); a dial it does not follow, through a detour to
// a proxy outbound say, has nothing to go on to although the fallback is on.
//
// By the CPU (auto) it is so for TLS, and for REALITY when the fallback follows the dial.
// With REALITY the cipher is the one the target site takes of the hello, and the REALITY
// server has to go on with it: the servers of Xray-core 25.4.30 and older refuse the connection
// when the target took ChaCha20-Poly1305 ("processed invalid connection"; the gate of
// podkop-engine: chrome and edge with ChaCha20 first failed against 24.11.21 and 25.4.30
// with a target that goes by the order of the client, and passed against 25.5.16 and
// later). The fallback goes on to the hello such a server takes, the configured fingerprint
// AES-GCM first (newUTLSFallback); without the fallback a refused hello stays refused, and a
// hello that fails against servers that work today is no default. chacha20_first asks for it
// outright.
//
// What it gives: on an MT7621 (MIPS, no AES instructions) a REALITY download without flow
// came to 2.85 MB/s with ChaCha20-Poly1305 against 1.84 with AES-128-GCM, and the engine
// spent 469 s of CPU per GB against 714 (T7, 2026-12-19; XHTTP: 2.73 against 1.88 MB/s).
func chachaFirstOf(order string, fallback bool) (forTLS bool, forReality bool, err error) {
	switch order {
	case "", cipherOrderAuto:
		return !hasAESGCMHardware, !hasAESGCMHardware && fallback, nil
	case cipherOrderAESFirst:
		return false, false, nil
	case cipherOrderChaChaFirst:
		return true, true, nil
	default:
		return false, false, E.New("unknown uTLS cipher order: ", order)
	}
}

// ofChromeFamily tells the fingerprints BoringSSL makes the hello of in a browser that
// runs on phones and routers as well as on desktops: Chrome and Edge. Firefox and Safari
// keep one order on every CPU; the other Chromium fingerprints of uTLS are desktop
// browsers of their time and stay as uTLS has them.
func ofChromeFamily(id utls.ClientHelloID) bool {
	return id.Client == utls.HelloChrome_Auto.Client || id.Client == utls.HelloEdge_Auto.Client
}

var (
	tls13AESSuites    = []uint16{utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384}
	tls13ChaChaSuites = []uint16{utls.TLS_CHACHA20_POLY1305_SHA256}
	ecdheAESSuites    = []uint16{
		utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	ecdheChaChaSuites = []uint16{utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305}
)

// orderWithoutAESHardware makes of the Client Hello of a Chrome-family fingerprint the one
// the browser sends on a CPU without AES hardware (a phone or a router without the AES
// instructions). uTLS has the hello of a desktop, where AES-GCM comes first; a server takes
// the first suite of the client it supports, and AES-GCM in software costs such a CPU about
// twice what ChaCha20-Poly1305 does.
//
// BoringSSL decides three things of a hello by EVP_has_aes_hardware, and all three go
// together here, or the hello would be one no browser sends:
//   - the TLS 1.3 suites (ssl_write_client_cipher_list): ChaCha20-Poly1305, AES-128-GCM,
//     AES-256-GCM in place of AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305;
//   - the ECDHE AEAD suites of TLS 1.2 (ssl_create_cipher_list): the two ChaCha20-Poly1305
//     before the four AES-GCM in place of after them;
//   - the AEAD of the GREASE ECH extension (setup_ech_grease): ChaCha20-Poly1305 in place
//     of AES-128-GCM.
//
// The suites stay the same set at the same places of the list, so the length of the hello
// and every other extension are untouched.
func orderWithoutAESHardware(spec *utls.ClientHelloSpec) {
	chachaBefore(spec.CipherSuites, tls13ChaChaSuites, tls13AESSuites)
	chachaBefore(spec.CipherSuites, ecdheChaChaSuites, ecdheAESSuites)
	for _, extension := range spec.Extensions {
		if grease, isGrease := extension.(*utls.GREASEEncryptedClientHelloExtension); isGrease {
			grease.CandidateCipherSuites = []utls.HPKESymmetricCipherSuite{{
				KdfId:  dicttls.HKDF_SHA256,
				AeadId: dicttls.AEAD_CHACHA20_POLY1305,
			}}
		}
	}
}

// chachaBefore rewrites, in place, the places of suites that hold a suite of chacha or of
// aes: the ChaCha20 suites of the list come to the first of those places, its AES suites
// to the rest, each kind in the order it had.
func chachaBefore(suites []uint16, chacha []uint16, aes []uint16) {
	var (
		places  []int
		ordered []uint16
	)
	for i, suite := range suites {
		if slices.Contains(chacha, suite) || slices.Contains(aes, suite) {
			places = append(places, i)
		}
	}
	for _, kind := range [][]uint16{chacha, aes} {
		for _, i := range places {
			if slices.Contains(kind, suites[i]) {
				ordered = append(ordered, suites[i])
			}
		}
	}
	for n, i := range places {
		suites[i] = ordered[n]
	}
}
