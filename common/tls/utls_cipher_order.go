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

// The values of utls.cipher_order: how a fingerprint that goes by the CPU orders its cipher
// suites.
const (
	// the empty value too: by the CPU, as the browser
	cipherOrderAuto        = "auto"
	cipherOrderAESFirst    = "aes_first"
	cipherOrderChaChaFirst = "chacha20_first"
)

// suiteOrder is the order of the cipher suites of a hello.
type suiteOrder byte

const (
	// the hello as the fingerprint has it: of a browser on a CPU with AES hardware, AES-GCM
	// first; of randomized, what the process drew
	suitesOfFingerprint suiteOrder = iota
	// ChaCha20-Poly1305 first: the hello of the browser on a CPU without AES hardware
	suitesChaChaFirst
	// AES-GCM first: of a browser the hello as the fingerprint has it, of randomized whatever
	// the process drew
	suitesAESFirst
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

// suiteOrdersOf reads utls.cipher_order: the order of the hellos of a client, and that of a
// REALITY hello nothing follows.
//
// By the CPU (auto) ChaCha20-Poly1305 comes first without AES hardware, with TLS and with
// REALITY alike, whatever the fingerprint of the configuration. What it gives: on an MT7621
// (MIPS, no AES instructions) a REALITY download without flow came to 2.85 MB/s with
// ChaCha20-Poly1305 against 1.84 with AES-128-GCM, and the engine spent 469 s of CPU per GB
// against 714 (T7, 2026-12-19; XHTTP: 2.73 against 1.88 MB/s).
//
// With REALITY no hello with ChaCha20-Poly1305 first is taken by every server: those of
// Xray-core v1.8.3 to v25.4.30 and of sing-box v1.12.0 to v1.12.9 want the session ID of such a
// hello sealed with ChaCha20-Poly1305, all the others with AES-GCM (realitySessionIDSeal). So the
// dialer goes on to the next hello when a server refuses one (utls_fallback.go). A client whose
// handshake is not made by the dialer of this package (kernel TLS, the credentials of the full
// gRPC) has nothing to go on to: its REALITY hello keeps AES-GCM first, which every server takes,
// unless chacha20_first asks for the other one outright.
func suiteOrdersOf(option string) (order suiteOrder, alone suiteOrder, err error) {
	switch option {
	case "", cipherOrderAuto:
		if hasAESGCMHardware {
			return suitesOfFingerprint, suitesOfFingerprint, nil
		}
		return suitesChaChaFirst, suitesAESFirst, nil
	case cipherOrderAESFirst:
		return suitesAESFirst, suitesAESFirst, nil
	case cipherOrderChaChaFirst:
		return suitesChaChaFirst, suitesChaChaFirst, nil
	default:
		return 0, 0, E.New("unknown uTLS cipher order: ", option)
	}
}

// ofChromeFamily tells the fingerprints BoringSSL makes the hello of in a browser that
// runs on phones and routers as well as on desktops: Chrome and Edge. The other Chromium
// fingerprints of uTLS are desktop browsers of their time and stay as uTLS has them.
func ofChromeFamily(id utls.ClientHelloID) bool {
	return id.Client == utls.HelloChrome_Auto.Client || id.Client == utls.HelloEdge_Auto.Client
}

// suitesByCPU tells the fingerprints that have a hello with ChaCha20-Poly1305 first: those of
// the browsers that send one on a CPU without AES hardware (Chrome, Edge, Firefox), and
// randomized, which is the hello of no browser. No Safari is known to send one, and the other
// fingerprints of uTLS are of one device.
func suitesByCPU(id utls.ClientHelloID) bool {
	return ofChromeFamily(id) || id.Client == helloFirefox162.Client || id.Client == utls.HelloRandomizedALPN.Client
}

// of returns the order as the fingerprint of an ID can have it: suitesOfFingerprint when it has
// one order alone, or has AES-GCM first already.
func (o suiteOrder) of(id utls.ClientHelloID) suiteOrder {
	if !suitesByCPU(id) || o == suitesAESFirst && id.Client != utls.HelloRandomizedALPN.Client {
		return suitesOfFingerprint
	}
	return o
}

// apply gives a specification of the fingerprint of an ID the order.
func (o suiteOrder) apply(spec *utls.ClientHelloSpec, id utls.ClientHelloID) {
	switch o = o.of(id); {
	case o == suitesOfFingerprint:
	case ofChromeFamily(id):
		orderWithoutAESHardware(spec)
	case id.Client == helloFirefox162.Client:
		orderFirefoxWithoutAESHardware(spec)
	default:
		orderRandomized(spec, o == suitesChaChaFirst)
	}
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
	suitesBefore(spec.CipherSuites, tls13ChaChaSuites, tls13AESSuites)
	suitesBefore(spec.CipherSuites, ecdheChaChaSuites, ecdheAESSuites)
	for _, extension := range spec.Extensions {
		if grease, isGrease := extension.(*utls.GREASEEncryptedClientHelloExtension); isGrease {
			grease.CandidateCipherSuites = []utls.HPKESymmetricCipherSuite{{
				KdfId:  dicttls.HKDF_SHA256,
				AeadId: dicttls.AEAD_CHACHA20_POLY1305,
			}}
		}
	}
}

// orderFirefoxWithoutAESHardware makes of the Client Hello of Firefox the one Firefox sends on a
// CPU without AES hardware: the first two TLS 1.3 suites change places, ChaCha20-Poly1305,
// AES-128-GCM, AES-256-GCM in place of AES-128-GCM, ChaCha20-Poly1305, AES-256-GCM
// (nsSSLIOLayerSetOptions of security/manager/ssl/nsNSSIOLayer.cpp, read in Firefox's main branch
// of December 2026: in a build for 32-bit ARM, by mozilla::supports_arm_aes). The suites of TLS
// 1.2 and the AEAD of the GREASE ECH extension (tls13_MaybeGreaseEch of NSS draws it) do not go by
// the CPU in Firefox, so they do not here: a server of TLS 1.2 alone that goes down the client's
// list still takes AES-GCM.
func orderFirefoxWithoutAESHardware(spec *utls.ClientHelloSpec) {
	suitesBefore(spec.CipherSuites, tls13ChaChaSuites, tls13AESSuites)
}

// orderRandomized puts ChaCha20-Poly1305 or AES-GCM first in the randomized Client Hello. uTLS
// shuffles the three TLS 1.3 suites and then drops some of all the suites at random, never the
// first one: when the suites of the kind are gone, the first of them comes back at the head of
// the list, as in a hello of another draw.
func orderRandomized(spec *utls.ClientHelloSpec, chachaFirst bool) {
	first, then := tls13AESSuites, tls13ChaChaSuites
	firstECDHE, thenECDHE := ecdheAESSuites, ecdheChaChaSuites
	if chachaFirst {
		first, then = then, first
		firstECDHE, thenECDHE = thenECDHE, firstECDHE
	}
	if !slices.ContainsFunc(spec.CipherSuites, func(suite uint16) bool { return slices.Contains(first, suite) }) {
		spec.CipherSuites = slices.Insert(spec.CipherSuites, 0, first[0])
	}
	suitesBefore(spec.CipherSuites, first, then)
	suitesBefore(spec.CipherSuites, firstECDHE, thenECDHE)
}

// suitesBefore rewrites, in place, the places of the list that hold a suite of first or of then:
// the suites of first come to the first of those places, those of then to the rest, each kind in
// the order it had.
func suitesBefore(suites []uint16, first []uint16, then []uint16) {
	var (
		places  []int
		ordered []uint16
	)
	for i, suite := range suites {
		if slices.Contains(first, suite) || slices.Contains(then, suite) {
			places = append(places, i)
		}
	}
	for _, kind := range [][]uint16{first, then} {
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
