//go:build with_utls

package tls

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"slices"

	utls "github.com/metacubex/utls"
	"github.com/metacubex/utls/dicttls"
)

// Hellos missing from metacubex/utls, whose Firefox 120 and Safari 16.0 carry no
// X25519MLKEM768 key share, which REALITY servers since Xray-core v26.9.8 require. Safari
// 26.3 is ported from refraction-networking/utls@aa6edf4 (HelloSafari_26_3), the hello
// Xray-core sends for "safari". Firefox 162 is the hello Firefox 162.0.1 sent on Linux
// (recorded 2026-12-17, testdata/hello-firefox162.hex); up to podkop-engine r33 firefox was
// the Firefox 148 of uTLS (HelloFirefox_148), which Xray-core sends for "firefox".
var (
	helloFirefox162 = utls.ClientHelloID{Client: "Firefox", Version: "162"}
	helloSafari26_3 = utls.ClientHelloID{Client: "Safari", Version: "26.3"}
)

// newUClient makes the uTLS connection of a fingerprint. chachaFirst: a fingerprint of the
// Chrome family is the one of a CPU without AES hardware (utls.cipher_order). noMLKEM: the
// hello goes without the X25519MLKEM768 group and key share (a candidate of the fingerprint
// fallback); they leave the specification before its keys are made, so no ML-KEM-768 key
// and no X25519 key of the hybrid share are generated to be thrown away. A fingerprint
// without a specification keeps them here: its callers drop them after the first build
// (dropMLKEM), as before.
func newUClient(conn net.Conn, config *utls.Config, id utls.ClientHelloID, chachaFirst bool, noMLKEM bool) (*utls.UConn, error) {
	var spec *utls.ClientHelloSpec
	switch {
	case id == helloChrome155, id == helloEdge159:
		var err error
		spec, err = chromium155Spec(id == helloChrome155)
		if err != nil {
			return nil, err
		}
		// as uTLS has it for a Chrome hello made by ID (the default below)
		config.PreferSkipResumptionOnNilExtension = true
		if chachaFirst {
			orderWithoutAESHardware(spec)
		}
	case id == helloFirefox162:
		spec = firefox162Spec()
	case id == helloSafari26_3:
		spec = safari26_3Spec()
	case id.Client == utls.HelloRandomizedALPN.Client:
		var err error
		spec, err = randomizedSpec(id, config.NextProtos)
		if err != nil {
			return nil, err
		}
	default:
		// By its specification, not by its ID. uTLS keeps the specification of a hello made
		// by ID for the life of the connection, and with it the extension objects that
		// releaseHandshakeState drops, the key shares among them; a custom specification
		// it does not keep. The hello is the same: uTLS makes it from this very
		// specification (TestNewUClientHelloUnchanged).
		parrot, err := utls.UTLSIdToSpec(id)
		if err != nil {
			return utls.UClient(conn, config, id), nil
		}
		// as uTLS has it for a hello made by ID (the configuration is the caller's copy)
		config.PreferSkipResumptionOnNilExtension = true
		spec = &parrot
		if chachaFirst && ofChromeFamily(id) {
			orderWithoutAESHardware(spec)
		}
	}
	if noMLKEM {
		dropMLKEMFromSpec(spec)
	}
	uConn := utls.UClient(conn, config, utls.HelloCustom)
	err := uConn.ApplyPreset(spec)
	if err != nil {
		return nil, err
	}
	err = fillGREASEECHKey(uConn.Extensions, id.Client == helloFirefox162.Client)
	if err != nil {
		return nil, err
	}
	return uConn, nil
}

// fillGREASEECHKey gives the GREASE ECH extension of a hello (the Chrome family, Firefox)
// its encapsulated key before uTLS fills the extension in. Left empty, uTLS takes the key
// from a whole HPKE sender setup against a fixed dummy public key: a key pair, a key exchange
// and the key schedule, of which only the sender's public key reaches the wire (measured on
// a Filogic 820, 2026-12-16: 1.2 ms of the 15.3 ms the engine spends on a REALITY
// connection). The encapsulated key of DHKEM(X25519) is that public key, so a fresh key
// pair gives the same field: a point of the curve, new on every connection, as BoringSSL
// makes it for its own GREASE. It is made after ApplyPreset, so what the preset draws (the
// key shares, the random, the session ID, the order of Chrome's extensions) is drawn as
// before.
//
// Firefox fills the field with random bytes (random: the hello of Firefox). An X25519 key is
// a number below 2^255 written from the low byte: the top bit of its last byte is never set.
// In the hellos recorded on 2026-12-17 that bit was set in 11 of 20 of Firefox 162.0.1 and
// 148.0, in none of 37 of the Firefox hellos of uTLS (podkop-engine r33, Xray-core 26.11.9),
// in none of 35 of Chrome 159 and Edge 159. Random bytes also spare the scalar
// multiplication of a key pair (about 0.6 ms on a Filogic 820).
func fillGREASEECHKey(extensions []utls.TLSExtension, random bool) error {
	for _, extension := range extensions {
		grease, isGREASE := extension.(*utls.GREASEEncryptedClientHelloExtension)
		if !isGREASE || len(grease.EncapsulatedKey) > 0 {
			continue
		}
		if random {
			grease.EncapsulatedKey = make([]byte, 32)
			_, err := rand.Read(grease.EncapsulatedKey)
			if err != nil {
				return err
			}
			continue
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		grease.EncapsulatedKey = key.PublicKey().Bytes()
	}
	return nil
}

// dropMLKEMFromSpec is dropMLKEM for a specification whose keys are not made yet. An X25519
// key share marked to reuse the hybrid's X25519 key (Firefox) gets a key of its own.
func dropMLKEMFromSpec(spec *utls.ClientHelloSpec) {
	for _, extension := range spec.Extensions {
		switch ext := extension.(type) {
		case *utls.SupportedCurvesExtension:
			ext.Curves = slices.DeleteFunc(ext.Curves, func(curveID utls.CurveID) bool {
				return curveID == utls.X25519MLKEM768
			})
		case *utls.KeyShareExtension:
			var hybrid bool
			ext.KeyShares = slices.DeleteFunc(ext.KeyShares, func(share utls.KeyShare) bool {
				if share.Group == utls.X25519MLKEM768 {
					hybrid = true
					return true
				}
				return false
			})
			if !hybrid {
				continue
			}
			for i := range ext.KeyShares {
				// the reuse mark of uTLS is one byte of data (ReuseHybridAndClassicalKeyShares)
				if ext.KeyShares[i].Group == utls.X25519 && len(ext.KeyShares[i].Data) == 1 {
					ext.KeyShares[i].Data = nil
				}
			}
		}
	}
}

// randomizedSpec is the "randomized" Client Hello of this process, as uTLS builds it from
// the seed, with the X25519MLKEM768 key share sent exactly when the group is offered (as
// proposed in refraction-networking/utls#415). uTLS draws the two independently: a group
// offered without its key share makes servers preferring it (Cloudflare, Google) send a
// HelloRetryRequest that uTLS cannot answer for X25519MLKEM768 ("CurvePreferences includes
// unsupported curve"), a key share without the group is refused as an illegal parameter
// (GitHub, Apple, Microsoft); REALITY passes either reply on from its target.
func randomizedSpec(id utls.ClientHelloID, nextProtos []string) (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, err
	}
	var offered bool
	for _, extension := range spec.Extensions {
		if curves, isCurves := extension.(*utls.SupportedCurvesExtension); isCurves {
			offered = slices.Contains(curves.Curves, utls.X25519MLKEM768)
		}
	}
	for _, extension := range spec.Extensions {
		switch ext := extension.(type) {
		case *utls.KeyShareExtension:
			ext.KeyShares = slices.DeleteFunc(ext.KeyShares, func(share utls.KeyShare) bool {
				return share.Group == utls.X25519MLKEM768
			})
			if offered {
				ext.KeyShares = append([]utls.KeyShare{{Group: utls.X25519MLKEM768}}, ext.KeyShares...)
			}
		case *utls.ALPNExtension:
			// UTLSIdToSpec does not know the configured protocols and offers h2 and http/1.1
			// (kept when none are configured, as for the fixed fingerprints)
			if len(nextProtos) > 0 {
				ext.AlpnProtocols = slices.Clone(nextProtos)
			}
		}
	}
	return &spec, nil
}

// firefox162Spec is the hello of Firefox 162. The X25519 key share reuses the X25519 key of
// X25519MLKEM768, as Firefox does: uTLS makes one key for both from the mark of
// ReuseHybridAndClassicalKeyShares. Against the Firefox 148 of uTLS: the two ECDHE-ECDSA
// suites with CBC and the ffdhe groups are gone, session_ticket and psk_key_exchange_modes
// are there (that hello has neither, unlike Firefox 148 itself).
func firefox162Spec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0x0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519MLKEM768,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
				utls.CurveP521,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0x0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.ECDSAWithP521AndSHA512,
				utls.ECDSAWithSHA1,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: append(
				utls.ReuseHybridAndClassicalKeyShares(
					utls.KeyShare{Group: utls.X25519MLKEM768},
					utls.KeyShare{Group: utls.X25519},
				),
				utls.KeyShare{Group: utls.CurveP256},
			)},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.ECDSAWithP521AndSHA512,
				utls.PSSWithSHA256,
				utls.PSSWithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA256,
				utls.PKCS1WithSHA384,
				utls.PKCS1WithSHA512,
				utls.ECDSAWithSHA1,
				utls.PKCS1WithSHA1,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.FakeRecordSizeLimitExtension{Limit: 0x4001},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionZlib,
				utls.CertCompressionBrotli,
				utls.CertCompressionZstd,
			}},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
				},
				CandidatePayloadLens: []uint16{224}, // +16: 240, as recorded with a name of 15 bytes
			},
		},
	}
}

func safari26_3Spec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.FAKE_TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
			utls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
		CompressionMethods: []uint8{0x0},
		Extensions: []utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.GREASE_PLACEHOLDER,
				utls.X25519MLKEM768,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
				utls.CurveP521,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0x0}},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.GREASE_PLACEHOLDER, Data: []byte{0}},
				{Group: utls.X25519MLKEM768},
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.GREASE_PLACEHOLDER,
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionZlib,
			}},
			&utls.UtlsGREASEExtension{},
		},
	}
}
