//go:build with_utls

package tls

import (
	"crypto/rand"
	"encoding/binary"

	utls "github.com/metacubex/utls"
)

// The hello of Chrome 155 to 159 (chrome) and of Edge 159 (edge159), which metacubex/utls
// v1.9.0-alpha.1 does not have. Chrome 155 is refraction-networking/utls@6ebdceb2
// (HelloChrome_155); Chrome 159.0.8154.107 and Edge 159.0.4402.55 on Linux sent the same
// hello, Edge without trust_anchors (recorded 2026-12-17, testdata/hello-*.hex).
var (
	helloChrome155 = utls.ClientHelloID{Client: "Chrome", Version: "155"}
	helloEdge159   = utls.ClientHelloID{Client: "Edge", Version: "159"}
)

const (
	extensionTrustAnchors = 0xca34 // draft-ietf-tls-trust-anchor-ids

	signatureMLDSA44 utls.SignatureScheme = 0x0904
	signatureMLDSA65 utls.SignatureScheme = 0x0905
	signatureMLDSA87 utls.SignatureScheme = 0x0906
)

// boringGREASE is a GREASE value as BoringSSL draws one (ssl_get_grease_value): one of
// sixteen, new on every connection. uTLS of this module fills the GREASE of the cipher
// suites, the groups, the versions and the extensions from the seed of the connection, but
// knows none among the signature algorithms, where Chrome 155 sends one.
func boringGREASE() (uint16, error) {
	var seed [1]byte
	_, err := rand.Read(seed[:])
	if err != nil {
		return 0, err
	}
	value := uint16(seed[0]&0xf0) | 0x0a
	return value<<8 | value, nil
}

// trustAnchorsExtension is the trust_anchors extension of Chrome: the IDs of the roots the
// browser trusts, for a server with several certificate paths to pick the one that ends in
// one of them. It tells the server of roots; it does not change the roots the connection
// verifies with.
func trustAnchorsExtension(ids [][]byte) *utls.GenericExtension {
	var list []byte
	for _, id := range ids {
		list = append(list, byte(len(id)))
		list = append(list, id...)
	}
	data := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	return &utls.GenericExtension{Id: extensionTrustAnchors, Data: append(data, list...)}
}

// chrome155TrustAnchorIDs: the Chrome Root Store IDs of Chrome 155.0.8059.40, in the
// order Chrome sends them; Chrome 159.0.8154.107 sent the same 28.
func chrome155TrustAnchorIDs() [][]byte {
	return [][]byte{
		{0x82, 0xdf, 0x13, 0x02, 0x01},
		{0x82, 0xdf, 0x13, 0x02, 0x06},
		{0x82, 0xdf, 0x13, 0x02, 0x0d},
		{0x82, 0xdf, 0x13, 0x02, 0x0e},
		{0x82, 0xdf, 0x13, 0x02, 0x0f},
		{0x82, 0xdf, 0x13, 0x02, 0x12},
		{0x82, 0xdf, 0x13, 0x02, 0x13},
		{0x82, 0xdf, 0x13, 0x02, 0x14},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12},
		{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13},
		{0xd6, 0x79, 0x09, 0x01},
		{0xd6, 0x79, 0x09, 0x04},
		{0xd6, 0x79, 0x09, 0x05},
		{0xd6, 0x79, 0x09, 0x06},
		{0xd6, 0x79, 0x09, 0x07},
		{0xd6, 0x79, 0x09, 0x08},
		{0xd6, 0x79, 0x09, 0x0a},
		{0xd6, 0x79, 0x09, 0x0b},
		{0xd6, 0x79, 0x09, 0x0c},
		{0xd6, 0x79, 0x09, 0x0d},
		{0xd6, 0x79, 0x09, 0x0f},
	}
}

// chromium155Spec is the hello of Chrome 155 to 159 (trustAnchors) and of Edge 159, which
// is the same without the trust_anchors extension. Against Chrome 133: a GREASE value and
// the three ML-DSA schemes at the head of the signature algorithms, and trust_anchors.
// The ML-DSA schemes are offered as Chrome offers them; this module cannot verify such a
// signature, and a server that has only an ML-DSA certificate fails the handshake.
func chromium155Spec(trustAnchors bool) (*utls.ClientHelloSpec, error) {
	grease, err := boringGREASE()
	if err != nil {
		return nil, err
	}
	extensions := []utls.TLSExtension{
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
		}},
		&utls.SupportedPointsExtension{SupportedPoints: []uint8{0x0}},
		&utls.SessionTicketExtension{},
		&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
		&utls.StatusRequestExtension{},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
			utls.SignatureScheme(grease),
			signatureMLDSA44,
			signatureMLDSA65,
			signatureMLDSA87,
			utls.ECDSAWithP256AndSHA256,
			utls.PSSWithSHA256,
			utls.PKCS1WithSHA256,
			utls.ECDSAWithP384AndSHA384,
			utls.PSSWithSHA384,
			utls.PKCS1WithSHA384,
			utls.PSSWithSHA512,
			utls.PKCS1WithSHA512,
		}},
		&utls.SCTExtension{},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
			{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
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
			utls.CertCompressionBrotli,
		}},
		&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}},
	}
	if trustAnchors {
		extensions = append(extensions, trustAnchorsExtension(chrome155TrustAnchorIDs()))
	}
	extensions = append(extensions, utls.BoringGREASEECH(), &utls.UtlsGREASEExtension{})
	return &utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0x0},
		Extensions:         utls.ShuffleChromeTLSExtensions(extensions),
	}, nil
}
