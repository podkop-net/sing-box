//go:build with_utls

package tls

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"testing"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

// Every failed verification is ErrRealityVerification, through what wraps it on the way up, and
// keeps its text and its cause.
func TestErrRealityVerification(t *testing.T) {
	cause := x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{"example.org"}}, Host: "example.com"}
	const (
		note  = ", possibly because of the uTLS fingerprint edge: REALITY servers since Xray-core v26.9.8 reject a Client Hello without an X25519MLKEM768 key share"
		wrong = "; or because of a wrong public_key, short_id or server_name"
	)
	for _, testCase := range []struct {
		name   string
		config RealityClientConfig
		cause  error
		text   string
	}{
		{"bare", RealityClientConfig{}, nil, "reality verification failed"},
		{"with a cause", RealityClientConfig{}, io.EOF, "reality verification failed: EOF"},
		{"a fingerprint without the key share", RealityClientConfig{hello: realityHello{name: "edge", classic: true}}, nil,
			"reality verification failed" + note + ", use chrome, firefox, safari, random or randomized" + wrong},
		{"one the fallback goes on from", RealityClientConfig{hello: realityHello{name: "edge", classic: true, followed: true}}, cause,
			"reality verification failed" + note + wrong + ": " + cause.Error()},
		{"one with the key share", RealityClientConfig{hello: realityHello{name: "chrome"}}, nil,
			"reality verification failed, possibly because of the uTLS fingerprint chrome: REALITY servers up to Xray-core v25.4.30 reject a Client Hello with an X25519MLKEM768 key share when their target takes it" + wrong},
		{"ChaCha20-Poly1305 first", RealityClientConfig{hello: realityHello{name: "edge", classic: true, chachaFirst: true, followed: true}}, nil,
			"reality verification failed" + note + "; those of Xray-core v1.8.3 to v25.4.30 and sing-box v1.12.0 to v1.12.9 reject ChaCha20-Poly1305 first unless the session ID is sealed with it" + wrong},
		{"the session ID sealed with it", RealityClientConfig{hello: realityHello{name: "edge", classic: true, chachaFirst: true, chachaSeal: true, followed: true}}, nil,
			"reality verification failed" + note + "; all but Xray-core v1.8.3 to v25.4.30 and sing-box v1.12.0 to v1.12.9 reject a session ID sealed with ChaCha20-Poly1305" + wrong},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := testCase.config.verificationFailed(testCase.cause)
			require.EqualError(t, err, testCase.text)
			wrapped := E.Cause(err, "create client transport")
			require.ErrorIs(t, wrapped, ErrRealityVerification)
			require.True(t, realityVerificationError(wrapped))
			if testCase.cause != nil {
				require.ErrorIs(t, wrapped, testCase.cause)
			}
			var stranger *realityStrangerError
			require.Equal(t, testCase.config.hello.classic, errors.As(wrapped, &stranger))
		})
	}
	// the certificate of the target, refused by this host's roots, is a failed verification for the
	// block detector, but no word of REALITY
	require.True(t, realityVerificationError(cause))
	require.NotErrorIs(t, cause, ErrRealityVerification)
	for _, err := range []error{context.DeadlineExceeded, io.EOF, E.New("reality verification failed")} {
		require.False(t, realityVerificationError(err), err)
	}
}
