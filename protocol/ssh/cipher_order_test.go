package ssh

import (
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestCipherOrder(t *testing.T) {
	require.Equal(t, ssh.CipherAES128GCM, ssh.SupportedAlgorithms().Ciphers[0], "the order of x/crypto has changed")
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	for _, test := range []struct {
		name     string
		hardware bool
		client   []string
		server   []string
		cipher   string
	}{
		{"with AES", true, nil, nil, ssh.CipherAES128GCM},
		{"without AES", false, nil, nil, ssh.CipherChaCha20Poly1305},
		{"without AES, named by the options", false, []string{ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305}, nil, ssh.CipherAES256GCM},
		{"without AES, a server without ChaCha20", false, nil, []string{ssh.CipherAES256CTR, ssh.CipherAES128CTR}, ssh.CipherAES128CTR},
	} {
		t.Run(test.name, func(t *testing.T) {
			hasAESGCMHardware = test.hardware
			synctest.Test(t, func(t *testing.T) {
				server := newTestServer(t)
				defer server.end()
				server.config.Ciphers = test.server
				outbound, _ := newTestOutbound(server)
				outbound.cipher = test.client
				conn, err := open(outbound, "echo.test", patient)
				require.NoError(t, err)
				require.True(t, echoes(conn))
				require.Equal(t, test.cipher, *server.cipher.Load())
			})
		})
	}
	hasAESGCMHardware = false
	require.ElementsMatch(t, ssh.SupportedAlgorithms().Ciphers, defaultCiphers())
}
