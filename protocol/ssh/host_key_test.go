package ssh

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// typedKey is a public key of which only the type counts.
type typedKey struct {
	ssh.PublicKey
	keyType string
}

func (k typedKey) Type() string { return k.keyType }

// sentConn keeps what the client writes.
type sentConn struct {
	net.Conn
	sent bytes.Buffer
}

func (c *sentConn) Write(p []byte) (int, error) {
	c.sent.Write(p)
	return c.Conn.Write(p)
}

type sentDialer struct {
	*testServer
	conn *sentConn
}

func (d *sentDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.testServer.DialContext(ctx, network, destination)
	d.conn = &sentConn{Conn: conn}
	return d.conn, err
}

// The order of hostKeyTypes is the one x/crypto asks for by default, read from its first packet: the
// second list of SSH_MSG_KEXINIT (RFC 4253, section 7.1).
func TestHostKeyOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		dialer := &sentDialer{testServer: server}
		outbound.dialer = dialer
		_, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		_, packet, found := bytes.Cut(dialer.conn.sent.Bytes(), []byte("\n"))
		require.True(t, found)
		require.EqualValues(t, 20, packet[5])
		lists := packet[5+1+16:]
		lists = lists[4+binary.BigEndian.Uint32(lists):]
		byDefault := strings.Split(string(lists[4:4+binary.BigEndian.Uint32(lists)]), ",")

		var keys []ssh.PublicKey
		for _, keyType := range hostKeyTypes {
			keys = append(keys, typedKey{keyType: keyType})
		}
		slices.Reverse(keys)
		require.Equal(t, byDefault, hostKeyAlgorithms(keys))
	})
}
