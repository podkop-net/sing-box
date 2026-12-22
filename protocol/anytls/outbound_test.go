package anytls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The frames of the AnyTLS protocol, version 2.
const (
	frameWaste         = 0
	frameSYN           = 1
	framePSH           = 2
	frameFIN           = 3
	frameSettings      = 4
	frameUpdatePadding = 6
	frameSYNACK        = 7
	frameServerSetting = 10
)

// testServer is an AnyTLS server that proxies, and that may send the client any padding scheme.
type testServer struct {
	net.Listener
	// answers the settings of a session, before the server's own
	scheme []byte
	// sent when the first stream of a session was answered
	lateScheme []byte

	sessions atomic.Int32
	open     atomic.Int32
	waste    atomic.Int64
	unknown  atomic.Int32
}

type testSession struct {
	*testServer
	net.Conn
	access sync.Mutex
}

func newTestServer(t *testing.T, server *testServer) *testServer {
	t.Helper()
	certificate, err := boxTLS.GenerateKeyPair(nil, nil, time.Now, "localhost")
	require.NoError(t, err)
	server.Listener, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*certificate}})
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		server.Close()
	})
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				<-done
				conn.Close()
			}()
			go func() {
				server.sessions.Add(1)
				server.open.Add(1)
				(&testSession{testServer: server, Conn: conn}).serve()
				conn.Close()
				server.open.Add(-1)
			}()
		}
	}()
	return server
}

func (s *testSession) send(command byte, streamID uint32, data []byte) {
	frame := make([]byte, 7, 7+len(data))
	frame[0] = command
	binary.BigEndian.PutUint32(frame[1:], streamID)
	binary.BigEndian.PutUint16(frame[5:], uint16(len(data)))
	s.access.Lock()
	defer s.access.Unlock()
	s.Conn.Write(append(frame, data...))
}

func (s *testSession) serve() {
	head := make([]byte, 34)
	_, err := io.ReadFull(s.Conn, head)
	if err != nil {
		return
	}
	_, err = io.CopyN(io.Discard, s.Conn, int64(binary.BigEndian.Uint16(head[32:])))
	if err != nil {
		return
	}
	streams := make(map[uint32]net.Conn)
	defer func() {
		for _, target := range streams {
			target.Close()
		}
	}()
	late := s.lateScheme
	for {
		var header [7]byte
		_, err = io.ReadFull(s.Conn, header[:])
		if err != nil {
			return
		}
		streamID := binary.BigEndian.Uint32(header[1:])
		data := make([]byte, binary.BigEndian.Uint16(header[5:]))
		_, err = io.ReadFull(s.Conn, data)
		if err != nil {
			return
		}
		switch header[0] {
		case frameWaste:
			s.waste.Add(int64(len(data)))
		case frameSettings:
			if s.scheme != nil {
				s.send(frameUpdatePadding, 0, s.scheme)
			}
			s.send(frameServerSetting, 0, []byte("v=2"))
		case frameSYN:
		case framePSH:
			target := streams[streamID]
			if target != nil {
				target.Write(data)
				continue
			}
			destination, err := M.SocksaddrSerializer.ReadAddrPort(bytes.NewReader(data))
			if err != nil {
				s.unknown.Add(1)
				continue
			}
			target, err = net.Dial("tcp", destination.String())
			if err != nil {
				s.send(frameSYNACK, streamID, []byte(err.Error()))
				continue
			}
			streams[streamID] = target
			s.send(frameSYNACK, streamID, nil)
			scheme := late
			late = nil
			go func() {
				buffer := make([]byte, 16384)
				for {
					n, readErr := target.Read(buffer)
					if n > 0 {
						s.send(framePSH, streamID, buffer[:n])
						if scheme != nil {
							s.send(frameUpdatePadding, 0, scheme)
							scheme = nil
						}
					}
					if readErr != nil {
						s.send(frameFIN, streamID, nil)
						return
					}
				}
			}()
		case frameFIN:
			target := streams[streamID]
			if target != nil {
				target.Close()
				delete(streams, streamID)
			}
		default:
			s.unknown.Add(1)
		}
	}
}

func newTestOutbound(t *testing.T, server *testServer) adapter.Outbound {
	t.Helper()
	address := M.SocksaddrFromNet(server.Addr())
	outbound, err := anytls.NewOutbound(context.Background(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls", option.AnyTLSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
		Password: "password",
	})
	require.NoError(t, err)
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	require.NoError(t, scope.Start("anytls", outbound.(adapter.Lifecycle), adapter.StartStateInitialize))
	t.Cleanup(func() { scope.Close() })
	return outbound
}

// request asks the web server through the outbound, on a connection of its own.
func request(t *testing.T, outbound adapter.Outbound, link string) error {
	t.Helper()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return outbound.DialContext(ctx, network, M.ParseSocksaddr(address))
			},
		},
	}
	response, err := client.Get(link)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	require.Equal(t, "ok", string(content))
	return nil
}

func newWebServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// lines is a scheme that says the same of the packets 1 to 7.
func lines(sizes string) string {
	var scheme strings.Builder
	scheme.WriteString("stop=8")
	for packet := 1; packet < 8; packet++ {
		fmt.Fprintf(&scheme, "\n%d=%s", packet, sizes)
	}
	return scheme.String()
}

// The padding scheme is the server's to choose, and the client writes with it from the next
// packet on. No scheme may end the process, take its memory or keep the requests of the same
// server from being answered, whether it answers the settings of the first session or comes
// while a session carries traffic. The process of sing-anytls 0.0.11 ended with the first of
// them ("makeslice: len out of range").
func TestPaddingSchemeOfTheServer(t *testing.T) {
	const largest = "9223372036854775807"
	for name, scheme := range map[string]string{
		"largest int64":       lines(largest + "-" + largest),
		"range of int64":      lines("9000000000000000000-" + largest),
		"400 MB":              lines("400000000-400000001"),
		"over int32":          lines("2147483648-2147483648"),
		"over uint32":         lines("4294967296-4294967297"),
		"-1 in 32 bits":       lines("4294967295-4294967295"),
		"over a frame":        lines("65536-65536"),
		"over 1 MiB":          lines("1048577-1048577"),
		"1 MiB in all":        "stop=8\n1=262144-262144\n3=262144-262144\n5=262144-262144",
		"zero":                lines("0-0"),
		"negative":            lines("-500--100") + "\n1=-5",
		"reversed":            lines("500-100"),
		"no numbers":          lines("a-b,-,c,,"),
		"thousands of 1":      "stop=2\n1=" + strings.TrimSuffix(strings.Repeat("1-1,", 16000), ","),
		"thousands of checks": "stop=2\n1=" + strings.TrimSuffix(strings.Repeat("c,", 32000), ","),
		"stop -1":             "stop=-1\n1=100-400\n2=" + largest + "-" + largest,
		"stop over int64":     "stop=99999999999999999999\n1=100-400",
		"no stop":             "1=100-400",
		"line 0 over 1 MiB":   "stop=8\n0=" + largest + "-" + largest,
		"line 0 a check":      "stop=8\n0=c",
		"no lines":            "\x00\xff",
		"empty":               "",
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprint(name, ", late ", late), func(t *testing.T) {
				server := &testServer{scheme: []byte(scheme)}
				if late {
					server = &testServer{lateScheme: []byte(scheme)}
				}
				newTestServer(t, server)
				outbound := newTestOutbound(t, server)
				link := newWebServer(t)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				startAt := time.Now()
				for i := range 4 {
					require.NoError(t, request(t, outbound, link), "request %d", i)
				}
				require.Less(t, time.Since(startAt), 5*time.Second)
				runtime.ReadMemStats(&after)
				// the padding and what reads it here
				require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(64<<20), "bytes allocated")
				require.Zero(t, server.unknown.Load(), "frames the server does not know")
			})
		}
	}
}

// A scheme of 500 records of 1 MiB for each packet: the session that would send them ends at
// the limit, the request that waits for it fails at once, and nothing of the session stays.
func TestPaddingLimit(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprint("late ", late), func(t *testing.T) {
			scheme := []byte(lines(strings.TrimSuffix(strings.Repeat("1048576-1048576,", 500), ",")))
			server := &testServer{scheme: scheme}
			if late {
				server = &testServer{lateScheme: scheme}
			}
			newTestServer(t, server)
			outbound := newTestOutbound(t, server)
			link := newWebServer(t)
			startAt := time.Now()
			var failed int
			for range 5 {
				if request(t, outbound, link) != nil {
					failed++
				}
			}
			require.LessOrEqual(t, server.waste.Load(), int64(server.sessions.Load())<<20, "bytes of padding")
			require.NotZero(t, failed)
			require.Less(t, time.Since(startAt), 5*time.Second)
			require.Eventually(t, func() bool { return server.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond, "sessions left")
		})
	}
}

// Data of more than 65535 bytes in one write, as a burst of UDP packets over TCP makes it,
// arrives whole, and the session can be used after it. sing-anytls 0.0.11 wrote the length
// modulo 65536, and the server lost its place in the stream.
func TestLargeWrite(t *testing.T) {
	server := newTestServer(t, &testServer{})
	outbound := newTestOutbound(t, server)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn)
	}()
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	for _, size := range []int{65535, 65536, 64 * 1210, 3*65535 + 1} {
		sent := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7}, size/7+1)[:size]
		n, err := conn.Write(sent)
		require.NoError(t, err)
		require.Equal(t, size, n)
		received := make([]byte, size)
		_, err = io.ReadFull(conn, received)
		require.NoError(t, err, "%d bytes in one write", size)
		require.True(t, bytes.Equal(sent, received), "%d bytes in one write", size)
	}
	require.Zero(t, server.unknown.Load())
}

// A close does not wait for an upload the server takes nothing of any more: the write that is
// stuck in the connection of the session ends with it. sing-anytls 0.0.11 did so after 10 s; its
// successor waits for the write lock until TCP gives the connection up.
func TestCloseDuringAStuckWrite(t *testing.T) {
	server := newTestServer(t, &testServer{})
	outbound := newTestOutbound(t, server)
	// the target never reads, so neither does the server
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	var written atomic.Int64
	writeEnded := make(chan error, 1)
	go func() {
		for {
			n, writeErr := conn.Write(make([]byte, 32768))
			written.Add(int64(n))
			if writeErr != nil {
				writeEnded <- writeErr
				return
			}
		}
	}()
	for before := int64(-1); before != written.Load(); time.Sleep(time.Second) {
		before = written.Load()
	}
	require.NotZero(t, written.Load())

	startAt := time.Now()
	closed := make(chan struct{})
	go func() {
		conn.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Log("closed after ", time.Since(startAt).Round(time.Millisecond))
	case <-time.After(15 * time.Second):
		t.Fatal("the close waits for the stuck write")
	}
	select {
	case err = <-writeEnded:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the write is still stuck")
	}
}

// What the outbound returns is passed over by a copy, tells that its request is not written yet,
// and has the address of the connection to the server.
func TestStreamIsReplaceable(t *testing.T) {
	server := newTestServer(t, &testServer{})
	outbound := newTestOutbound(t, server)
	target := M.ParseSocksaddr(strings.TrimPrefix(newWebServer(t), "http://"))
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, target)
	require.NoError(t, err)
	defer conn.Close()
	require.IsType(t, (*net.TCPAddr)(nil), conn.LocalAddr())
	require.Equal(t, server.Addr().String(), conn.RemoteAddr().String())
	require.True(t, N.NeedHandshakeForWrite(conn))
	writer := N.UnwrapWriter(conn)
	require.NotEqual(t, any(conn), any(writer))
	require.Implements(t, (*N.ExtendedWriter)(nil), writer)
	require.Implements(t, (*N.ReadWaiter)(nil), N.UnwrapReader(conn))
	_, err = conn.Write(nil)
	require.NoError(t, err)
	require.False(t, N.NeedHandshakeForWrite(conn))
}

// The sessions of the old uplink end with it: what is open is closed, and the next connection
// makes a session of its own.
func TestInterfaceUpdated(t *testing.T) {
	server := newTestServer(t, &testServer{})
	outbound := newTestOutbound(t, server)
	link := newWebServer(t)
	require.NoError(t, request(t, outbound, link))
	require.NoError(t, request(t, outbound, link))
	require.EqualValues(t, 1, server.sessions.Load(), "the second request takes the idle session")
	listener, isListener := outbound.(adapter.InterfaceUpdateListener)
	require.True(t, isListener)
	listener.InterfaceUpdated(context.Background())
	require.Eventually(t, func() bool { return server.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, request(t, outbound, link))
	require.EqualValues(t, 2, server.sessions.Load())
}

// A URL test of an outbound nothing refers to makes one session, not two: the one its first
// request opened is kept for the second, whose time counts, and closed after it.
func TestURLTestOfAnUnreferencedOutbound(t *testing.T) {
	server := newTestServer(t, &testServer{})
	outbound := newTestOutbound(t, server)
	link := newWebServer(t)
	keeper, isKeeper := outbound.(adapter.IdleConnectionKeeper)
	require.True(t, isKeeper)
	keeper.SetKeepIdleConnections(false)
	_, err := urltest.URLTest(context.Background(), link, outbound)
	require.NoError(t, err)
	require.EqualValues(t, 1, server.sessions.Load())
	require.Eventually(t, func() bool { return server.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond)

	keeper.SetKeepIdleConnections(true)
	for range 2 {
		_, err = urltest.URLTest(context.Background(), link, outbound)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, server.sessions.Load(), "a referenced one keeps its session")
	require.EqualValues(t, 1, server.open.Load())
}
