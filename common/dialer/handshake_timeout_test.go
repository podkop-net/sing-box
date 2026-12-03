package dialer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// A SOCKS server that accepts and answers nothing: the dial ends at the bound, with the error
// of the deadline, while the caller's context has no end.
func TestHandshakeTimeoutSilentProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	held := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held <- conn
		}
	}()
	defer func() {
		for {
			select {
			case conn := <-held:
				conn.Close()
			default:
				return
			}
		}
	}()
	client := socks.NewClient(N.SystemDialer, M.SocksaddrFromNet(listener.Addr()), socks.Version5, "", "")
	bounded := NewHandshakeTimeout(client, 200*time.Millisecond)
	start := time.Now()
	conn, err := bounded.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("handshake.test", 80))
	took := time.Since(start)
	if err == nil {
		conn.Close()
		t.Fatal("a dial through a proxy that answers nothing succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the error is not the deadline's: %v", err)
	}
	if took < 150*time.Millisecond || took > 2*time.Second {
		t.Fatalf("the dial ended after %v, the bound is 200 ms", took)
	}
}

// A proxy that answers: the connection outlives the bound of its dial. The server of the test
// speaks SOCKS5 without authentication, accepts any CONNECT, and writes "late" 400 ms after it.
func TestHandshakeTimeoutKeepsConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		greeting := make([]byte, 2)
		if _, err = io.ReadFull(conn, greeting); err != nil {
			return
		}
		if _, err = io.ReadFull(conn, make([]byte, greeting[1])); err != nil {
			return
		}
		conn.Write([]byte{5, 0})
		request := make([]byte, 4)
		if _, err = io.ReadFull(conn, request); err != nil {
			return
		}
		var rest int
		switch request[3] {
		case 1:
			rest = 4 + 2
		case 4:
			rest = 16 + 2
		case 3:
			length := make([]byte, 1)
			if _, err = io.ReadFull(conn, length); err != nil {
				return
			}
			rest = int(length[0]) + 2
		}
		if _, err = io.ReadFull(conn, make([]byte, rest)); err != nil {
			return
		}
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		time.Sleep(400 * time.Millisecond)
		conn.Write([]byte("late"))
		time.Sleep(time.Second)
	}()
	client := socks.NewClient(N.SystemDialer, M.SocksaddrFromNet(listener.Addr()), socks.Version5, "", "")
	bounded := NewHandshakeTimeout(client, 200*time.Millisecond)
	conn, err := bounded.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("handshake.test", 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 4)
	_, err = io.ReadFull(conn, buffer)
	if err != nil || string(buffer) != "late" {
		t.Fatalf("400 ms after a dial bounded at 200 ms the connection read %q, %v", buffer, err)
	}
}
