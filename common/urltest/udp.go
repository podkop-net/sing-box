package urltest

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// The UDP test (podkop-engine).
//
// The URL test runs over TCP: a member whose UDP does not get through (a Shadowsocks
// server behind a firewall that passes TCP only, a proxy with its UDP relay off, UDP to the
// server filtered on the way) passes it, and a packet connection through such a member is
// opened without an error, as nothing is sent when it is opened. UDPTest sends a DNS
// question over UDP through the member to public DNS servers, which every proxy that
// relays UDP reaches, and any DNS answer to it passes: what is tested is the way there
// and back, not the answer.

// ErrUDPNoAnswer is the failure of a UDP test whose questions went out and got no answer.
var ErrUDPNoAnswer = errors.New("no answer over UDP")

// UDPTest asks every one of servers a DNS question over UDP through detour, again each
// time every has passed, until one answers or ctx ends. It returns nil for an answer,
// ErrUDPNoAnswer (with how many questions went out) when none came, and the error of the
// packet connection when it could not be opened or written to.
func UDPTest(ctx context.Context, detour N.Dialer, servers []M.Socksaddr, every time.Duration) error {
	if len(servers) == 0 {
		return E.New("no server to ask")
	}
	ctx = ContextWithTest(ctx)
	conn, err := detour.ListenPacket(ctx, servers[0])
	if err != nil {
		return err
	}
	defer conn.Close()
	packetConn := bufio.NewPacketConn(conn)
	question := new(mDNS.Msg)
	question.SetQuestion(".", mDNS.TypeNS)
	question.Id = uint16(rand.Uint32())
	packed, err := question.Pack()
	if err != nil {
		return err
	}
	answered := make(chan struct{})
	go func() {
		// ended by the close of the connection
		for {
			buffer := buf.NewPacket()
			_, readErr := packetConn.ReadPacket(buffer)
			if readErr != nil {
				buffer.Release()
				return
			}
			var answer mDNS.Msg
			isAnswer := answer.Unpack(buffer.Bytes()) == nil && answer.Response && answer.Id == question.Id
			buffer.Release()
			if isAnswer {
				close(answered)
				return
			}
		}
	}()
	timer := time.NewTimer(every)
	defer timer.Stop()
	// a protocol writes its header in front of the packet and what it seals it with behind
	// it, in the buffer it is given: the room for both is the caller's to leave
	front, rear := N.CalculateFrontHeadroom(packetConn), N.CalculateRearHeadroom(packetConn)
	asked := 0
	for {
		for _, server := range servers {
			buffer := buf.NewSize(front + len(packed) + rear)
			buffer.Resize(front, 0)
			buffer.Write(packed)
			err = packetConn.WritePacket(buffer, server)
			if err != nil {
				buffer.Release()
				select {
				case <-answered:
					return nil
				default:
				}
				return err
			}
			asked++
		}
		timer.Reset(every)
		select {
		case <-answered:
			return nil
		case <-ctx.Done():
			return E.Extend(ErrUDPNoAnswer, asked, " questions")
		case <-timer.C:
		}
	}
}
