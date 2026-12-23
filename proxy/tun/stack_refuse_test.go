package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

type connectionFunc func(net.Conn, net.Destination)

func (f connectionFunc) HandleConnection(conn net.Conn, dest net.Destination) { f(conn, dest) }

// newRefusingStack is a stack as Handler builds it, with RefuseIPv6 as asked
func newRefusingStack(t *testing.T, l *link, refuseIPv6 bool, handle func(net.Conn, net.Destination)) {
	t.Helper()
	s, err := NewStack(context.Background(), StackOptions{Tun: l, MTU: testMTU, RefuseIPv6: refuseIPv6}, connectionFunc(handle))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		l.Close()
	})
}

// refusal reads the ICMP message of a packet that the stack wrote, from from to to, with its checksums looked at
func refusal(t *testing.T, b []byte, from, to netip.Addr) []byte {
	t.Helper()
	packet, ok := parsePacket(b, 0)
	proto := byte(protoICMPv4)
	if from.Is6() {
		proto = protoICMPv6
	}
	if !ok || packet.proto != proto || packet.src != from || packet.dst != to || len(packet.payload) < 8 {
		t.Fatal("not a refusal from ", from, " to ", to, ": ", b)
	}
	m := packet.payload
	if from.Is4() {
		if checksum(sum(b[:ipv4HeaderSize], 0)) != 0 || checksum(sum(m, 0)) != 0 {
			t.Fatal("wrong checksum of the refusal")
		}
	} else if transportChecksum(b[:ipv6HeaderSize], protoICMPv6, m, nil) != 0 {
		t.Fatal("wrong checksum of the refusal")
	}
	return m
}

// IPv6 is refused at once when the instance asks for it, so that programs use IPv4 instead; IPv4 is taken
func TestIPv6RefusedAtOnceAndIPv4Taken(t *testing.T) {
	conns := make(chan accepted, 4)
	p, l := newPeer(t, "[fd49:6e64:6f6e::2]:40001", "[2001:db8::1]:443")
	newRefusingStack(t, l, true, accept(conns))
	p.send(p.seq, tcpSyn, nil, nil)
	if s := p.receive(); s.flags&tcpRst == 0 || s.ack != p.seq+1 {
		t.Fatal("IPv6 SYN answered with flags ", s.flags, ", ack ", s.ack, ", not a reset")
	}
	datagram := udpPacket(netip.MustParseAddrPort("[fd49:6e64:6f6e::2]:40002"), p.dst, []byte("QUIC to IPv6"))
	l.in <- datagram
	m := refusal(t, p.packet(), p.dst.Addr(), p.src.Addr())
	if m[0] != 1 || m[1] != 4 || !bytes.Equal(m[8:], datagram[:ipv6HeaderSize+udpHeaderSize]) {
		t.Fatal("IPv6 UDP answered with ", m[:2], " quoting ", m[8:])
	}
	select {
	case a := <-conns:
		t.Fatal("refused IPv6 handed over to ", a.dest)
	case <-time.After(50 * time.Millisecond):
	}

	p4, l4 := newPeer(t, "172.19.0.2:40003", "198.51.100.10:443")
	newRefusingStack(t, l4, true, accept(conns))
	p4.connect(nil)
	if a := take(t, conns); a.dest.NetAddr() != "198.51.100.10:443" {
		t.Fatal("IPv4 handed over to ", a.dest)
	}
}

// Without RefuseIPv6 nothing changes for IPv6: other users of the TUN inbound keep it
func TestIPv6TakenWithoutRefusal(t *testing.T) {
	conns := make(chan accepted, 1)
	p, l := newPeer(t, "[fd49:6e64:6f6e::2]:40004", "[2001:db8::1]:443")
	newRefusingStack(t, l, false, accept(conns))
	p.connect(nil)
	take(t, conns)
}

// An outbound that refuses UDP/443 (VLESS with Vision) makes the stack answer port unreachable, quoting only
// the IP and UDP headers of the datagram. Other ports and IPv6 are not answered that way
func TestRefusedUDP443QuotesOnlyHeaders(t *testing.T) {
	p, l := newPeer(t, "172.19.0.2:43001", "198.51.100.10:443")
	newRefusingStack(t, l, false, func(conn net.Conn, _ net.Destination) {
		conn.(interface{ RejectUDP() }).RejectUDP()
		conn.Close()
	})
	rejected := RejectedUDP443()
	datagram := udpPacket(p.src, p.dst, []byte("secret QUIC payload"))
	// a checksum of zero is none, which IPv4 allows
	l.in <- datagram
	m := refusal(t, p.packet(), p.dst.Addr(), p.src.Addr())
	if m[0] != 3 || m[1] != 3 || !bytes.Equal(m[8:], datagram[:ipv4HeaderSize+udpHeaderSize]) || bytes.Contains(m, []byte("secret")) {
		t.Fatal("UDP/443 answered with ", m[:2], " quoting ", m[8:])
	}
	for deadline := time.Now().Add(time.Second); RejectedUDP443() != rejected+1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("refusal not counted")
		}
	}

	l.in <- udpPacket(p.src, netip.MustParseAddrPort("198.51.100.10:3478"), []byte("STUN"))
	l.in <- udpPacket(netip.MustParseAddrPort("[fd49:6e64:6f6e::2]:43002"), netip.MustParseAddrPort("[2001:db8::1]:443"), []byte("QUIC"))
	p.silent(100 * time.Millisecond)
	if RejectedUDP443() != rejected+1 {
		t.Fatal("other datagrams counted as refused")
	}
}

// What came in fragments has no header of its own to quote, and is not answered
func TestFragmentedUDP443NotQuoted(t *testing.T) {
	p, l := newPeer(t, "172.19.0.2:43003", "198.51.100.10:443")
	handed := make(chan struct{}, 1)
	newRefusingStack(t, l, false, func(conn net.Conn, _ net.Destination) {
		conn.(interface{ RejectUDP() }).RejectUDP()
		conn.Close()
		handed <- struct{}{}
	})
	datagram := udpPacket(p.src, p.dst, bytes.Repeat([]byte{7}, 64))
	first, second := bytes.Clone(datagram[:ipv4HeaderSize+40]), append(bytes.Clone(datagram[:ipv4HeaderSize]), datagram[ipv4HeaderSize+40:]...)
	binary.BigEndian.PutUint16(first[4:], 77)
	binary.BigEndian.PutUint16(first[6:], 0x2000)
	setIPLength(first[:ipv4HeaderSize], len(first))
	binary.BigEndian.PutUint16(second[4:], 77)
	binary.BigEndian.PutUint16(second[6:], 40/8)
	setIPLength(second[:ipv4HeaderSize], len(second))
	l.in <- first
	l.in <- second
	select {
	case <-handed:
	case <-time.After(time.Second):
		t.Fatal("reassembled datagram not handed over")
	}
	p.silent(100 * time.Millisecond)
}

// newBoundedStack is a stack with StackOptions.Refused and MaxFlows
func newBoundedStack(t *testing.T, l *link, refused netip.AddrPort, maxFlows int, handle func(net.Conn, net.Destination)) {
	t.Helper()
	s, err := NewStack(context.Background(), StackOptions{Tun: l, MTU: testMTU, Refused: refused, MaxFlows: maxFlows}, connectionFunc(handle))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		l.Close()
	})
}

// A client's connection to its server that comes into the TUN, as the route that kept it out is gone, is reset at once.
// Taken, it would be carried over another connection to the server, which comes in as well. Other ports of the server
// and other addresses are taken
func TestTheServerItselfIsRefused(t *testing.T) {
	conns := make(chan accepted, 4)
	server := netip.MustParseAddrPort("203.0.113.7:443")
	p, l := newPeer(t, "172.19.0.2:41001", server.String())
	newBoundedStack(t, l, server, 0, accept(conns))
	before := SelfRefusals()
	p.send(p.seq, tcpSyn, nil, nil)
	if s := p.receive(); s.flags&tcpRst == 0 || s.ack != p.seq+1 {
		t.Fatal("the server's SYN answered with flags ", s.flags, ", not a reset")
	}
	select {
	case a := <-conns:
		t.Fatal("handed over to ", a.dest)
	case <-time.After(50 * time.Millisecond):
	}
	if n := SelfRefusals() - before; n != 1 {
		t.Fatal("refusals counted: ", n)
	}
	for _, other := range []string{"203.0.113.7:80", "203.0.113.8:443"} {
		p, l := newPeer(t, "172.19.0.2:41002", other)
		newBoundedStack(t, l, server, 0, accept(conns))
		p.connect(nil)
		if a := take(t, conns); a.dest.NetAddr() != other {
			t.Fatal(other, " handed over to ", a.dest)
		}
	}
}

// Whatever runs in circles through the TUN ends at MaxFlows: here every connection makes the next one, as in the loop
// that Refused ends. A connection counts until its handler has returned, not only until the system has let it go
func TestConnectionsEndAtMaxFlows(t *testing.T) {
	const most = 8
	l := newLink()
	var peers sync.Map // by source port
	var port atomic.Uint32
	port.Store(42000)
	open := func() {
		n := uint16(port.Add(1))
		p := &peer{t: t, l: l, sent: make(chan []byte, 16), src: netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), n), dst: netip.MustParseAddrPort("198.51.100.10:443"), seq: 1000, window: 0xffff}
		peers.Store(n, p)
		p.send(p.seq, tcpSyn, nil, nil)
	}
	var running, highest, resets atomic.Int32
	l.out = func(b []byte) {
		packet, _ := parsePacket(b, 0)
		to := binary.BigEndian.Uint16(packet.payload[2:])
		v, _ := peers.Load(to)
		p := v.(*peer)
		if flags := packet.payload[13]; flags&tcpRst != 0 {
			resets.Add(1)
		} else if flags&tcpSyn != 0 {
			p.ack = binary.BigEndian.Uint32(packet.payload[4:]) + 1
			go p.send(p.seq+1, tcpAck, nil, nil)
		}
	}
	release := make(chan struct{})
	newBoundedStack(t, l, netip.AddrPort{}, most, func(net.Conn, net.Destination) {
		if n := running.Add(1); n > highest.Load() {
			highest.Store(n)
		}
		defer running.Add(-1)
		open()
		<-release
	})
	open()
	for deadline := time.Now().Add(5 * time.Second); resets.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) || running.Load() > most {
			t.Fatal(running.Load(), " connections at once, none refused, ", most, " allowed")
		}
	}
	if highest.Load() != most {
		t.Fatal(highest.Load(), " connections at once, not ", most)
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); running.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("handlers left: ", running.Load())
		}
	}
	// with room again a connection is taken again
	before := port.Load()
	open()
	for deadline := time.Now().Add(5 * time.Second); port.Load() < before+2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no connection taken after the others ended")
		}
	}
}

// At MaxFlows a new UDP flow takes the room of the one that has been silent longest, at once: programs that ask many
// places (BitTorrent's DHT) shut out neither a lookup nor a call. Flows whose handler does not return are as many again
// at most, and then a datagram for a new flow is dropped
func TestTheMostSilentUDPFlowMakesRoom(t *testing.T) {
	l := newLink()
	l.out = func([]byte) {}
	type opened struct {
		port  net.Port
		ended chan struct{}
	}
	flows := make(chan opened, 16)
	release := make(chan struct{})
	newBoundedStack(t, l, netip.AddrPort{}, 3, func(conn net.Conn, dest net.Destination) {
		o := opened{dest.Port, make(chan struct{})}
		flows <- o
		for {
			if _, err := conn.Read(make([]byte, 2048)); err != nil {
				break
			}
		}
		conn.Close()
		close(o.ended)
		<-release
	})
	open := func(port uint16) opened {
		t.Helper()
		l.in <- udpPacket(netip.MustParseAddrPort("172.19.0.2:43100"), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), port), []byte("x"))
		select {
		case o := <-flows:
			if o.port != net.Port(port) {
				t.Fatal("flow to port ", o.port, ", not ", port)
			}
			return o
		case <-time.After(5 * time.Second):
			t.Fatal("no flow to port ", port)
			return opened{}
		}
	}
	ended := func(o opened) {
		t.Helper()
		select {
		case <-o.ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the flow to port ", o.port, " goes on")
		}
	}
	first, second, third := open(3001), open(3002), open(3003)
	l.in <- udpPacket(netip.MustParseAddrPort("172.19.0.2:43100"), netip.MustParseAddrPort("198.51.100.10:3001"), []byte("still in use"))
	fourth := open(3004)
	ended(second)
	open(3005)
	ended(third)
	select {
	case <-first.ended:
		t.Fatal("a flow in use was ended before two silent ones")
	default:
	}
	open(3006) // six handlers now, as none returns
	ended(first)
	// no more handlers, however often it is tried, and no flow is ended for one that is not taken
	for port := uint16(3007); port < 3013; port++ {
		l.in <- udpPacket(netip.MustParseAddrPort("172.19.0.2:43100"), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), port), []byte("x"))
	}
	select {
	case o := <-flows:
		t.Fatal("a seventh handler, for port ", o.port)
	case <-fourth.ended:
		t.Fatal("a flow was ended, and none taken for it")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		l.in <- udpPacket(netip.MustParseAddrPort("172.19.0.2:43100"), netip.MustParseAddrPort("198.51.100.10:3020"), []byte("x"))
		select {
		case o := <-flows:
			if o.port != 3020 {
				t.Fatal("flow to port ", o.port)
			}
			return
		default:
			if time.Now().After(deadline) {
				t.Fatal("no flow after the others returned")
			}
		}
	}
}
