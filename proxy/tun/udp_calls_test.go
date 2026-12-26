package tun

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/calls"
	"github.com/xtls/xray-core/common/net"
)

// A call is known from the packets of its flow, whichever way the answers are written (the server's outbound and the
// direct one differ), and not from what only goes up.
func TestACallIsKnownFromItsPackets(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("172.19.0.2"), 41010)
	h, dispatched := udpTestHandler(t, func([]byte, net.Destination, net.Destination) error { return nil })
	began := make(chan struct{}, 10)
	calls.OnBegin(func() { began <- struct{}{} })
	calls.Forget() // other tests' packets
	flow := func(port net.Port, up int, answer func(*udpConn)) {
		dst := net.UDPDestination(net.ParseAddress("198.51.100.1"), port)
		h.HandlePacket(src, dst, udpPayload("opens the flow"))
		conn := nextUDPDispatch(t, dispatched, dst)
		for range 20 {
			for range up {
				h.HandlePacket(src, dst, udpPayload("voice"))
			}
			answer(conn)
		}
	}
	flow(1, 3, func(*udpConn) {})
	flow(2, 0, func(c *udpConn) { _, _ = c.Write([]byte("voice")) })
	flow(3, 0, func(c *udpConn) { _ = c.WriteMultiBuffer(buf.MultiBuffer{udpPayload("voice")}) })
	if calls.On() {
		t.Fatal("what goes one way only is taken for a call")
	}
	flow(4, 1, func(c *udpConn) { _, _ = c.Write([]byte("voice")) })
	select {
	case <-began:
	case <-time.After(20 * time.Second):
		t.Fatal("a call was not seen")
	}
	calls.Forget()
	flow(5, 1, func(c *udpConn) { _ = c.WriteMultiBuffer(buf.MultiBuffer{udpPayload("voice")}) })
	if !calls.On() {
		t.Fatal("a call was not seen in what the server's outbound answers")
	}
	calls.Forget()
}
