package tun

import (
	"net/netip"
	"testing"
)

// The headers of what is written to the tun are put together in a kept room rather than on the stack, where they
// would be moved to the heap, one allocation for each segment and datagram; a room used before still makes the same
// packet (Rantau, 2026-12-10)
func TestUDPWritesAllocateNothing(t *testing.T) {
	var written [][]byte
	l := newLink()
	l.out = func(packet []byte) { written = append(written, packet) }
	s := &stack{tun: l, mtu: testMTU}
	src, dst := netip.MustParseAddrPort("198.51.100.1:443"), netip.MustParseAddrPort("10.0.0.2:50000")
	payload := []byte("a datagram's payload")
	// a room with something else in it first
	r := headerRooms.Get().(*headerRoom)
	for i := range r.b {
		r.b[i] = 0xa5
	}
	headerRooms.Put(r)
	if err := s.sendUDP(payload, src, dst); err != nil {
		t.Fatal(err)
	}
	if err := s.sendUDP(payload, src, dst); err != nil {
		t.Fatal(err)
	}
	for _, packet := range written {
		p, ok := parsePacket(packet, 0)
		if !ok || !p.verified() || p.src != src.Addr() || p.dst != dst.Addr() {
			t.Fatalf("a wrong packet: %x", packet)
		}
	}
	s.tun = sink{l}
	if n := testing.AllocsPerRun(1000, func() { _ = s.sendUDP(payload, src, dst) }); n != 0 {
		t.Errorf("a datagram written to the tun: %v allocations, want 0", n)
	}
}

// sink is a tun that drops what is written to it
type sink struct{ *link }

func (sink) WritePacket(header, payload []byte) error { return nil }
