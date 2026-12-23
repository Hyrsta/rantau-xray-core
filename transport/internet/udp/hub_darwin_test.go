//go:build darwin

package udp

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// The listener keeps a datagram's local and remote address for RetrieveOriginalDest without encoding/gob (Rantau)
func TestStoredAddressesReadBack(t *testing.T) {
	for _, c := range [][2]*net.UDPAddr{
		{{IP: net.ParseIP("127.0.0.1").To4(), Port: 53}, {IP: net.ParseIP("198.51.100.7").To4(), Port: 65535}},
		{{IP: net.ParseIP("fe80::1"), Port: 5353, Zone: "en0"}, {IP: net.ParseIP("2001:db8::2"), Port: 1}},
	} {
		stored := appendUDPAddr(appendUDPAddr(nil, c[0]), c[1])
		la, rest, ok := readUDPAddr(stored)
		if !ok {
			t.Fatal("local address not read back")
		}
		ra, rest, ok := readUDPAddr(rest)
		if !ok || len(rest) != 0 {
			t.Fatal("remote address not read back")
		}
		for i, got := range []*net.UDPAddr{la, ra} {
			if got.String() != c[i].String() {
				t.Errorf("read back %v, stored %v", got, c[i])
			}
		}
		for n := 0; n < len(stored); n++ {
			if _, rest, ok := readUDPAddr(stored[:n]); ok {
				if _, _, ok := readUDPAddr(rest); ok {
					t.Errorf("%d of %d bytes read back as two addresses", n, len(stored))
				}
			}
		}
	}
	if got := RetrieveOriginalDest(nil); got.IsValid() {
		t.Errorf("nothing stored gave %v", got)
	}
}
