//go:build darwin
// +build darwin

package udp

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// RetrieveOriginalDest from stored laddr, caddr
func RetrieveOriginalDest(oob []byte) net.Destination {
	la, rest, ok := readUDPAddr(oob)
	if !ok {
		return net.Destination{}
	}
	ra, _, ok := readUDPAddr(rest)
	if !ok {
		return net.Destination{}
	}
	ip, port, err := internet.OriginalDst(la, ra)
	if err != nil {
		return net.Destination{}
	}
	return net.UDPDestination(net.IPAddress(ip), net.Port(port))
}

// ReadUDPMsg stores laddr, caddr for later use
func ReadUDPMsg(conn *net.UDPConn, payload []byte, oob []byte) (int, int, int, *net.UDPAddr, error) {
	nBytes, addr, err := conn.ReadFromUDP(payload)
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0, 0, 0, nil, errors.New("invalid local address")
	}
	if addr == nil {
		return 0, 0, 0, nil, errors.New("invalid remote address")
	}
	stored := appendUDPAddr(appendUDPAddr(oob[:0], udpAddr), addr)
	if len(stored) > len(oob) { // did not fit: not stored, as before when oob was too short
		return nBytes, 0, 0, addr, err
	}
	return nBytes, len(stored), 0, addr, err
}

// appendUDPAddr adds a to b as the length of its IP, the IP, its port and its zone (with its length)
// (2026-12-10, Rantau: in place of encoding/gob, which only this used, so it is no longer linked)
func appendUDPAddr(b []byte, a *net.UDPAddr) []byte {
	b = append(b, byte(len(a.IP)))
	b = append(b, a.IP...)
	b = append(b, byte(a.Port>>8), byte(a.Port), byte(len(a.Zone)))
	return append(b, a.Zone...)
}

func readUDPAddr(b []byte) (*net.UDPAddr, []byte, bool) {
	if len(b) < 1 || len(b) < 1+int(b[0])+3 {
		return nil, nil, false
	}
	n := int(b[0])
	a := &net.UDPAddr{IP: append(net.IP(nil), b[1:1+n]...), Port: int(b[1+n])<<8 | int(b[2+n])}
	b = b[3+n:]
	z := int(b[0])
	if len(b) < 1+z {
		return nil, nil, false
	}
	a.Zone = string(b[1 : 1+z])
	return a, b[1+z:], true
}
