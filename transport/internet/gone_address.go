package internet

import (
	"net"
	"net/netip"
	"runtime"
	"sync"
	"weak"
)

// Rantau: a TCP connection from an address the computer no longer has (Wi-Fi changed, a cable pulled) is dead, but
// macOS does not end it: it keeps what is written and waits for the address to come back, so an app's download or
// page through the tunnel hung until the app gave up. Android's system closes such connections itself. The engine calls
// CloseGoneAddresses when the desktop apps report another network; the apps' connections then end at once and they
// open new ones through the new network.
//
// The connections are kept as weak pointers: remembering one neither keeps it alive nor wraps it (splicing and the
// socket options need the real *net.TCPConn).
var openConns = struct {
	sync.Mutex
	conns map[weak.Pointer[net.TCPConn]]struct{}
}{conns: map[weak.Pointer[net.TCPConn]]struct{}{}}

// rememberConns: not on Android, where the system does it and does not let apps list addresses.
var rememberConns = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

// interfaceAddrs is replaced by tests.
var interfaceAddrs = net.InterfaceAddrs

func rememberConn(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok || !rememberConns {
		return
	}
	pointer := weak.Make(tcp)
	openConns.Lock()
	openConns.conns[pointer] = struct{}{}
	openConns.Unlock()
	runtime.AddCleanup(tcp, func(pointer weak.Pointer[net.TCPConn]) {
		openConns.Lock()
		delete(openConns.conns, pointer)
		openConns.Unlock()
	}, pointer)
}

// CloseGoneAddresses closes the TCP connections this process dialed from an address no interface has any more, and
// says how many. Nothing is closed when the addresses cannot be read. Nothing can reach the network from an address
// that is gone, so nothing is seen of it there.
func CloseGoneAddresses() int {
	openConns.Lock()
	open := make([]*net.TCPConn, 0, len(openConns.conns))
	for pointer := range openConns.conns {
		if conn := pointer.Value(); conn != nil {
			open = append(open, conn)
		}
	}
	openConns.Unlock()
	if len(open) == 0 {
		return 0
	}
	addrs, err := interfaceAddrs()
	if err != nil || len(addrs) == 0 {
		return 0
	}
	have := make(map[netip.Addr]bool, len(addrs))
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			have[prefix.Addr().Unmap().WithZone("")] = true
		}
	}
	closed := 0
	for _, conn := range open {
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok || have[local.AddrPort().Addr().Unmap().WithZone("")] {
			continue
		}
		if conn.Close() == nil { // an error: it was closed already
			closed++
		}
	}
	return closed
}
