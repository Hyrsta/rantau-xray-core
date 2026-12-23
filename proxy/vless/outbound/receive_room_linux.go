package outbound

import (
	"net"

	"golang.org/x/sys/unix"
)

// widenReceive lets the connection hold want bytes, or as much as the system lets an app ask for, when that is more than
// it would give by itself. A size set by hand ends the kernel's own growth for that connection, so where the kernel's
// own limit is unknown, a connection that has grown past half of it is left alone.
func widenReceive(conn *net.TCPConn, want int) bool {
	itself, room := receiveLimits(want)
	if room <= itself {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	wide := false
	_ = raw.Control(func(fd uintptr) {
		if has, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); err != nil || has >= room || itself == 0 && has > room/2 {
			return
		}
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, room/2) == nil { // the kernel doubles it
			// The window was held to the room there was when the connection began.
			wide = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, room/2) == nil
		}
	})
	return wide
}

// receiveLimits asks a socket that never connects: the most the kernel gives a connection by itself on the present
// network (0: unknown, before Linux 4.18), and what it gives when want is asked for (net.core.rmem_max: 8 MB on many
// phones, 256 KB on others). Apps may not read either from /proc.
func receiveLimits(want int) (itself, asked int) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, 0
	}
	defer unix.Close(fd)
	const huge = 1 << 30 // cut to half of net.ipv4.tcp_rmem's last value
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVLOWAT, huge) == nil {
		if n, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVLOWAT); err == nil && n < huge {
			itself = 2 * n
		}
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, want/2) == nil {
		asked, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	}
	return itself, asked
}
