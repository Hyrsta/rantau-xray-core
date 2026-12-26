package outbound

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// widenReceive lets the connection hold want bytes, or as much as the system lets an app ask for, when that is more than
// it would give by itself. A size set by hand ends the kernel's own growth for that connection, so where the kernel's
// own limit is unknown, a connection that has grown past half of it is left alone. most is what it can hold now, usual
// what the kernel would have let it grow to, or what it had where that is unknown.
func widenReceive(conn *net.TCPConn, want int) (most, usual int, wide bool) {
	itself, room := receiveLimits(want)
	if room <= itself {
		return 0, 0, false
	}
	usual = itself
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			has, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
			if err != nil || has >= room || itself == 0 && has > room/2 {
				return
			}
			if itself == 0 {
				usual = has
			}
			wide = setRoom(int(fd), room, room)
		})
	}
	return room, usual, wide
}

// holdReceive sets what a connection with the room can hold. A smaller buffer brings the window down on every kernel, but
// takes nothing back that the server may send already, so it holds one round trip later.
func holdReceive(conn *net.TCPConn, buffer, room int) bool {
	held := false
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { held = setRoom(int(fd), buffer, room) })
	}
	return held
}

// setRoom sets the buffer, and lets the window grow to half the room: it was held to the buffer that there was when the
// connection began. With a smaller buffer it stays so: the buffer alone brings the window down (README.md). It is not set
// again to what it is: from Linux 5.15 until the cure 58d3aade20cd (6.1.68, 6.6.7) the kernel takes the window of this
// moment for the largest, and where that is 0, because the app does not read, the connection never brings anything again.
// So a download gets the room only at a look at which little waits to be read.
func setRoom(fd, buffer, room int) bool {
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, buffer/2) != nil { // the kernel doubles it
		return false
	}
	now, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
	return err == nil && now == room/2 || unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, room/2) == nil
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

// readLineState reads TCP_INFO and what waits to be read. An eighth of the buffer is far from a window of 0, also where
// small packets fill it to a quarter with data.
func readLineState(conn *net.TCPConn) (line lineState) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return line
	}
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		if waits, err := unix.IoctlGetInt(int(fd), unix.SIOCINQ); err == nil {
			has, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
			line.full = err == nil && waits > has/8
		}
		line.trip = time.Duration(info.Rcv_rtt) * time.Microsecond
		line.least = time.Duration(info.Min_rtt) * time.Microsecond
		// Snd_wnd came with the same kernel as the counter and stands behind it. It is 0 only while the server takes nothing
		// more: that look counts as if the kernel did not say.
		line.late, line.counts = info.Rcv_ooopack, info.Snd_wnd > 0
	})
	return line
}
