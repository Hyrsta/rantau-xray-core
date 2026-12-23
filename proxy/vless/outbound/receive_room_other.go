//go:build !linux

package outbound

import "net"

// widenReceive: Windows and macOS give a connection enough by themselves.
func widenReceive(*net.TCPConn, int) bool { return false }
