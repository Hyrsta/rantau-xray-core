//go:build !linux

package outbound

import "net"

// widenReceive: Windows and macOS give a connection enough by themselves.
func widenReceive(*net.TCPConn, int) (most, usual int, wide bool) { return 0, 0, false }

func holdReceive(_ *net.TCPConn, _, _ int) bool { return false }

func readLineState(*net.TCPConn) lineState { return lineState{} }
