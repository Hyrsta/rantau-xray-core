package internet

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
)

// ConnectWatch tells an embedder whether the TCP connections dialed for a context came about at all (Rantau: the
// engine's health check says "dial" for a server that takes none, which waiting does not change, unlike a slow one or
// one that does not know the device yet). Put it in the context with ContextWithConnectWatch.
type ConnectWatch struct{ started, connected, other atomic.Bool }

type connectWatchKey struct{}

func ContextWithConnectWatch(ctx context.Context, watch *ConnectWatch) context.Context {
	return context.WithValue(ctx, connectWatchKey{}, watch)
}

func connectWatchFrom(ctx context.Context) *ConnectWatch {
	watch, _ := ctx.Value(connectWatchKey{}).(*ConnectWatch)
	return watch
}

// NoConnection: something was dialed and no TCP handshake has completed: every try so far was refused or has had no
// answer (one still under way counts as that). False when a try failed for a reason of this device's own (no network
// or no route, no permission, no free port or address), which says nothing about the other side.
func (w *ConnectWatch) NoConnection() bool {
	return w.started.Load() && !w.connected.Load() && !w.other.Load()
}

func (w *ConnectWatch) begin() {
	if w != nil {
		w.started.Store(true)
	}
}

func (w *ConnectWatch) end(err error) {
	switch {
	case w == nil:
	case err == nil:
		w.connected.Store(true)
	case !notAnswered(err):
		w.other.Store(true)
	}
}

// notAnswered: the connection failed for want of the other side, or its dial was ended while it waited. "Network is
// unreachable" and "no route to host" are the device's own: it has no network yet, or no way out of it.
func notAnswered(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	if runtime.GOOS == "windows" { // Winsock's own numbers; the names in syscall are Go's inventions there
		switch errno {
		case 10054, 10060, 10061: // WSAECONNRESET, WSAETIMEDOUT, WSAECONNREFUSED
			return true
		}
		return false
	}
	switch errno {
	case syscall.ECONNRESET, syscall.ETIMEDOUT, syscall.ECONNREFUSED:
		return true
	}
	return false
}
