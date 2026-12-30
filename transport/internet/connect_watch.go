package internet

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

// ConnectWatch tells an embedder whether the TCP connections dialed for a context came about at all (Rantau: the
// engine's health check says "dial" for a server that takes none, which waiting does not change, unlike a slow one or
// one that does not know the device yet). Put it in the context with ContextWithConnectWatch.
type ConnectWatch struct {
	// Refused, when set, hears of every dial the other side refused and how long that dial took: Windows asks a refusing
	// server again by itself for about 2 s inside one dial, the other systems say so at the first answer.
	Refused func(took time.Duration)
	// Connected, when set, hears of every TCP handshake that completed and how long it took, a round trip to the other
	// side unless a packet of it was lost.
	Connected func(took time.Duration)

	started, connected, other atomic.Bool
}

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

func (w *ConnectWatch) begin() (began time.Time) {
	if w != nil {
		w.started.Store(true)
		began = time.Now()
	}
	return began
}

func (w *ConnectWatch) end(began time.Time, err error) {
	switch {
	case w == nil:
	case err == nil:
		w.connected.Store(true)
		if w.Connected != nil {
			w.Connected(time.Since(began))
		}
	case !notAnswered(err):
		w.other.Store(true)
	case w.Refused != nil && refused(err):
		w.Refused(time.Since(began))
	}
}

// refused: the other side answered that nothing listens there.
func refused(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	if runtime.GOOS == "windows" {
		return errno == 10061 // WSAECONNREFUSED
	}
	return errno == syscall.ECONNREFUSED
}

// NotAnswered is notAnswered for an outbound that has another address to try.
func NotAnswered(err error) bool { return notAnswered(err) }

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
