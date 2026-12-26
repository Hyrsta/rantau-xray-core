package internet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestConnectWatch(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	to := xnet.DestinationFromAddr(ln.Addr())
	watch := new(ConnectWatch)
	ctx := ContextWithConnectWatch(context.Background(), watch)
	if watch.NoConnection() {
		t.Fatal("nothing was dialed yet")
	}
	dial := func(ctx context.Context) error {
		conn, err := (&DefaultSystemDialer{}).Dial(ctx, nil, to, nil)
		if err == nil {
			conn.Close()
		}
		return err
	}
	watch.begin()
	if !watch.NoConnection() {
		t.Fatal("a dial without an answer so far")
	}
	connected := 0
	watch.Connected = func(took time.Duration) {
		if connected++; took <= 0 || took > 10*time.Second {
			t.Error("connected after", took)
		}
	}
	if err := dial(ctx); err != nil || watch.NoConnection() || connected != 1 {
		t.Fatal("connected", err, connected)
	}
	ln.Close()
	if err := dial(ctx); err == nil || watch.NoConnection() || connected != 1 {
		t.Fatal("one connection was made, whatever came after", err, connected)
	}
	heard := 0
	*watch = ConnectWatch{Refused: func(took time.Duration) {
		if heard++; took <= 0 || took > 10*time.Second {
			t.Error("refused after", took)
		}
	}}
	if err := dial(ctx); err == nil || !watch.NoConnection() || heard != 1 {
		t.Fatal("refused", err, heard)
	}
	if err := dial(context.Background()); err == nil { // no watch: nothing to tell
		t.Fatal("connected to a closed port")
	}
	refused, unreachable, noRoute := syscall.ECONNREFUSED, syscall.ENETUNREACH, syscall.EHOSTUNREACH
	if runtime.GOOS == "windows" {
		refused, unreachable, noRoute = 10061, 10051, 10065
	}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{refused, true}, {unreachable, false}, {noRoute, false},
		{os.ErrDeadlineExceeded, true}, {context.Canceled, true}, {fmt.Errorf("dial: %w", context.DeadlineExceeded), true},
		{syscall.EPERM, false}, {syscall.EADDRNOTAVAIL, false}, {errors.New("failed to apply external controller"), false},
	} {
		heard := false
		*watch = ConnectWatch{Refused: func(time.Duration) { heard = true }}
		watch.end(watch.begin(), &net.OpError{Op: "dial", Err: c.err})
		if watch.NoConnection() != c.want {
			t.Errorf("%v: %v", c.err, !c.want)
		}
		if heard != (c.err == refused) { // a dial without an answer may have met a slow server
			t.Errorf("%v: refused %v", c.err, heard)
		}
	}
	// One try without a network, the next without an answer: not the server's failure either.
	*watch = ConnectWatch{}
	watch.end(watch.begin(), &net.OpError{Op: "dial", Err: unreachable})
	watch.begin()
	if watch.NoConnection() {
		t.Error("a device that had no network a moment ago")
	}
}
