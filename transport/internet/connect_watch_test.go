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
	if err := dial(ctx); err != nil || watch.NoConnection() {
		t.Fatal("connected", err)
	}
	ln.Close()
	if err := dial(ctx); err == nil || watch.NoConnection() {
		t.Fatal("one connection was made, whatever came after", err)
	}
	*watch = ConnectWatch{}
	if err := dial(ctx); err == nil || !watch.NoConnection() {
		t.Fatal("refused", err)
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
		*watch = ConnectWatch{}
		watch.begin()
		watch.end(&net.OpError{Op: "dial", Err: c.err})
		if watch.NoConnection() != c.want {
			t.Errorf("%v: %v", c.err, !c.want)
		}
	}
	// One try without a network, the next without an answer: not the server's failure either.
	*watch = ConnectWatch{}
	watch.begin()
	watch.end(&net.OpError{Op: "dial", Err: unreachable})
	watch.begin()
	if watch.NoConnection() {
		t.Error("a device that had no network a moment ago")
	}
}
