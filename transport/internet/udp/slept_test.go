package udp

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type countingDispatcher struct {
	routing.Dispatcher
	links atomic.Int32
}

func (d *countingDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	d.links.Add(1)
	_, up := pipe.New(pipe.WithSizeLimit(1024))
	down, _ := pipe.New(pipe.WithSizeLimit(1024))
	return &transport.Link{Reader: down, Writer: up}, nil
}

// A link that went without a datagram for linkSleptAfter by the wall clock (the device slept, and the monotonic
// inactivity timer with it) is replaced at the next datagram; a recent one is kept.
func TestALinkIdleThroughASleepIsReplaced(t *testing.T) {
	d := &countingDispatcher{}
	v := NewDispatcher(d, func(context.Context, *udp.Packet) {})
	defer v.RemoveRay()
	dest := net.UDPDestination(net.LocalHostIP, 53)
	send := func() {
		b := buf.New()
		b.WriteString("query")
		v.Dispatch(context.Background(), dest, b)
	}
	send()
	v.Lock()
	v.conn.lastInput.Store(time.Now().Add(-linkSleptAfter + 10*time.Second).UnixNano())
	v.Unlock()
	send()
	if d.links.Load() != 1 {
		t.Fatal("a link idle for less than linkSleptAfter was replaced")
	}
	v.Lock()
	old := v.conn
	v.conn.lastInput.Store(time.Now().Add(-linkSleptAfter).UnixNano())
	v.Unlock()
	send()
	if d.links.Load() != 2 {
		t.Fatal("a link idle through a sleep was kept")
	}
	if !old.closed {
		t.Fatal("the replaced link was not ended")
	}
}
