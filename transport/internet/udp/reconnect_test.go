package udp_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport"
	. "github.com/xtls/xray-core/transport/internet/udp"
	"github.com/xtls/xray-core/transport/pipe"
)

// Reconnect ends the current link and the next datagram opens a new one; the dispatcher stays open (RemoveRay
// closes it for good).
func TestReconnectOpensANewLinkForTheNextDatagram(t *testing.T) {
	var links atomic.Int32
	var first *pipe.Reader
	td := &TestDispatcher{OnDispatch: func(ctx context.Context, dest net.Destination) (*transport.Link, error) {
		up, upWriter := pipe.New(pipe.WithSizeLimit(1024))
		down, _ := pipe.New(pipe.WithSizeLimit(1024))
		if links.Add(1) == 1 {
			first = up
		}
		return &transport.Link{Reader: down, Writer: upWriter}, nil
	}}
	dispatcher := NewDispatcher(td, func(context.Context, *udp.Packet) {})
	dest := net.UDPDestination(net.LocalHostIP, 53)
	send := func() {
		b := buf.New()
		b.WriteString("query")
		dispatcher.Dispatch(context.Background(), dest, b)
	}
	send()
	send()
	if links.Load() != 1 {
		t.Fatalf("%d links for one destination", links.Load())
	}
	dispatcher.Reconnect()
	done := make(chan struct{})
	go func() {
		for {
			if _, err := first.ReadMultiBuffer(); err != nil {
				close(done)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the old link was not ended")
	}
	send()
	if links.Load() != 2 {
		t.Fatalf("%d links after Reconnect, want a new one", links.Load())
	}
	dispatcher.RemoveRay()
	send()
	if links.Load() != 2 {
		t.Fatal("a link after RemoveRay")
	}
}
