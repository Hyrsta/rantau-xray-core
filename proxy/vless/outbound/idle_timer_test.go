package outbound

import (
	"bytes"
	"context"
	"io"
	gonet "net"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// quickPolicy is Xray's default session policy with one side's end timing out after 100 ms, not 1 s.
type quickPolicy struct{}

func (quickPolicy) Type() interface{}        { return policy.ManagerType() }
func (quickPolicy) Start() error             { return nil }
func (quickPolicy) Close() error             { return nil }
func (quickPolicy) ForSystem() policy.System { return policy.System{} }
func (quickPolicy) ForLevel(uint32) policy.Session {
	p := policy.SessionDefault()
	p.Timeouts.UplinkOnly, p.Timeouts.DownlinkOnly = 100*time.Millisecond, 100*time.Millisecond
	return p
}

// pipeServer connects every dial to a far end that reads the request up to its "ping" and answers a VLESS
// response with "pong".
type pipeServer struct{}

func (pipeServer) Dial(context.Context, xnet.Destination) (stat.Connection, error) {
	near, far := gonet.Pipe()
	go func() {
		defer far.Close()
		var got []byte
		chunk := make([]byte, 512)
		for !bytes.HasSuffix(got, []byte("ping")) {
			n, err := far.Read(chunk)
			if err != nil {
				return
			}
			got = append(got, chunk[:n]...)
		}
		_, _ = far.Write([]byte{0, 0, 'p', 'o', 'n', 'g'}) // version 0, no addons, the answer
	}()
	return near, nil
}
func (pipeServer) DestIpAddress() xnet.IP                                { return nil }
func (pipeServer) SetOutboundGateway(context.Context, *session.Outbound) {}

func goroutinesCreated() uint64 {
	sample := []metrics.Sample{{Name: "/sched/goroutines-created:goroutines"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}

// A connection's idle timer ends with it (Rantau, 2026-12-09): before, it fired once more after Process had
// returned, a timeout's length after the connection closed, to end what had already ended. Each firing is a new
// goroutine, so none may be made after Process returns.
func TestTheIdleTimerEndsWithTheConnection(t *testing.T) {
	id := uuid.New()
	h := &Handler{policyManager: quickPolicy{}, server: &protocol.ServerSpec{
		Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443),
		User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(id)}},
	}}
	defer h.Close()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: xnet.TCPDestination(xnet.ParseAddress("198.51.100.10"), 80),
	}})
	reader := &onceReader{mb: buf.MultiBuffer{buf.FromBytes([]byte("ping"))}}
	var answer collect
	if err := h.Process(ctx, &transport.Link{Reader: reader, Writer: &answer}, pipeServer{}); err != nil {
		t.Fatal(err)
	}
	if got := string(answer.data); got != "pong" {
		t.Fatalf("answer %q", got)
	}
	time.Sleep(20 * time.Millisecond) // the far end's goroutines end
	before := goroutinesCreated()
	time.Sleep(500 * time.Millisecond) // five times the 100 ms an ended side waits
	if made := goroutinesCreated() - before; made != 0 {
		t.Fatalf("%d goroutines made after the connection ended: its idle timer still fired", made)
	}
}

// onceReader gives mb, then the end.
type onceReader struct{ mb buf.MultiBuffer }

func (r *onceReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.mb == nil {
		return nil, io.EOF
	}
	mb := r.mb
	r.mb = nil
	return mb, nil
}

// collect keeps what is written to it.
type collect struct{ data []byte }

func (c *collect) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		c.data = append(c.data, b.Bytes()...)
	}
	buf.ReleaseMulti(mb)
	return nil
}
func (c *collect) Close() error { return nil }
