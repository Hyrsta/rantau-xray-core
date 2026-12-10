package freedom

import (
	"context"
	"io"
	gonet "net"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// quickPolicy is Xray's default session policy with one side's end timing out after 100 ms, not 1 s.
type quickPolicy struct{}

func (quickPolicy) Type() interface{} { return policy.ManagerType() }
func (quickPolicy) Start() error      { return nil }
func (quickPolicy) Close() error      { return nil }
func (quickPolicy) ForSystem() policy.System {
	return policy.System{}
}
func (quickPolicy) ForLevel(uint32) policy.Session {
	p := policy.SessionDefault()
	p.Timeouts.UplinkOnly, p.Timeouts.DownlinkOnly = 100*time.Millisecond, 100*time.Millisecond
	return p
}

// pipeDialer connects every dial to a far end that answers "pong" and closes once it has read the request.
type pipeDialer struct{}

func (pipeDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	near, far := gonet.Pipe()
	go func() {
		defer far.Close()
		_, _ = io.ReadFull(far, make([]byte, 4))
		_, _ = far.Write([]byte("pong"))
	}()
	return near, nil
}
func (pipeDialer) DestIpAddress() net.IP                                 { return nil }
func (pipeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func goroutinesCreated() uint64 {
	sample := []metrics.Sample{{Name: "/sched/goroutines-created:goroutines"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}

// A connection's idle timer ends with it (Rantau, 2026-12-09): before, it fired once more after Process had
// returned, a timeout's length after the connection closed, to end what had already ended. Each firing is a new
// goroutine, so none may be made after Process returns.
func TestTheIdleTimerEndsWithTheConnection(t *testing.T) {
	h := &Handler{config: &Config{}, policyManager: quickPolicy{}}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.ParseAddress("198.51.100.10"), 80),
	}})
	request := buf.MultiBuffer{buf.FromBytes([]byte("ping"))}
	reader := &onceReader{mb: request}
	var answer collect
	if err := h.Process(ctx, &transport.Link{Reader: reader, Writer: &answer}, pipeDialer{}); err != nil {
		t.Fatal(err)
	}
	if got := answer.String(); got != "pong" {
		t.Fatalf("answer %q", got)
	}
	time.Sleep(20 * time.Millisecond) // the far end's goroutine ends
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
func (c *collect) Close() error   { return nil }
func (c *collect) String() string { return string(c.data) }
