package outbound

import (
	"sync/atomic"

	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// The Rantau engine tells a route on which only small answers arrive from one that works slowly (its frozen.go). For that
// it must know whether anything large is moving through the server at all.

// LargeTransfer is how much a connection to a VLESS server carries one way, in the VLESS stream's bytes, before what
// follows counts as part of a large transfer. Filters that cut a connection do it after 16 to 20 KB on the wire, of which
// the stream is what the TLS or REALITY handshake left over.
const LargeTransfer = 20 << 10

var largeTransfers atomic.Int64

// LargeTransferBytes is what this process's connections to VLESS servers carried beyond their first LargeTransfer bytes
// each way, since it started: unchanged, no connection moved more than that meanwhile. Only an outbound with byte
// counters (its policy's statsOutboundUplink and statsOutboundDownlink) is counted.
func LargeTransferBytes() int64 { return largeTransfers.Load() }

// largeTransferCounter is one connection's counter for one way: the outbound's, and how much of it was this connection's.
type largeTransferCounter struct {
	stats.Counter
	carried atomic.Int64
}

func (c *largeTransferCounter) Add(delta int64) int64 {
	if delta > 0 && c.carried.Add(delta) > LargeTransfer {
		largeTransfers.Add(delta)
	}
	return c.Counter.Add(delta)
}

func watchLargeTransfers(conn stat.Connection) {
	counted, ok := conn.(*stat.CounterConnection)
	if !ok {
		return
	}
	if counted.ReadCounter != nil {
		counted.ReadCounter = &largeTransferCounter{Counter: counted.ReadCounter}
	}
	if counted.WriteCounter != nil {
		counted.WriteCounter = &largeTransferCounter{Counter: counted.WriteCounter}
	}
}
