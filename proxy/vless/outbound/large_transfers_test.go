package outbound

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/transport/internet/stat"
)

type testCounter struct{ total atomic.Int64 }

func (c *testCounter) Value() int64          { return c.total.Load() }
func (c *testCounter) Set(value int64) int64 { return c.total.Swap(value) }
func (c *testCounter) Add(delta int64) int64 { return c.total.Add(delta) }

// Only what a connection carries beyond its first LargeTransfer bytes one way counts as large; the outbound's own counters see all of it.
func TestLargeTransfersAreCountedPerConnectionAndWay(t *testing.T) {
	up, down := new(testCounter), new(testCounter)
	open := func() (*stat.CounterConnection, net.Conn) {
		near, far := net.Pipe()
		t.Cleanup(func() { near.Close(); far.Close() })
		conn := &stat.CounterConnection{Connection: near, ReadCounter: down, WriteCounter: up}
		watchLargeTransfers(conn)
		return conn, far
	}
	get := func(conn *stat.CounterConnection, far net.Conn, size int) {
		go far.Write(make([]byte, size))
		buffer := make([]byte, 1000)
		for size > 0 {
			n, err := conn.Read(buffer)
			if err != nil {
				t.Fatal(err)
			}
			size -= n
		}
	}
	before := LargeTransferBytes()
	first, firstFar := open()
	for i := 0; i < 30; i++ { // thirty connections stopped there: nothing large, however much it is together
		conn, far := open()
		get(conn, far, LargeTransfer)
	}
	get(first, firstFar, LargeTransfer)
	if moved := LargeTransferBytes() - before; moved != 0 {
		t.Fatalf("%d bytes counted as large", moved)
	}
	get(first, firstFar, 1)
	if moved := LargeTransferBytes() - before; moved != 1 {
		t.Fatalf("one byte too many counted as %d", moved)
	}
	// The other way has its own.
	go func() {
		buffer := make([]byte, 4096)
		for {
			if _, err := firstFar.Read(buffer); err != nil {
				return
			}
		}
	}()
	first.Write(make([]byte, LargeTransfer))
	if moved := LargeTransferBytes() - before; moved != 1 {
		t.Fatalf("%d", moved)
	}
	first.Write(make([]byte, 5))
	if moved := LargeTransferBytes() - before; moved != 6 {
		t.Fatalf("%d", moved)
	}
	if down.Value() != 31*LargeTransfer+1 || up.Value() != LargeTransfer+5 {
		t.Fatalf("the outbound's counters: %d down, %d up", down.Value(), up.Value())
	}
	watchLargeTransfers(&stat.CounterConnection{}) // no counters: nothing to watch
}
