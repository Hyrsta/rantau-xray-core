//go:build !wasm && !openbsd

package buf

import (
	"io"
	"net"
	"testing"
	"time"
)

// A connection that breaks ends the read into several buffers at once, whether the read waits already or comes after
// the break. The system reports the break to one read only: taken for "nothing there yet", it left the reader waiting.
func TestReadVEndsWhenTheConnectionBreaks(t *testing.T) {
	for _, waiting := range []bool{true, false} {
		name := "the read comes after the break"
		if waiting {
			name = "the read waits already"
		}
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			near, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer near.Close()
			far, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := near.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			r := NewReadVReader(near, raw, nil)
			r.alloc.current = 8 // as after a large read; at 1 an ordinary Read is used
			end := make(chan error, 1)
			read := func() {
				mb, err := r.ReadMultiBuffer()
				ReleaseMulti(mb)
				end <- err
			}
			if waiting {
				go read()
				time.Sleep(50 * time.Millisecond)
			}
			_ = far.(*net.TCPConn).SetLinger(0) // closing resets the connection
			_ = far.Close()
			if !waiting {
				time.Sleep(50 * time.Millisecond)
				go read()
			}
			select {
			case err := <-end:
				if err == nil || err == io.EOF {
					t.Fatalf("the read ended with %v, not with the reset", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("still reading 3 s after the connection was reset")
			}
		})
	}
}
