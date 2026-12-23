package outbound

import (
	"io"
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/buf"
)

func room(t *testing.T, conn *net.TCPConn) (n int) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Control(func(fd uintptr) { n, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) })
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Only a connection that has brought roomAfter bytes gets more room, once, and only where the system would give less by
// itself and allows that much.
func TestALongDownloadGetsMoreRoom(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tcp, before := conn.(*net.TCPConn), room(t, conn.(*net.TCPConn))

	itself, asked := receiveLimits(roomWanted)
	w := &roomWriter{Writer: buf.Discard, conn: conn, left: roomAfter}
	defer w.done()
	write := func(n int) {
		for ; n > 0; n -= buf.Size {
			b := buf.New()
			_, _ = b.ReadFullFrom(zeros{}, int32(min(n, buf.Size)))
			if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(roomAfter - 1)
	if got := room(t, tcp); got != before {
		t.Fatalf("the room changed from %d to %d before the connection had brought enough", before, got)
	}
	write(1)
	want := before
	if asked > itself && asked > before && (itself > 0 || before <= asked/2) {
		want = asked
	}
	if got := room(t, tcp); got != want {
		t.Fatalf("room %d after a long download, want %d (by itself %d, asked %d)", got, want, itself, asked)
	}
	t.Logf("room %d -> %d (by itself %d, asked %d)", before, want, itself, asked)

	// Less than the system gives anyway: left alone.
	other, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	before = room(t, other.(*net.TCPConn))
	if widenReceive(other.(*net.TCPConn), 8<<10) {
		t.Fatal("widened although the system gives more by itself")
	}
	if got := room(t, other.(*net.TCPConn)); got != before {
		t.Fatalf("room changed from %d to %d", before, got)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

var _ io.Reader = zeros{}
