package outbound

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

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

// Only a connection that has brought roomFrom bytes on a line that loses packets gets more room, once, and only where the system would give less by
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

	defer func(line func(*net.TCPConn) lineState, call func() bool) { lineNow, callIsOn = line, call }(lineNow, callIsOn)
	n := uint32(0)
	lineNow = func(*net.TCPConn) lineState { n += roomLate; return lineState{late: n, counts: true} }
	callIsOn = func() bool { return true }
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
	write(roomFrom - 1)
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
	if _, _, wide := widenReceive(other.(*net.TCPConn), 8<<10); wide {
		t.Fatal("widened although the system gives more by itself")
	}
	if got := room(t, other.(*net.TCPConn)); got != before {
		t.Fatalf("room changed from %d to %d", before, got)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

var _ io.Reader = zeros{}

// The kernel says from 5.4 on how many packets came out of order; before that the question is answered with "unknown",
// not with none. In an app on Android this also shows whether the system lets it ask.
func TestKernelTellsPacketsOutOfOrder(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			_, _ = conn.Write([]byte("hello"))
			_, _ = io.Copy(io.Discard, conn)
			conn.Close()
		}
	}()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	release := kernelRelease(t)
	line := readLineState(conn.(*net.TCPConn))
	n, known := line.late, line.counts
	if line.least <= 0 {
		t.Fatalf("kernel %v: no shortest round trip", release)
	}
	t.Logf("kernel %v: %d out of order, known %v", release, n, known)
	if want := release[0] > 5 || release[0] == 5 && release[1] >= 4; known != want || n != 0 {
		t.Fatalf("kernel %v: %d out of order, known %v, want 0 and %v", release, n, known, want)
	}
}

// A connection whose app does not read is full, one that has nothing waiting is not.
func TestFullWhileTheAppDoesNotRead(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	near, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	far, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	tcp := near.(*net.TCPConn)
	if readLineState(tcp).full {
		t.Fatal("full with nothing sent")
	}
	n := int64(room(t, tcp)/4 + 1)
	go func() { _, _ = far.Write(make([]byte, n)) }()
	for end := time.Now().Add(20 * time.Second); !readLineState(tcp).full; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not full although nothing was read")
		}
	}
	if _, err := io.CopyN(io.Discard, near, n); err != nil {
		t.Fatal(err)
	}
	if readLineState(tcp).full {
		t.Fatal("full with everything read")
	}
}

// The server may send no more than a smaller buffer holds. Its side says so from Linux 5.4 on; on Android 10's 4.14 it was
// seen with a line of 200 ms (README.md). Over loopback the window goes up and down with what waits to be read, so that it
// grows again is not tested here.
func TestASmallerBufferReachesTheServer(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	near, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	far, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	const reads, read = 512, 256 << 10
	_ = near.SetReadDeadline(time.Now().Add(time.Minute))
	widened := make(chan struct{})
	go func() {
		piece := make([]byte, 64<<10)
		for sent := 0; ; sent += len(piece) {
			if sent == reads*read {
				<-widened // all is read when the room is given, as settle does: before Linux 6.1.68 a window of 0 stays 0 for good (setRoom)
			}
			if _, err := far.Write(piece); err != nil {
				return
			}
		}
	}()
	tcp := near.(*net.TCPConn)
	raw, err := far.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// largest reads on and says what the server may have on the way at the most; at one moment it is less, by what waits here.
	largest := func() (window int) {
		t.Helper()
		for i := range reads {
			if _, err := io.CopyN(io.Discard, near, read); err != nil {
				t.Fatal(err)
			}
			_ = raw.Control(func(fd uintptr) {
				if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && i >= 128 {
					window = max(window, int(info.Snd_wnd))
				}
			})
		}
		return window
	}
	largest()
	release := kernelRelease(t)
	itself, asked := receiveLimits(roomWanted)
	most, usual, wide := widenReceive(tcp, roomWanted)
	close(widened)
	if wide != (asked > itself) || wide && (most != asked || usual <= 0 || usual >= most || itself > 0 && usual != itself) {
		t.Fatalf("widened %v, %d instead of %d; by itself %d, asked %d", wide, most, usual, itself, asked)
	}
	for _, buffer := range []int{512 << 10, 512 << 10, 2 << 20, 512 << 10} {
		if !holdReceive(tcp, buffer, roomWanted) {
			t.Fatal("the kernel refused the buffer")
		}
		if got := room(t, tcp); got != buffer {
			t.Fatalf("buffer %d, want %d", got, buffer)
		}
		if got := largest(); got > buffer {
			t.Fatalf("kernel %v: with a buffer of %d the server may send %d", release, buffer, got)
		}
	}
	t.Logf("kernel %v: widened %v (%d instead of %d)", release, wide, most, usual)
}

func kernelRelease(t *testing.T) (version [2]int) {
	t.Helper()
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Sscanf(unix.ByteSliceToString(name.Release[:]), "%d.%d", &version[0], &version[1]); err != nil {
		t.Fatal(err)
	}
	return version
}
