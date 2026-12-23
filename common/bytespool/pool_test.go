package bytespool

import "testing"

// A slice put into a sync.Pool is copied to the heap first; the pools keep a pointer instead, so that giving one
// back allocates nothing (Rantau, 2026-12-10)
func TestFreeAllocatesNothing(t *testing.T) {
	for _, size := range []int32{100, 2048, 8192, 30000, 131072} {
		Free(Alloc(size)) // the pool's first
		if n := testing.AllocsPerRun(1000, func() { Free(Alloc(size)) }); n != 0 {
			t.Errorf("Alloc and Free of %d bytes: %v allocations, want 0", size, n)
		}
	}
}

func TestAllocIsThePoolsSize(t *testing.T) {
	for _, c := range []struct{ size, want int32 }{{1, 2048}, {2048, 2048}, {2049, 8192}, {8192, 8192}, {131072, 131072}, {131073, 131073}} {
		b := Alloc(c.size)
		if int32(len(b)) != c.want || int32(cap(b)) != c.want {
			t.Errorf("Alloc(%d): len %d cap %d, want %d", c.size, len(b), cap(b), c.want)
		}
		Free(b)
	}
	// a larger slice given back to a smaller pool, or part of one, comes out at that pool's size
	big := make([]byte, 10000)
	Free(big[100:])
	for i := 0; i < 10; i++ {
		if b := Alloc(8192); len(b) != 8192 || cap(b) != 8192 {
			t.Fatalf("after a larger slice was given back: len %d cap %d", len(b), cap(b))
		}
	}
	Free(nil) // nothing to keep
	Free(make([]byte, 0, 100))
}
