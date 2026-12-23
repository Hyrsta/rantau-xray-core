package bytespool

import (
	"sync"
	"unsafe"
)

// The pools keep the first byte of each array rather than a slice of it: a pointer goes into a sync.Pool as it is,
// while a slice is copied to the heap first, one allocation at every Free and every Buffer released. Every pool's
// arrays are at least its size (Rantau, 2026-12-10).
func createAllocFunc(size int32) func() interface{} {
	return func() interface{} {
		return unsafe.SliceData(make([]byte, size))
	}
}

// The following parameters controls the size of buffer pools.
// There are numPools pools. Starting from 2k size, the size of each pool is sizeMulti of the previous one.
// Package buf is guaranteed to not use buffers larger than the largest pool.
// Other packets may use larger buffers.
const (
	numPools  = 4
	sizeMulti = 4
)

var (
	pool     [numPools]sync.Pool
	poolSize [numPools]int32
)

func init() {
	size := int32(2048)
	for i := 0; i < numPools; i++ {
		pool[i] = sync.Pool{
			New: createAllocFunc(size),
		}
		poolSize[i] = size
		size *= sizeMulti
	}
}

// GetPool returns a sync.Pool that generates bytes array with at least the given size.
// It may return nil if no such pool exists. What it holds is a *byte, the first of an array of the pool's
// size: Alloc and Free take and give them as slices.
//
// xray:api:stable
func GetPool(size int32) *sync.Pool {
	for idx, ps := range poolSize {
		if size <= ps {
			return &pool[idx]
		}
	}
	return nil
}

// Alloc returns a byte slice with at least the given size. Minimum size of returned slice is 2048.
//
// xray:api:stable
func Alloc(size int32) []byte {
	for idx, ps := range poolSize {
		if size <= ps {
			return unsafe.Slice(pool[idx].Get().(*byte), ps)
		}
	}
	return make([]byte, size)
}

// Free puts a byte slice into the internal pool.
//
// xray:api:stable
func Free(b []byte) {
	size := int32(cap(b))
	for i := numPools - 1; i >= 0; i-- {
		if size >= poolSize[i] {
			pool[i].Put(unsafe.SliceData(b[:cap(b)]))
			return
		}
	}
}
