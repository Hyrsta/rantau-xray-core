package strmatcher

import (
	"runtime"
	"sync/atomic"
)

// NoPeakMemoryGC, when set, stops the full garbage collections run while matchers are built ("peak mem"). Those
// keep peak memory low while large geosite and geoip files load on small routers, but each blocks its caller for a
// whole collection. Rantau's engine builds small lists of its own at every connect and sets it through
// geodata.SetFixedLists; other users of this Xray copy keep the collections.
var NoPeakMemoryGC atomic.Bool

// PeakMemoryGC runs a full collection unless NoPeakMemoryGC is set.
func PeakMemoryGC() {
	if !NoPeakMemoryGC.Load() {
		runtime.GC()
	}
}
