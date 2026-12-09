package geodata

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/geodata/strmatcher"
)

var fixedLists atomic.Bool

// SetFixedLists(true) tells this process that its lists are small and never reloaded: Rantau's engine writes its own
// lists into each configuration and has no geodata app. Matchers then keep no copy of their rules for Reload
// (the rules of a running core, thousands of sites and address blocks, are freed once its matchers are built),
// and building them runs no full garbage collections (strmatcher.NoPeakMemoryGC). Reload reloads nothing built
// after the call. Call it before any core is built; other users of this Xray copy keep upstream behavior, and
// SetFixedLists(false) returns to it (tests).
func SetFixedLists(on bool) {
	fixedLists.Store(on)
	strmatcher.NoPeakMemoryGC.Store(on)
}

// FixedLists reports whether fixed lists are set (SetFixedLists).
func FixedLists() bool { return fixedLists.Load() }
