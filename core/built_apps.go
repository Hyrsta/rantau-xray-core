package core

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/protobuf/proto"
)

// builtAppsKey carries the App settings a caller built in this process, see WithBuiltApps.
type builtAppsKey struct{}

type builtApps struct {
	mu   sync.Mutex
	apps map[*serial.TypedMessage]proto.Message
}

// WithBuiltApps hands NewWithContext App settings already built in this process: for an entry of config.App
// found in apps, the instance takes the message given here as it is, instead of decoding the entry's Value
// (which may be empty). A configuration built in code would otherwise be encoded into each TypedMessage and
// decoded again at once: for a configuration that writes thousands of routing and resolver rules (sites and
// address blocks) into itself, that round trip was most of the time and memory of building the instance.
//
// The messages become the instance's: the caller must not change them afterwards, and must not give the same
// message to two instances. Entries are taken once, and the instance lets go of the map when its App settings
// are built, so nothing is kept for the instance's lifetime. Other entries, inbounds and outbounds are decoded
// as before.
func WithBuiltApps(ctx context.Context, apps map[*serial.TypedMessage]proto.Message) context.Context {
	return context.WithValue(ctx, builtAppsKey{}, &builtApps{apps: apps})
}

// appSettings is an App entry's message: the one built in this process (WithBuiltApps), else the decoded entry.
func appSettings(ctx context.Context, entry *serial.TypedMessage) (proto.Message, error) {
	if built, ok := ctx.Value(builtAppsKey{}).(*builtApps); ok {
		built.mu.Lock()
		message, found := built.apps[entry]
		delete(built.apps, entry)
		built.mu.Unlock()
		if found {
			if message == nil || serial.GetMessageType(message) != entry.Type {
				return nil, errors.New("built App settings of another type than ", entry.Type)
			}
			return message, nil
		}
	}
	return entry.GetInstance()
}

// releaseBuiltApps drops what is left of the built App settings (WithBuiltApps), once the App settings are built.
func releaseBuiltApps(ctx context.Context) {
	if built, ok := ctx.Value(builtAppsKey{}).(*builtApps); ok {
		built.mu.Lock()
		built.apps = nil
		built.mu.Unlock()
	}
}
