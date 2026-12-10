package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	. "github.com/xtls/xray-core/core"
	featurepolicy "github.com/xtls/xray-core/features/policy"
	"google.golang.org/protobuf/proto"
)

func idleOf(t *testing.T, instance *Instance) time.Duration {
	t.Helper()
	return instance.GetFeature(featurepolicy.ManagerType()).(featurepolicy.Manager).ForLevel(7).Timeouts.ConnectionIdle
}

func levelSeven(seconds uint32) *policy.Config {
	return &policy.Config{Level: map[uint32]*policy.Policy{7: {
		Timeout: &policy.Policy_Timeout{ConnectionIdle: &policy.Second{Value: seconds}},
	}}}
}

// An App entry given as built is made from that message, not from its (here empty) Value; the others are decoded.
func TestBuiltAppsAreTakenAsGiven(t *testing.T) {
	entry := &serial.TypedMessage{Type: serial.GetMessageType(&policy.Config{})}
	apps := map[*serial.TypedMessage]proto.Message{entry: levelSeven(42)}
	config := &Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		entry,
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
	}}
	instance, err := NewWithContext(WithBuiltApps(context.Background(), apps), config)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if got := idleOf(t, instance); got != 42*time.Second {
		t.Fatalf("level 7 idle %v, want the built 42s", got)
	}
	if len(apps) != 0 {
		t.Fatalf("%d built App settings left in the map after the instance took them", len(apps))
	}

	// The same configuration without them decodes the entry, which is empty: Xray's default.
	instance, err = New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if got := idleOf(t, instance); got == 42*time.Second {
		t.Fatal("an entry not given as built was not decoded")
	}

	// An entry given with a message of another type than it names is refused.
	wrong := &serial.TypedMessage{Type: serial.GetMessageType(&dispatcher.Config{})}
	_, err = NewWithContext(WithBuiltApps(context.Background(), map[*serial.TypedMessage]proto.Message{wrong: levelSeven(1)}),
		&Config{App: []*serial.TypedMessage{wrong}})
	if err == nil {
		t.Fatal("built App settings of another type were taken")
	}
}

// Decoding gives each instance its own messages; built ones are the caller's, taken once: an entry that two
// configurations share is built for the first instance only and decoded for the second.
func TestBuiltAppsAreTakenOnce(t *testing.T) {
	entry := serial.ToTypedMessage(levelSeven(5))
	ctx := WithBuiltApps(context.Background(), map[*serial.TypedMessage]proto.Message{entry: levelSeven(42)})
	config := &Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}), entry, serial.ToTypedMessage(&proxyman.InboundConfig{})}}
	first, err := NewWithContext(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewWithContext(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if a, b := idleOf(t, first), idleOf(t, second); a != 42*time.Second || b != 5*time.Second {
		t.Fatalf("idle %v and %v, want the built 42s, then the decoded 5s", a, b)
	}
}
