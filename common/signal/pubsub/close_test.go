package pubsub

import "testing"

// A closed subscriber leaves its service at once (Rantau, 2026-12-09): there is no sweep every 30 s to wake an
// idle process after each burst of DNS lookups, and nothing is kept for a closed one.
func TestCloseTakesTheSubscriberOff(t *testing.T) {
	s := NewService()
	a, b, other := s.Subscribe("name"), s.Subscribe("name"), s.Subscribe("other")
	a.Close()
	if got := len(s.subs["name"]); got != 1 {
		t.Fatalf("%d subscribers to name after one of two closed", got)
	}
	s.Publish("name", 1)
	if v := <-b.Wait(); v != 1 {
		t.Fatalf("the one left got %v", v)
	}
	select {
	case v := <-a.Wait():
		t.Fatalf("the closed one got %v", v)
	default:
	}
	b.Close()
	b.Close() // twice is fine
	if _, ok := s.subs["name"]; ok {
		t.Fatal("name still listed with no subscribers")
	}
	s.Publish("other", 2)
	if v := <-other.Wait(); v != 2 {
		t.Fatalf("other got %v", v)
	}
	other.Close()
	if len(s.subs) != 0 {
		t.Fatalf("%d names left", len(s.subs))
	}
}

func TestCloseInAnyOrderKeepsTheRest(t *testing.T) {
	s := NewService()
	subs := []*Subscriber{s.Subscribe("n"), s.Subscribe("n"), s.Subscribe("n"), s.Subscribe("n")}
	for _, i := range []int{2, 0, 3} {
		subs[i].Close()
	}
	if got := s.subs["n"]; len(got) != 1 || got[0] != subs[1] {
		t.Fatalf("left %v, want only the second", got)
	}
}
