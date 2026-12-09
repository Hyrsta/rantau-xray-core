package geodata

import (
	"net"
	"runtime"
	"testing"
)

// withFixedLists runs the test with SetFixedLists in effect and restores upstream behavior after it.
func withFixedLists(t *testing.T) {
	t.Helper()
	SetFixedLists(true)
	t.Cleanup(func() { SetFixedLists(false) })
}

func cidrRules(t *testing.T, blocks ...string) []*IPRule {
	t.Helper()
	rules, err := ParseIPRules(blocks)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// Upstream keeps each matcher's rules for Reload; fixed lists keep none, and the matcher works the same.
func TestFixedListsKeepNoRules(t *testing.T) {
	rules := cidrRules(t, "10.0.0.0/8")
	upstream, err := IPReg.BuildIPMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	if upstream.(*DynamicIPMatcher).rules == nil {
		t.Fatal("upstream: the rules are kept for Reload")
	}
	domains, err := ParseDomainRules([]string{"domain:example.com"}, Domain_Domain)
	if err != nil {
		t.Fatal(err)
	}

	withFixedLists(t)
	fixed, err := IPReg.BuildIPMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.(*DynamicIPMatcher).rules != nil {
		t.Fatal("fixed lists: rules kept")
	}
	if !fixed.Match(net.ParseIP("10.1.2.3")) || fixed.Match(net.ParseIP("11.1.2.3")) {
		t.Fatal("fixed lists: the matcher changed")
	}
	names, err := DomainReg.BuildDomainMatcher(domains)
	if err != nil {
		t.Fatal(err)
	}
	if names.(*DynamicDomainMatcher).rules != nil {
		t.Fatal("fixed lists: domain rules kept")
	}
	if !names.MatchAny("www.example.com") || names.MatchAny("example.org") {
		t.Fatal("fixed lists: the domain matcher changed")
	}
	if err := IPReg.Reload(); err != nil {
		t.Fatalf("Reload with matchers that keep no rules: %v", err)
	}
	if err := DomainReg.Reload(); err != nil {
		t.Fatalf("Reload with matchers that keep no rules: %v", err)
	}
}

// With fixed lists the same blocks build one set, however many rules carry them; other blocks their own.
func TestFixedListsShareEqualBlocks(t *testing.T) {
	f := newIPSetFactory()
	parse := func(blocks ...string) []*CIDR {
		var cidrs []*CIDR
		for _, r := range cidrRules(t, blocks...) {
			cidrs = append(cidrs, r.Value.(*IPRule_Custom).Custom.Cidr)
		}
		return cidrs
	}
	a1, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "36.0.0.0/8"))
	a2, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "36.0.0.0/8"))
	if a1 == a2 {
		t.Fatal("upstream: each rule builds its own set")
	}

	withFixedLists(t)
	b1, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "36.0.0.0/8"))
	b2, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "36.0.0.0/8"))
	other, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "36.0.0.0/9"))
	v6, _ := f.CreateFromCIDRs(parse("1.0.1.0/24", "2400:3200::/32"))
	if b1 != b2 {
		t.Fatal("fixed lists: equal blocks built twice")
	}
	if other == b1 || v6 == b1 || v6 == other {
		t.Fatal("fixed lists: different blocks share a set")
	}
	match := func(set *IPSet, ip string) bool {
		return (&HeuristicIPMatcher{ipset: set}).Match(net.ParseIP(ip))
	}
	if !match(b1, "36.200.0.1") || match(other, "36.200.0.1") || !match(v6, "2400:3200::1") {
		t.Fatal("fixed lists: a shared set matches the wrong addresses")
	}
}

// Building matchers runs full collections upstream ("peak mem") and none with fixed lists.
func TestFixedListsRunNoCollections(t *testing.T) {
	build := func() uint32 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := IPReg.BuildIPMatcher(cidrRules(t, "10.0.0.0/8", "192.168.0.0/16")); err != nil {
			t.Fatal(err)
		}
		domains, _ := ParseDomainRules([]string{"domain:example.com", "full:www.example.org"}, Domain_Domain)
		if _, err := DomainReg.BuildDomainMatcher(domains); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.NumForcedGC - before.NumForcedGC
	}
	if n := build(); n == 0 {
		t.Fatal("upstream: no collections while building")
	}
	withFixedLists(t)
	if n := build(); n != 0 {
		t.Fatalf("fixed lists: %d collections while building", n)
	}
}
