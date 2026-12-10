package dns

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
)

// The debug log's rule text, which fixed lists (geodata.SetFixedLists) do not build.
func TestRuleTextWithFixedLists(t *testing.T) {
	rules, err := geodata.ParseDomainRules([]string{"domain:example.com"}, geodata.Domain_Domain)
	if err != nil {
		t.Fatal(err)
	}
	if text := ruleText(rules[0]); !strings.Contains(text, "example.com") {
		t.Fatalf("upstream rule text %q", text)
	}
	geodata.SetFixedLists(true)
	t.Cleanup(func() { geodata.SetFixedLists(false) })
	if text := ruleText(rules[0]); text != "" {
		t.Fatalf("fixed lists rule text %q", text)
	}
}

// Each rule's client is one number, and its text is kept only when rules have one (Rantau, 2026-12-10).
// TestPrioritizedDomain, TestLocalDomain and TestMultiMatchPrioritizedDomain pick clients through it.
func TestDomainMatcherInfos(t *testing.T) {
	rules, err := geodata.ParseDomainRules([]string{"domain:example.com", "domain:example.org"}, geodata.Domain_Domain)
	if err != nil {
		t.Fatal(err)
	}
	var upstream domainMatcherInfos
	upstream.add(0, rules[0])
	upstream.add(3, rules[1])
	if upstream.clients[0] != 0 || upstream.clients[1] != 3 || !strings.Contains(upstream.rule(1), "example.org") {
		t.Fatalf("upstream %v %q", upstream.clients, upstream.rules)
	}
	geodata.SetFixedLists(true)
	t.Cleanup(func() { geodata.SetFixedLists(false) })
	var fixed domainMatcherInfos
	fixed.add(0, rules[0])
	fixed.add(3, rules[1])
	if fixed.clients[0] != 0 || fixed.clients[1] != 3 || fixed.rule(1) != "" || fixed.rules != nil {
		t.Fatalf("fixed lists %v %q", fixed.clients, fixed.rules)
	}
}
