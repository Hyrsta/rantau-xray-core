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
