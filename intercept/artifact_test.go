package intercept

import (
	"regexp"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestArtifactScopeDoesNotExemptEditedBuiltinOrToolRules(t *testing.T) {
	pattern := `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`
	rule := compiledRule{InterceptRule: db.InterceptRule{Name: "[内置] SQL DROP DATABASE / TABLE / SCHEMA", MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern, Action: "deny"}, re: regexp.MustCompile(pattern)}
	input := []byte(`{"content":"DROP TABLE users"}`)
	if ruleMatches(rule, "Write", input) {
		t.Fatal("default execution pattern matched artifact text")
	}
	if !ruleMatches(rule, "Bash", input) {
		t.Fatal("execution pattern was disabled")
	}
	rule.Pattern = "operator-marker"
	rule.re = regexp.MustCompile(rule.Pattern)
	if !ruleMatches(rule, "Write", []byte(`{"content":"operator-marker"}`)) {
		t.Fatal("operator-edited built-in was bypassed")
	}
	rule.MatchTarget = "tool_name"
	rule.Pattern = "Write"
	rule.re = regexp.MustCompile(rule.Pattern)
	if !ruleMatches(rule, "Write", []byte(`{}`)) {
		t.Fatal("tool-name restriction was bypassed")
	}
}
