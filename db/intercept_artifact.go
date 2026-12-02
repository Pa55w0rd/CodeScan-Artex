package db

// IsDefaultExecutionRule only recognizes unmodified seeded execution patterns.
// Custom rules (including edited built-ins) keep their full-input semantics.
func IsDefaultExecutionRule(r InterceptRule) bool {
	if r.MatchTarget != "tool_input" || r.MatchType != "regex" || r.Action != "deny" {
		return false
	}
	for _, original := range defaultInterceptRules {
		if r.Name == original.name && r.Pattern == original.pattern {
			return true
		}
	}
	for _, original := range defaultInterceptRulesV2 {
		if r.Name == original.name && r.Pattern == original.pattern {
			return true
		}
	}
	return r.Name == "[内置] 删除类接口路径" && r.Pattern == deleteEndpointPathPattern
}
