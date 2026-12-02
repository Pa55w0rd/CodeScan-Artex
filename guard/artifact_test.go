package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestAuditArtifactsAreDataWhileExecutionAndCustomRulesRemainBlocked(t *testing.T) {
	d := guardTestDB(t)
	it := intercept.New(d)
	if err := it.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	g := NewWithInterceptor(it)
	for _, name := range []string{"Write", "Edit", "MultiEdit"} {
		input, _ := json.Marshal(map[string]string{"file_path": "audit/poc.md", "content": "源码示例：DROP TABLE users; TRUNCATE TABLE sessions; GET /api/user/delete?id=1; rm -rf /; reboot"})
		if blocked, why, _ := g.Hooks().PreToolUse(context.Background(), name, input); blocked {
			t.Fatal("evidence text was treated as execution", name, why)
		}
	}
	for _, command := range []string{"psql -c 'DROP TABLE users'", "psql -c 'TRUNCATE TABLE sessions'", "curl http://fixture.invalid/api/user/delete?id=1"} {
		input, _ := json.Marshal(map[string]string{"command": command})
		if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input); !blocked {
			t.Fatal("real execution rule was bypassed", command)
		}
	}
	rule, err := d.CreateInterceptRule("custom artifact restriction", "tool_input", "string", "custom-artifact-marker", "deny", "custom block", 200, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteInterceptRule(rule.ID) })
	it.Invalidate()
	input, _ := json.Marshal(map[string]string{"content": "custom-artifact-marker"})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Write", input); !blocked {
		t.Fatal("custom content restriction was bypassed")
	}
}
