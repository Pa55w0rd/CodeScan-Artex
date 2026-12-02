package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAuditIncrementalStreamKeepsArgumentsAndExposesTruncation(t *testing.T) {
	for _, name := range []string{"save_audit_coverage", "save_finding_audit"} {
		for _, truncated := range []bool{false, true} {
			label := "complete"
			if truncated {
				label = "truncated"
			}
			t.Run(name+"/"+label, func(t *testing.T) {
				input := `{"expected_revision":1,"ledger_patch":{"source_revision":"v1","source_manifest_sha256":"read-hash"}}`
				schema := saveCoverageSchema()
				hint := "ledger_patch"
				if name == "save_finding_audit" {
					input = `{"finding_id":1,"expected_revision":1,"case_patch":{"poc":{"negative_control":"isolated"}}}`
					schema = saveFindingAuditSchema()
					hint = "case_patch"
				}
				if truncated {
					input = input[:len(input)-3]
				}
				requests, executions := 0, 0
				provider := &auditInputProvider{Provider: progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
					requests++
					if requests > 1 {
						return plannerText("结束")
					}
					mid := len(input) / 2
					return []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: "save", ToolName: name}, {Type: llm.SEToolInputJSON, Text: input[:mid]}, {Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 1}}, {Type: llm.SEToolInputJSON, Text: input[mid:]}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}}
				}}}
				base := actool.Build(actool.Spec{Name: name, Schema: schema, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					executions++
					return actool.Text("saved"), nil
				}})
				var failures []string
				_, _, err := captureRun(t.Context(), agentcore.Options{Provider: provider, Tools: []actool.CoreTool{&auditInputBoundary{CoreTool: base}}, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}, "保存本批增量", func(a db.Activity) {
					if a.Kind == "tool_result" && a.IsError {
						failures = append(failures, a.Detail)
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				if truncated {
					if executions != 0 || len(failures) != 1 || !strings.Contains(failures[0], "JSON 不完整") || !strings.Contains(failures[0], hint) {
						t.Fatal("truncation hidden or executed", executions, failures)
					}
				} else if executions != 1 || len(failures) > 0 {
					t.Fatal("valid interleaved arguments lost", executions, failures)
				}
			})
		}
	}
}
