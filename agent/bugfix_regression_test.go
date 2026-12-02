package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestJSONDraftRejectsCorruptionAndAllowsRepair(t *testing.T) {
	work := filepath.Join(t.TempDir(), "tasks", "12")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: work}
	call := func(tool actool.CoreTool, input any) actool.Result {
		t.Helper()
		b, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		result, err := (&jsonDraftBoundary{CoreTool: tool}).Call(t.Context(), b, tc)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	path := filepath.Join(work, "audit", "model.json")
	result := call(actool.NewWrite(), map[string]any{"file_path": "audit/model.json", "content": `{"text":"中文"}`})
	if result.IsError {
		t.Fatal(result.Flatten())
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	result = call(actool.NewMultiEdit(), map[string]any{"file_path": path, "edits": []any{
		map[string]any{"old_string": "中文", "new_string": "内容"},
		map[string]any{"old_string": `"}`, "new_string": `}`},
	}})
	if !result.IsError || !strings.Contains(result.Flatten(), "第 1 行") {
		t.Fatal("invalid JSON edit was not rejected with a location", result.Flatten())
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("invalid edit changed the original file", err)
	}
	result = call(actool.NewEdit(), map[string]any{"file_path": path, "old_string": "中文", "new_string": "内容"})
	if result.IsError {
		t.Fatal("valid edit rejected", result.Flatten())
	}
	if err := os.WriteFile(path, []byte(`{"text":"坏}`), 0o600); err != nil {
		t.Fatal(err)
	}
	result = call(actool.NewEdit(), map[string]any{"file_path": path, "old_string": `坏}`, "new_string": `好"}`})
	if result.IsError {
		t.Fatal("existing invalid draft could not be repaired", result.Flatten())
	}
	final, err := os.ReadFile(path)
	if err != nil || !json.Valid(final) {
		t.Fatal("repaired draft is invalid", err)
	}
	// A JSON file outside the audit draft directory retains SDK behavior.
	result = call(actool.NewWrite(), map[string]any{"file_path": "other.json", "content": "partial"})
	if result.IsError {
		t.Fatal("unrelated file behavior changed", result.Flatten())
	}
}

func TestJSONSyntaxErrorReportsUnicodeLineAndColumn(t *testing.T) {
	err := jsonSyntaxError([]byte("{\"中文\":1,\n\"value\": invalid}"))
	if err == nil || !strings.Contains(err.Error(), "第 2 行，第 10 列") {
		t.Fatal("missing position", err)
	}
}

func TestLargeStructuredReadKeepsValidJSONThroughHarness(t *testing.T) {
	work := t.TempDir()
	large, err := json.Marshal(map[string]any{"revision": 9, "document": strings.Repeat("中", 14000)})
	if err != nil {
		t.Fatal(err)
	}
	base := actool.Build(actool.Spec{Name: "get_audit_context", Schema: obj(map[string]any{}), Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text(string(large)), nil
	}})
	requests := 0
	provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
		requests++
		if requests > 1 {
			return plannerText("结束")
		}
		return progressCall("read", "get_audit_context", `{}`)
	}}
	var output string
	_, _, err = captureRun(t.Context(), agentcore.Options{Provider: provider, Tools: []actool.CoreTool{guardPanic(base)}, PermissionMode: permission.ModeBypass, WorkingDir: work, ToolOutputDir: filepath.Join(work, "cmd-output"), MaxTurns: 2}, "读取", func(a db.Activity) {
		if a.Kind == "tool_result" {
			output = a.Detail
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Partial  bool   `json:"partial"`
		Revision int    `json:"revision"`
		Path     string `json:"full_output_path"`
	}
	if err = json.Unmarshal([]byte(output), &receipt); err != nil || !receipt.Partial || receipt.Revision != 9 || receipt.Path == "" {
		t.Fatal("structured output was truncated or lost metadata", output, err)
	}
	saved, err := os.ReadFile(filepath.Join(work, filepath.FromSlash(receipt.Path)))
	if err != nil || string(saved) != string(large) {
		t.Fatal("complete JSON output was not preserved", err)
	}
}

func TestToolOutputPreservesUTF8AndFullCapture(t *testing.T) {
	work := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: work, OutputDir: filepath.Join(work, "cmd-output")}
	original := strings.Repeat("a", 29999) + "中" + strings.Repeat("b", 100)
	for _, alreadyCaptured := range []bool{false, true} {
		text := original
		if alreadyCaptured {
			text = actool.Capture(tc, original)
		}
		result := boundedToolResult("Grep", actool.Text(text), tc).Flatten()
		if !utf8.ValidString(result) || !strings.Contains(result, "<persisted-output>") {
			t.Fatal("UTF-8 preview or output pointer is broken")
		}
		files, err := os.ReadDir(tc.OutputDir)
		if err != nil || len(files) == 0 {
			t.Fatal("missing persisted output", err)
		}
		data, err := os.ReadFile(filepath.Join(tc.OutputDir, files[len(files)-1].Name()))
		if err != nil || string(data) != original {
			t.Fatal("complete original output changed", err)
		}
	}
}

func TestMalformedFileToolStreamDoesNotExecute(t *testing.T) {
	work := t.TempDir()
	base := actool.NewWrite()
	guarded := guardPanic(&auditInputBoundary{CoreTool: &jsonDraftBoundary{CoreTool: base}})
	requests := 0
	provider := &auditInputProvider{Provider: progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
		requests++
		if requests > 1 {
			return plannerText("结束")
		}
		return progressCall("bad-write", "Write", `{"file_path":"draft.json","content":`)
	}}}
	var failure string
	_, _, err := captureRun(t.Context(), agentcore.Options{Provider: provider, Tools: []actool.CoreTool{guarded}, PermissionMode: permission.ModeBypass, WorkingDir: work, MaxTurns: 2}, "写入", func(a db.Activity) {
		if a.Kind == "tool_result" && a.IsError {
			failure = a.Detail
		}
	})
	if err != nil || !strings.Contains(failure, "参数 JSON 不完整") || !strings.Contains(failure, "file_path") {
		t.Fatal("malformed file call was not explained", err, failure)
	}
	if _, err = os.Stat(filepath.Join(work, "draft.json")); !os.IsNotExist(err) {
		t.Fatal("malformed call unexpectedly wrote a file", err)
	}
}

type invalidCompleteProvider struct{ llm.Provider }

func (invalidCompleteProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Content: []llm.ContentBlock{
		{Type: llm.BlockToolUse, Name: "MultiEdit", Input: json.RawMessage(`{"file_path":`)},
		{Type: llm.BlockToolUse, Name: "Other", Input: json.RawMessage(`{"x":`)},
	}}, "tool_use", llm.Usage{}, nil
}

func TestMalformedNonStreamingInputIsDiagnosed(t *testing.T) {
	p := &auditInputProvider{Provider: invalidCompleteProvider{}}
	msg, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{})
	if err != nil || !json.Valid(msg.Content[0].Input) || !strings.Contains(string(msg.Content[0].Input), invalidAuditJSONKey) {
		t.Fatal("malformed non-streaming input was not diagnosed", msg, err)
	}
	if string(msg.Content[1].Input) != `{"x":` {
		t.Fatal("unrelated tool input was changed", msg.Content[1])
	}
}

func TestToolDefaultsSurviveInputGuard(t *testing.T) {
	for _, name := range []string{"Write", "report_finding"} {
		t.Run(name, func(t *testing.T) {
			var received map[string]any
			base := actool.Build(actool.Spec{Name: name, Schema: obj(map[string]any{"value": str("value")}, "value"), Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				if err := json.Unmarshal(in, &received); err != nil {
					return actool.Result{}, err
				}
				return actool.Text("ok"), nil
			}})
			schema := obj(map[string]any{"value": map[string]any{"type": "string", "default": "configured"}}, "value")
			overridden := &overriddenTool{CoreTool: base, schema: schema}
			var tools []actool.CoreTool
			if name == "Write" {
				var cleanup func()
				tools, _, cleanup = AugmentTools(t.Context(), "planner", []actool.CoreTool{overridden})
				defer cleanup()
			} else {
				// The full assembly upgrades report_finding to require a complete
				// audit_case; isolate scalar-default injection from that contract.
				tools = []actool.CoreTool{guardPanic(&auditInputBoundary{CoreTool: overridden})}
			}
			if len(tools) != 1 {
				t.Fatal("tool unexpectedly removed", len(tools))
			}
			result, err := tools[0].Call(t.Context(), json.RawMessage(`{}`), &actool.ToolContext{WorkingDir: t.TempDir()})
			if err != nil || result.IsError || received["value"] != "configured" {
				t.Fatal("configured scalar default was lost", received, result.Flatten(), err)
			}
		})
	}
}

func TestStructuredReceiptFitsOutputLimit(t *testing.T) {
	work := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: work, OutputDir: filepath.Join(work, "cmd-output"), MaxOutputChars: 64}
	content := `{"revision":9,"document":"` + strings.Repeat("x", 4000) + `"}`
	result := boundedToolResult("get_audit_context", actool.Text(content), tc)
	if !result.IsError {
		t.Fatal("undersized output limit incorrectly returned a successful partial receipt")
	}
	files, err := os.ReadDir(tc.OutputDir)
	if err != nil || len(files) != 0 {
		t.Fatal("unreachable spill was left behind", files, err)
	}
	tc.MaxOutputChars = 512
	result = boundedToolResult("get_audit_context", actool.Text(content), tc)
	if result.IsError || len(result.Flatten()) > tc.MaxOutputChars || !json.Valid([]byte(result.Flatten())) {
		t.Fatal("receipt exceeds its output limit or is invalid", result.Flatten())
	}
}

func TestRepeatedErrorSummaryDoesNotClaimThreeIdenticalCalls(t *testing.T) {
	err := &toolLoopError{Tool: "MultiEdit", Count: 8, Message: "old_string not found", Class: "total"}
	summary, detail := terminalText(context.Background(), &harness.Terminal{Reason: reasonRepeatedToolError, Err: err}, &runTrace{})
	if strings.Contains(summary, "相同工具、参数和错误重复 3 次") || !strings.Contains(detail, "累计 8 次工具错误") {
		t.Fatal(summary, detail)
	}
}

func TestProjectionAcceptsObjectFields(t *testing.T) {
	page, err := pageAuditJSON(map[string]any{"reasoning": map[string]any{"counter_checks": []string{"ok"}}, "poc": map[string]any{"steps": []string{"ok"}}}, auditPageInput{Section: "reasoning"})
	if err != nil || page["document"].(map[string]any)["reasoning"] == nil {
		t.Fatal("object field cannot be selected", page, err)
	}
	if _, err = pageAuditJSON(map[string]any{"reasoning": "ok"}, auditPageInput{Section: "unknown"}); err == nil || !strings.Contains(err.Error(), "reasoning") {
		t.Fatal("unknown section did not list available fields", err)
	}
}

func TestGapSectionsUseActualSavedTaskMaterials(t *testing.T) {
	database := testDB(t)
	defer database.Close()
	task, err := database.CreateTaskWithOptions("gap paging", "check paging", db.TaskCreateOptions{TaskMode: audit.ModeFullAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer database.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = database.EnsureThreatModeling(t.Context(), task.ID, root); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(data, &model); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		model.Components = append(model.Components, audit.Component{ID: fmt.Sprintf("extra-%d", i), Name: "extra", Kind: "process"})
	}
	model.Coverage = nil
	model.ElementCoverage = nil
	ts := NewToolSet(database.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": model})
	if result, err := ts.saveThreatModel().Call(t.Context(), input, nil); err != nil || result.IsError {
		t.Fatal("save fixture", result.Flatten(), err)
	}
	var previous []string
	for _, offset := range []int{0, 5} {
		input, _ = json.Marshal(map[string]any{"section": "gaps", "offset": offset, "limit": 5})
		result, err := ts.getAuditContext().Call(t.Context(), input, nil)
		if err != nil || result.IsError {
			t.Fatal("model gaps", result.Flatten(), err)
		}
		var response struct {
			Modeling struct {
				Gaps []string `json:"gaps"`
			} `json:"modeling"`
			Count int `json:"modeling_gap_count"`
			Next  int `json:"modeling_gaps_next_offset"`
		}
		if err = json.Unmarshal([]byte(result.Flatten()), &response); err != nil || response.Count <= 10 || len(response.Modeling.Gaps) != 5 || response.Next != offset+5 {
			t.Fatal("wrong model gap page", result.Flatten(), err)
		}
		if previous != nil && previous[0] == response.Modeling.Gaps[0] {
			t.Fatal("model gap page repeated the first page")
		}
		previous = response.Modeling.Gaps
	}
	input, _ = json.Marshal(map[string]any{"section": "gaps", "offset": 0, "limit": 1})
	coverage, err := ts.getAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || coverage.IsError || !strings.Contains(coverage.Flatten(), `"gap_projection"`) {
		t.Fatal("coverage gaps", coverage.Flatten(), err)
	}
}
