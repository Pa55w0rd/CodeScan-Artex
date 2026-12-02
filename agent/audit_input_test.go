package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Exercise the real Anthropic parser -> provider guard -> Norma executor, not
// just an accumulator. An interleaved usage frame used to finalize partial JSON.
func TestAuditInputStreamPreservesErrorsAndInterleavedArguments(t *testing.T) {
	for _, name := range []string{"valid_interleaved", "truncated", "empty_object"} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				send := func(v any) { b, _ := json.Marshal(v); fmt.Fprintf(w, "data: %s\n\n", b) }
				if requests.Add(1) > 1 {
					send(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "结束测试"}})
					send(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}})
					return
				}
				send(map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "tool_use", "id": "save-fixture", "name": "save_threat_model", "input": map[string]any{}}})
				parts := []string{`{"expected_revision":0,`, `"model_path":"audit/model.json"}`}
				if name == "truncated" {
					parts = []string{`{"expected_revision":0,"model":`}
				}
				if name == "empty_object" {
					parts = []string{`{}`}
				}
				for i, part := range parts {
					send(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": part}})
					if i == 0 {
						send(map[string]any{"type": "message_delta", "usage": map[string]any{"output_tokens": 1}, "delta": map[string]any{}})
					}
				}
				stop := "tool_use"
				if name == "truncated" {
					stop = "max_tokens"
				}
				send(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop}})
				send(map[string]any{"type": "message_stop"})
			}))
			defer srv.Close()
			provider, err := (Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "test", Model: "fixture"}).NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			base := actool.Build(actool.Spec{Name: "save_threat_model", Schema: saveThreatModelSchema(), Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				calls++
				return actool.Text("saved"), nil
			}})
			tool := guardPanic(&auditInputBoundary{CoreTool: base})
			var errors []string
			_, _, err = captureRun(t.Context(), agentcore.Options{Provider: provider, Tools: []actool.CoreTool{tool}, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}, "保存本地测试模型", func(a db.Activity) {
				if a.Kind == "tool_result" && a.IsError {
					errors = append(errors, a.Detail)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if name == "valid_interleaved" {
				if calls != 1 || len(errors) != 0 {
					t.Fatalf("complete JSON was lost: calls=%d errors=%v", calls, errors)
				}
			} else {
				if calls != 0 || len(errors) == 0 {
					t.Fatal("malformed input executed handler", calls, errors)
				}
				if !strings.Contains(errors[0], "model_path") {
					t.Fatal("error omitted recovery", errors)
				}
				if name == "truncated" && !strings.Contains(errors[0], invalidAuditJSONKey) && !strings.Contains(errors[0], "JSON 不完整") {
					t.Fatal("truncation hidden as empty args", errors)
				}
			}
		})
	}
}

func TestAuditInputModelFileConfinementAndValidation(t *testing.T) {
	workspace := t.TempDir()
	taskDir := filepath.Join(workspace, "tasks", "41")
	if err := os.MkdirAll(filepath.Join(taskDir, "audit"), 0700); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{auditWorkspace: workspace, taskID: 41}
	valid := filepath.Join(taskDir, "audit", "model.json")
	if err := os.WriteFile(valid, []byte(`{"schema_version":"artex-audit/v1","scope":"test","source_revision":"v1","components":[{"id":"app","name":"app","kind":"process"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"audit/model.json", valid} {
		b, err := ts.readModelFile(path)
		if err != nil {
			t.Fatal(err)
		}
		m, err := decodeThreatModel(b)
		if err != nil || m.Validate() != nil {
			t.Fatal(m, err)
		}
	}
	for _, path := range []string{"../outside.json", filepath.Join(t.TempDir(), "outside.json"), "audit"} {
		if _, err := ts.readModelFile(path); err == nil {
			t.Fatal("escaped/non-file path accepted", path)
		}
	}
	t.Run("symlink_escape", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(taskDir, "audit", "link.json")); err != nil {
			t.Skip("platform does not permit symlinks")
		}
		if _, err := ts.readModelFile("audit/link.json"); err == nil {
			t.Fatal("symlink escaped task directory")
		}
	})
	if err := os.WriteFile(valid, []byte(`{"components":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.readModelFile("audit/model.json"); err == nil {
		t.Fatal("partial file accepted")
	}
	if err := os.WriteFile(valid, []byte(strings.Repeat(" ", maxModelInput+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.readModelFile("audit/model.json"); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestAuditInputFileSaveKeepsCASAndRejectsEmptyArguments(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("model file", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`UPDATE tasks SET source_path='source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(root), "model.json")
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	tools := requireAuditCaseSchema([]actool.CoreTool{DecorateTool(ts.saveThreatModel(), "custom", obj(map[string]any{"model": threatModelSchema()}, "expected_revision", "model"))})
	tool := guardPanic(&auditInputBoundary{CoreTool: tools[0]})
	for _, bad := range []string{`{}`, `{"model_path":"model.json"}`, `{"expected_revision":null,"model_path":"model.json"}`, `{"expected_revision":0}`, `{"expected_revision":0,"model":{},"model_path":"model.json"}`} {
		r, err := tool.Call(t.Context(), json.RawMessage(bad), nil)
		if err != nil || !r.IsError {
			t.Fatal("invalid input accepted", bad, r, err)
		}
	}
	if rs, err := d.AuditHistory(t.Context(), task.ID, 0); err != nil || len(rs) != 0 {
		t.Fatal("failed args changed model", rs, err)
	}
	r, err := tool.Call(t.Context(), json.RawMessage(`{"expected_revision":0,"model_path":"model.json"}`), nil)
	if err != nil || r.IsError {
		t.Fatal(r, err)
	}
	var saved struct {
		Record audit.Record `json:"record"`
		Gaps   []string     `json:"gaps"`
	}
	if err = json.Unmarshal([]byte(blocksText(r.Content)), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Record.Revision != 1 || len(saved.Record.Document) > 0 && string(saved.Record.Document) != "null" {
		t.Fatal("receipt leaked full model or revision", saved.Record)
	}
	r, err = tool.Call(t.Context(), json.RawMessage(`{"expected_revision":0,"model_path":"model.json"}`), nil)
	if err != nil || r.IsError {
		t.Fatal("identical retry lost idempotency", r, err)
	}
	var m audit.ThreatModel
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m.Scope += " changed"
	b, _ = json.Marshal(m)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	r, err = tool.Call(t.Context(), json.RawMessage(`{"expected_revision":0,"model_path":"model.json"}`), nil)
	if err != nil || !r.IsError {
		t.Fatal("file mode bypassed revision CAS", r, err)
	}
}
