package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type modelingTestProvider struct {
	calls int
	input json.RawMessage
	first llm.CompletionRequest
}

func (p *modelingTestProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		p.first = req
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "model-save", Name: "save_threat_model", Input: p.input}}}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("已保存基础模型，继续核验威胁假设")}}, "end_turn", llm.Usage{}, nil
}
func (p *modelingTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, fmt.Errorf("test expects non-streaming"))
	}
}

func TestModelingPlannerExecutesFoundationBeforeAuditing(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("modeling flow", "audit uploaded code", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err = d.Exec(`UPDATE tasks SET source_path='source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.EnsureThreatModeling(t.Context(), task.ID, root); err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(task.ExplorationID)
	if _, err = ts.AddIntent(map[string]any{"summary": "seed audit"}, 100, nil, "system"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": model})
	provider := &modelingTestProvider{input: input}
	planner := NewPlanner(provider, "fixture", workspace, nil, 0, 4)
	planner.SetNonStreaming(func() bool { return true })
	wakes := 0
	met, _, err := planner.Plan(t.Context(), task.ID, nil, ts, task.Goal, nil, nil, func() { wakes++ })
	if err != nil || met {
		t.Fatalf("modeling completed full audit or failed: met=%v err=%v", met, err)
	}
	if status, err := d.ThreatModelingStatus(t.Context(), task.ID); err != nil || status.State != "ready" {
		t.Fatal("planner did not save ready model", status, err)
	}
	if wakes != 1 {
		t.Fatal("planner failed to wake follow-up audit planning", wakes)
	}
	b, _ = json.Marshal(provider.first.Messages)
	if !strings.Contains(string(b), "强制前置阶段") || strings.Contains(string(b), "产出 0 意图=任务停摆") {
		t.Fatal("planner did not prioritize modeling over normal intent production")
	}
}

func TestModelingToolChecksFoundationAndProtectsSystemGoal(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("modeling", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err = d.Exec(`UPDATE tasks SET source_path='source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.EnsureThreatModeling(t.Context(), task.ID, root); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	wakes := 0
	ts.SetNotify(func() { wakes++ })
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	fullEntries := model.EntryPoints
	model.EntryPoints = nil
	// Remove references to absent entries too: this is a valid but partial draft.
	fullCoverage := model.ElementCoverage
	model.ElementCoverage = nil
	for _, c := range fullCoverage {
		if c.Kind != "entry_point" {
			model.ElementCoverage = append(model.ElementCoverage, c)
		}
	}
	in, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": model})
	result, err := ts.saveThreatModel().Call(t.Context(), in, nil)
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	if status, err := d.ThreatModelingStatus(t.Context(), task.ID); err != nil || status.State != "draft" {
		t.Fatal("draft released phase", status, err)
	}
	var goalID int64
	if err = d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='threat_modeling'`, task.ExplorationID).Scan(&goalID); err != nil {
		t.Fatal(err)
	}
	in, _ = json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": 1, "reason": "self approved"})
	result, err = ts.proveGoal().Call(t.Context(), in, nil)
	if err != nil || !result.IsError {
		t.Fatal("model approved its own phase", result, err)
	}
	model.EntryPoints = fullEntries
	model.ElementCoverage = fullCoverage
	in, _ = json.Marshal(map[string]any{"expected_revision": 1, "model": model})
	result, err = ts.saveThreatModel().Call(t.Context(), in, nil)
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	if status, err := d.ThreatModelingStatus(t.Context(), task.ID); err != nil || status.State != "ready" {
		t.Fatal(status, err)
	}
	if wakes != 2 {
		t.Fatal("saved modeling progress did not wake planner", wakes)
	}
}

func TestModelingSchemaUpgradesEditedDatabaseContract(t *testing.T) {
	base := (&ToolSet{}).saveThreatModel()
	legacy := DecorateTool(base, "operator description", obj(map[string]any{"model": obj(map[string]any{"scope": str("operator scope description")})}))
	tools := requireAuditCaseSchema([]actool.CoreTool{legacy})
	if !strings.HasPrefix(tools[0].Description(), "operator description") {
		t.Fatal("operator description overwritten")
	}
	b, _ := json.Marshal(tools[0].InputSchema())
	var schema struct {
		Properties map[string]struct{ Properties map[string]json.RawMessage }
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"methodology", "context", "entry_points", "control_reviews", "assumptions", "element_coverage"} {
		if len(schema.Properties["model"].Properties[key]) == 0 {
			t.Fatal("old database hid new model field", key)
		}
	}
	limit := func(key string) int {
		var a struct {
			Max int `json:"maxItems"`
		}
		if err := json.Unmarshal(schema.Properties["model"].Properties[key], &a); err != nil {
			t.Fatal(err)
		}
		return a.Max
	}
	if limit("coverage") < 6*limit("components") || limit("element_coverage") < 6*(limit("flows")+limit("boundaries")+limit("entry_points")) {
		t.Fatal("array limits make a complete six-category matrix impossible")
	}
}
