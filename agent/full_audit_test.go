package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func TestFullAuditPlannerKeepsAuditToolsAndOpenGoalAfterModeling(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("full flow", "在同一任务先建模再审计", db.TaskCreateOptions{TaskMode: audit.ModeFullAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.EnsureThreatModeling(t.Context(), task.ID, root); err != nil {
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
	planner := NewPlanner(provider, "fixture", workspace, nil, 200000, 4)
	planner.SetNonStreaming(func() bool { return true })
	met, _, err := planner.Plan(t.Context(), task.ID, nil, d.Exploration(task.ExplorationID), task.Goal, nil, nil)
	if err != nil || met {
		t.Fatal("foundation ended full audit", met, err)
	}
	tools := map[string]bool{}
	for _, tool := range provider.first.Tools {
		tools[tool.Name] = true
	}
	if !tools["add_intent"] || !tools["save_audit_coverage"] || !tools["save_threat_model"] {
		t.Fatal("full audit inherited standalone tool restrictions", tools)
	}
	request, _ := json.Marshal(provider.first.Messages)
	if !strings.Contains(string(request), "完整审计任务") {
		t.Fatal("missing full-flow instructions")
	}
	status, err := d.ThreatModelingStatus(t.Context(), task.ID)
	if err != nil || status.TaskMode != audit.ModeFullAudit || status.State != "ready" {
		t.Fatal(status, err)
	}
	if open, err := d.Exploration(task.ExplorationID).HasOpenGoal(); err != nil || !open {
		t.Fatal("audit goal closed with modeling", open, err)
	}
	gate, err := d.Exploration(task.ExplorationID).AuditDelivery(t.Context(), task.ID, root)
	if err != nil || gate.Ready {
		t.Fatal("full audit completed without audit ledger", gate, err)
	}
}
