package db

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestTaskModesPersistAndPreserveLegacyDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	for _, mode := range []string{"", audit.ModeFullAudit, audit.ModeCodeAudit, audit.ModeThreatModel} {
		task, err := d.CreateTaskWithOptions("mode fixture", "mode goal", TaskCreateOptions{TaskMode: mode, SourcePath: "source"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.DeleteTask(task.ID) })
		want := mode
		if want == "" {
			want = audit.ModeLegacy
		}
		reloaded, err := d.GetTask(task.ID)
		if err != nil || reloaded.TaskMode != want {
			t.Fatal(reloaded, err)
		}
		s, err := d.EnsureThreatModeling(t.Context(), task.ID)
		if err != nil || s.TaskMode != want || s.Required == (want == audit.ModeCodeAudit) {
			t.Fatal(s, err)
		}
		if mode == audit.ModeThreatModel {
			if _, err = d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "must not launch audit"}, 5, nil, "planner"); err == nil {
				t.Fatal("model-only task accepted audit intent")
			}
			goals, err := d.EnsureGoalDecomposition(t.Context(), task.ID)
			if err != nil || goals.State != "not_required" {
				t.Fatal("model task decomposed audit goals", goals, err)
			}
			var count int
			if err = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID).Scan(&count); err != nil || count != 1 {
				t.Fatalf("model task contains audit goals: %d %v", count, err)
			}
		}
	}
	if _, err = d.CreateTaskWithOptions("invalid", "goal", TaskCreateOptions{TaskMode: "invalid"}); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestCaseModeComesFromOwningTask(t *testing.T) {
	d, task, f, c := auditDBFixture(t)
	c.TaskMode = audit.ModeCodeAudit
	r, err := d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 1, &c, "worker")
	if err != nil {
		t.Fatal(err)
	}
	var saved audit.Case
	if err = json.Unmarshal(r.Document, &saved); err != nil || saved.TaskMode != "" {
		t.Fatal("legacy task accepted model-provided bypass", saved.TaskMode, err)
	}
	if _, err = d.Exec(`UPDATE tasks SET task_mode='code_audit' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.ThreatIDs = nil
	c.ThreatModel = nil
	c.ThreatModelHash = ""
	r, err = d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", r.Revision, &c, "worker")
	if err != nil {
		t.Fatal(err)
	}
	saved = audit.Case{}
	if err = json.Unmarshal(r.Document, &saved); err != nil || saved.TaskMode != audit.ModeCodeAudit {
		t.Fatal("host mode not attached", saved.TaskMode, err)
	}
	if q := saved.Assess(); q.State != "poc_generated" {
		t.Fatal("standalone finding needs model", q)
	}
}

func TestIndependentAuditEmptyGoalStillRequiresSourceDelivery(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("empty audit goal", "", TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err = d.EnsureGoalDecomposition(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if status, err := d.EnsureThreatModeling(t.Context(), task.ID); err != nil || status.Required {
			t.Fatal(status, err)
		}
	}
	if open, err := d.Exploration(task.ExplorationID).HasOpenGoal(); err != nil || !open {
		t.Fatal("empty source audit can finish without review", open, err)
	}
	var count int
	if err = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID).Scan(&count); err != nil || count != 1 {
		t.Fatal("delivery goal duplicated", count, err)
	}
}

func TestTaskModeAuditDeliveryGoalDoesNotCountAsGoalDecomposition(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("audit preflight", "用户要求逐项审计并交付证据", TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err = d.EnsureThreatModeling(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	state, err := d.EnsureGoalDecomposition(t.Context(), task.ID)
	if err != nil || state.State != "pending" {
		t.Fatal("host delivery goal hid the undecomposed user goal", state, err)
	}
}
