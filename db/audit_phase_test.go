package db

import (
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestModelingPhaseIdempotencyAndModelTransitions(t *testing.T) {
	d, task, _, _ := auditDBFixture(t)
	if _, err := d.Exec(`UPDATE tasks SET source_path='test-source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if s, err := d.EnsureThreatModeling(t.Context(), task.ID); err != nil || s.State != "draft" {
				t.Errorf("initial phase: %+v %v", s, err)
			}
		})
	}
	wg.Wait()
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='threat_modeling'`, task.ExplorationID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate phase goals: %d %v", count, err)
	}
	var model audit.ThreatModel
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	if err = audit.PrepareThreatModel(t.Context(), "../examples/audit-demo/source", &model); err != nil {
		t.Fatal(err)
	}
	r, err := d.SaveAuditRecord(t.Context(), task.ID, 0, "threat_model", 1, &model, "planner")
	if err != nil {
		t.Fatal(err)
	}
	status, err := d.ThreatModelingStatus(t.Context(), task.ID)
	if err != nil || status.State != "ready" {
		t.Fatalf("ready: %+v %v", status, err)
	}
	var state string
	if err = d.QueryRow(`SELECT state FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='threat_modeling'`, task.ExplorationID).Scan(&state); err != nil || state != "met" {
		t.Fatalf("phase: %s %v", state, err)
	}
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "coverage_ledger", r.Revision, map[string]any{"draft": true}, "planner"); err != nil {
		t.Fatal(err)
	}
	if status, err = d.ThreatModelingStatus(t.Context(), task.ID); err != nil || status.State != "ready" {
		t.Fatal("ledger tail hid model", status, err)
	}
	model.EntryPoints = nil
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "threat_model", r.Revision+1, &model, "planner"); err != nil {
		t.Fatal(err)
	}
	if status, err = d.EnsureThreatModeling(t.Context(), task.ID); err != nil || status.State != "draft" {
		t.Fatal("incomplete update did not relock", status, err)
	}
	if err = d.QueryRow(`SELECT state FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='threat_modeling'`, task.ExplorationID).Scan(&state); err != nil || state != "open" {
		t.Fatalf("phase not reopened: %s %v", state, err)
	}
}

func TestModelingPhaseKeepsRealAuditGoalAndTaskOwnership(t *testing.T) {
	d, task, _, _ := auditDBFixture(t)
	if _, err := d.Exec(`UPDATE tasks SET source_path='test-source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnsureThreatModeling(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, task.ExplorationID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("modeling alone could complete audit: %d %v", count, err)
	}
	other, err := d.CreateTask("other", "other", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err = d.Exploration(other.ExplorationID).ThreatModelingStatus(t.Context(), task.ID); err == nil {
		t.Fatal("cross-task modeling read accepted")
	}
	if status, err := d.EnsureThreatModeling(t.Context(), other.ID); err != nil || status.Required {
		t.Fatal("non-source task forced into audit phase", status, err)
	}
}
