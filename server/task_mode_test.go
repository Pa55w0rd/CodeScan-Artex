package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func TestTaskModeAPIRejectsMixedOrUnknownModeAndDefaultsToAudit(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	for _, body := range []string{`{"task_mode":"invalid","goal":"g"}`, `{"task_mode":"legacy_audit","goal":"g"}`, `{"task_mode":"threat_modeling","goal":"g"}`, `{"task_mode":"threat_modeling","upload_id":"fixture","seed_first_intent":true,"goal":"g"}`} {
		if w := request("POST", "/api/tasks", body); w.Code != 400 {
			t.Fatal(w.Code, w.Body)
		}
	}
	w := request("POST", "/api/tasks", `{"name":"mode test","goal":"code audit"}`)
	if w.Code != 200 && w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	var created TaskDTO
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.TaskMode != audit.ModeCodeAudit || created.Status != "created" {
		t.Fatal("new API task inherited legacy combined mode", w.Body)
	}
	t.Cleanup(func() { s.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
}

func TestIndependentModelEngineCompletesWithoutWorkersOrAuditLedger(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("model fixture", "交付模型", db.TaskCreateOptions{TaskMode: audit.ModeThreatModel, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	tid := mustTaskID(t, task.ID)
	root := filepath.Join(m.dir, "tasks", task.ID, "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = m.pg.EnsureGoalDecomposition(t.Context(), tid); err != nil {
		t.Fatal(err)
	}
	if _, err = m.pg.EnsureThreatModeling(t.Context(), tid, root); err != nil {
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
	codeRecord := seedReadyCodeMapFixture(t, &Server{m: m}, tid, root, &model)
	model.CodeMapHash = codeRecord.ContentHash
	if err = audit.PrepareThreatModel(t.Context(), root, &model); err != nil {
		t.Fatal(err)
	}
	if _, err = m.pg.SaveAuditRecord(t.Context(), tid, 0, "threat_model", codeRecord.Revision, &model, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.debounce = time.Millisecond
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return new(agent.Planner), new(agent.Worker) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer e.StopTask(task.ID)
	e.Run(ctx, task)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if task.lifecycleSnapshot().Status == "done" {
			if e.ActiveLLMCalls(task.ID) != 0 {
				t.Fatal("completed model-only task called an LLM")
			}
			if active, err := task.Store.HasActiveIntent(); err != nil || active {
				t.Fatal("model-only task dispatched audit work", active, err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(fmt.Sprintf("model-only task did not finish: %+v", task.lifecycleSnapshot()))
}

func TestTaskModeModelAPIKeepsModeAfterSourceRecheck(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	task, err := s.m.CreateTaskWithOptions("model view", "交付模型", db.TaskCreateOptions{TaskMode: audit.ModeThreatModel, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	root := s.sourceRoot(mustTaskID(t, task.ID))
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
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
	if err = audit.PrepareThreatModel(t.Context(), root, &model); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.SaveAuditRecord(t.Context(), mustTaskID(t, task.ID), 0, "threat_model", 0, &model, "fixture"); err != nil {
		t.Fatal(err)
	}
	w := request("GET", "/api/tasks/"+task.ID+"/threat-model", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var summary audit.Summary
	if err = json.Unmarshal(w.Body.Bytes(), &summary); err != nil || summary.Modeling == nil || summary.Modeling.TaskMode != audit.ModeThreatModel || summary.Modeling.State != "ready" {
		t.Fatalf("model view lost task mode: %s err=%v", w.Body, err)
	}
}
