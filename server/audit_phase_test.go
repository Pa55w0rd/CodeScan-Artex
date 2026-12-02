package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
)

func TestModelingViewingAndReloadDoNotStartUnadmittedTask(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(*row.TaskID))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx = ctx
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	t.Cleanup(func() { s.engine.StopTask(task.ID) })
	defer restoreConcurrencySetting(t, s.m)()
	if err = s.m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	w := request("POST", "/api/active", fmt.Sprintf(`{"id":%q}`, task.ID))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	s.engine.Run(ctx, task)
	s.restoreTaskRuntimes()
	s.reconcileConcurrency()
	current := s.m.ResolveTask(task.ID)
	if s.engine.Started(task.ID) || current.lifecycleSnapshot().Queued || s.occupiesConcurrencySlot(current) {
		t.Fatal("view/reload/configuration admitted a never-started task")
	}
	if current.lifecycleSnapshot().Status != "created" {
		t.Fatal("read-only operations changed creation status")
	}
}

func TestModelingExplicitAdmissionPersistsRunningAndReusesPreparedGoals(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err = m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("prepared source audit", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if _, err = task.Store.AddGoal(map[string]any{"text": "prepared audit goal"}, "system"); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, func(*Task) bool { return false })
	s.launchTask(task, "local source audit", false)
	state := task.lifecycleSnapshot()
	if state.Status != "running" || !state.Queued || state.QueueMode != "resume" {
		t.Fatalf("explicit admission not persisted or goals would be decomposed again: %+v", state)
	}
	row, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || row.Status != "running" {
		t.Fatal("unlimited admission lost on reload", row, err)
	}
}

func TestModelingBlocksSeedAndManualResumeUntilGroundedThenDetectsSourceDrift(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *finding.TaskID
	task := s.m.ResolveTask(fmt.Sprint(id))
	root := s.sourceRoot(id)
	if err = copyDirTree("../examples/audit-demo/source", root); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE tasks SET source_path='test-upload/source' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if status, err := s.m.pg.EnsureThreatModeling(t.Context(), id, root); err != nil || status.State != "pending" {
		t.Fatal(status, err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "seed audit intent"}, 100, nil, "system")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.engine.claimNext(task, "test"); got != nil {
		t.Fatal("seed bypassed preflight", got)
	}
	paused, err := task.Store.AddNode("intent", map[string]any{"summary": "paused work"}, 0, "paused", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.engine.runDetachedIntent(context.Background(), task, paused, "test-request", "continue", "continue"); err == nil || !strings.Contains(err.Error(), "前置阶段") {
		t.Fatalf("manual resume bypassed phase: %v", err)
	}
	if n, _ := task.Store.GetNode(paused); n.State != "paused" {
		t.Fatal("rejected resume lost paused state", n)
	}
	modelJSON, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(modelJSON, &model); err != nil {
		t.Fatal(err)
	}
	codeRecord := seedReadyCodeMapFixture(t, s, id, root, &model)
	model.CodeMapHash = codeRecord.ContentHash
	model.ManifestHash = strings.Repeat("f", 64)
	body, _ := json.Marshal(map[string]any{"expected_revision": codeRecord.Revision, "model": model})
	path := fmt.Sprintf("/api/tasks/%d/threat-model", id)
	w := request("PUT", path, string(body))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var response audit.Summary
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Modeling == nil || response.Modeling.State != "ready" || response.Modeling.ManifestHash == strings.Repeat("f", 64) {
		t.Fatalf("host readiness/hash: %+v", response.Modeling)
	}
	if got := s.engine.claimNext(task, "test"); got == nil || got.ID != intent {
		t.Fatal("ready foundation failed to release intent", got)
	}
	if _, err = task.Store.CompareAndSetIntentState(intent, "running", "open"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "new-entry.ts"), []byte("export const route = '/new'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w = request("GET", path, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Modeling.State != "stale" {
		t.Fatal("source drift not shown", response.Modeling)
	}
	if got := s.engine.claimNext(task, "test"); got != nil {
		t.Fatal("stale source allowed dispatch", got)
	}
	if status, err := s.m.pg.EnsureThreatModeling(t.Context(), id, root); err != nil || status.State != "stale" {
		t.Fatal(status, err)
	}
	var state string
	if err = s.m.pg.QueryRow(`SELECT state FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='threat_modeling'`, task.ExpID).Scan(&state); err != nil || state != "open" {
		t.Fatalf("stale goal: %s %v", state, err)
	}
}
