package db

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestAuditBatchesVersionedResumeAndArchive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("版本化批次验证", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "检查入口"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(`{"summary":"检查入口"}`)
	first, resume, err := s.BeginAuditBatch(t.Context(), task.ID, id, strings.Repeat("a", 64), strings.Repeat("b", 64), payload)
	if err != nil || resume {
		t.Fatal(first, resume, err)
	}
	second, resume, err := s.BeginAuditBatch(t.Context(), task.ID, id, first.SourceHash, first.ConfigHash, payload)
	if err != nil || !resume || second.Attempt != 2 {
		t.Fatal(second, resume, err)
	}
	if err = s.FinishAuditBatch(t.Context(), second.ID, "exhausted", "timeout", map[string]int{"facts": 1}); err != nil {
		t.Fatal(err)
	}
	third, resume, err := s.BeginAuditBatch(t.Context(), task.ID, id, strings.Repeat("c", 64), first.ConfigHash, payload)
	if err != nil || resume || third.BindingHash == first.BindingHash || third.Attempt != 1 {
		t.Fatal(third, resume, err)
	}
	if err = s.FinishAuditBatch(t.Context(), third.ID, "finished", "completed", map[string]int{}); err != nil {
		t.Fatal(err)
	}
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 10, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReserveTaskCall(t.Context(), task.ID, 100); err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	a, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int64{"audit_run_batches": 3, "task_runtime_budgets": 1, "task_budget_calls": 1} {
		if got := rawRowCount(snapshot.Tables[table]); got != want {
			t.Fatalf("归档漏记%s：%d", table, got)
		}
	}
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 1, 99, 0); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatal("归档快照后仍修改预算", err)
	}
	if err = s.FinishAuditBatch(t.Context(), third.ID, "finished", "late", map[string]int{}); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatal("归档快照后仍改写批次", err)
	}
	if err = d.CompleteTaskArchive(a.ID, snapshot, "fixture.tar.zst", "fixture", 100, 50); err != nil {
		t.Fatal(err)
	}
	if _, err = d.QueueTaskArchiveRestore(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(a.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := d.AuditBatches(t.Context(), task.ID, 10, 0)
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	b, err := d.RuntimeBudget(t.Context(), task.ID)
	if err != nil || b.UsedCalls != 1 || b.MaxCalls != 10 || b.ChargedTokens != 100 {
		t.Fatal(b, err)
	}
	if rows[2].State != "interrupted" || rows[1].State != "exhausted" || rows[0].State != "finished" {
		t.Fatalf("执行状态丢失：%+v", rows)
	}
}
