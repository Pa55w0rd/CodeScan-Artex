package db

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func auditDBFixture(t *testing.T) (*DB, *Task, *RecordedFinding, audit.Case) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("audit contract test", "local proof", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) })
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c audit.Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "threat_model", 0, c.ThreatModel, "planner"); err != nil {
		t.Fatal(err)
	}
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, VulnClass: "path traversal", Severity: "high", Summary: "test", Worker: "worker", Audit: &c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteFinding(f.FindingID) })
	return d, task, f, c
}

func TestAuditRecordCASIdempotencyAndIntegrity(t *testing.T) {
	d, _, f, c := auditDBFixture(t)
	rs, err := d.AuditHistory(t.Context(), 0, f.FindingID)
	if err != nil || len(rs) != 1 || rs[0].ContentHash != audit.Digest(c) {
		t.Fatalf("history=%+v err=%v", rs, err)
	}
	r, err := d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 0, c, "worker")
	if err != nil || r.Revision != 1 {
		t.Fatalf("idempotent retry=%+v %v", r, err)
	}
	version := int64(1)
	if _, err = d.SetFindingReportVersionByNodeID(t.Context(), f.NodeID, "report for first case", &version); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x := c
			x.Impact = string(rune('A' + i))
			_, err := d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 1, x, "operator")
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrAuditConflict) {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("CAS writers won %d times", wins.Load())
	}
	fresh, err := d.GetFinding(f.FindingID)
	if err != nil || fresh.EvidenceVersion != 2 || fresh.ReportEvidenceVersion != 1 {
		t.Fatalf("case revision failed to invalidate old report: %+v %v", fresh, err)
	}
	rs, err = d.AuditHistory(t.Context(), 0, f.FindingID)
	if err != nil || len(rs) != 2 {
		t.Fatalf("history rows=%d err=%v", len(rs), err)
	}
	if _, err = d.Exec(`UPDATE audit_records SET document='{}'::jsonb WHERE finding_id=$1 AND revision=1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AuditHistory(t.Context(), 0, f.FindingID); err == nil {
		t.Fatal("tampered history accepted")
	}
}

func TestAuditSubjectIsolationAndRetestSnapshot(t *testing.T) {
	d, task, f, c := auditDBFixture(t)
	other, err := d.CreateTask("other audit", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err = d.Exploration(other.ExplorationID).AuditHistory(t.Context(), 0, f.FindingID); err == nil {
		t.Fatal("cross-task evidence read accepted")
	}
	if _, err = d.Exploration(other.ExplorationID).SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 1, c, "worker"); err == nil {
		t.Fatal("cross-task overwrite accepted")
	}
	r, _, _, err := d.CreateFindingRetest(t.Context(), f.FindingID, "independent review")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM conversations WHERE id=$1`, *r.ConversationID)
	full, err := d.FindingRetestForConversation(t.Context(), *r.ConversationID)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]json.RawMessage
	if err = json.Unmarshal(full.Snapshot, &snapshot); err != nil {
		t.Fatal(err)
	}
	if rawRowCount(snapshot["audit_records"]) != 1 || rawRowCount(snapshot["threat_model_records"]) != 1 {
		t.Fatal("review lost structured evidence")
	}
	if err = d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	rs, err := d.AuditHistory(t.Context(), 0, f.FindingID)
	if err != nil || len(rs) != 1 {
		t.Fatalf("task deletion lost standalone evidence: %v", err)
	}
	var saved audit.Case
	if err = json.Unmarshal(rs[0].Document, &saved); err != nil || saved.ThreatModel == nil {
		t.Fatal("frozen threat snapshot lost")
	}
}

func TestAuditArchiveRestorePreservesChain(t *testing.T) {
	d, task, f, c := auditDBFixture(t)
	coverage := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: c.Revision}
	if _, err := d.SaveAuditRecord(t.Context(), task.ID, 0, "coverage_ledger", 1, coverage, "planner"); err != nil {
		t.Fatal(err)
	}
	taskBefore, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	review, _, _, err := d.CreateFindingRetest(t.Context(), f.FindingID, "archive review snapshot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteConversation(*review.ConversationID) })
	if _, err = d.Exec(`UPDATE finding_retests SET status='completed',verdict='confirmed',summary='fixture review',evidence='fixture code evidence' WHERE id=$1`, review.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	before, err := d.AuditHistory(t.Context(), 0, f.FindingID)
	if err != nil {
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
	if rawRowCount(snapshot.Tables["audit_records"]) != 3 {
		t.Fatal("archive omitted evidence chain")
	}
	if rawRowCount(snapshot.Tables["finding_retests"]) != 1 {
		t.Fatal("archive omitted independent review")
	}
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "threat_model", 1, c.ThreatModel, "operator"); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("late model write after archive snapshot: %v", err)
	}
	if _, err = d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 1, c, "operator"); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("late case write after archive snapshot: %v", err)
	}
	if err = d.CompleteTaskArchive(a.ID, snapshot, "test.tar.zst", "fixture", 100, 50); err != nil {
		t.Fatal(err)
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || len(rs) != 0 {
		t.Fatal("hot threat model retained after archive")
	}
	if _, err = d.QueueTaskArchiveRestore(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(a.ID, snapshot, 60); err != nil {
		t.Fatal(err)
	}
	after, err := d.AuditHistory(t.Context(), 0, f.FindingID)
	if err != nil || audit.Digest(before) != audit.Digest(after) {
		t.Fatalf("restored history changed: %v", err)
	}
	taskAfter, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || audit.Digest(taskBefore) != audit.Digest(taskAfter) || audit.Summarize(taskAfter).Coverage == nil {
		t.Fatalf("restored coverage chain changed: %v", err)
	}
	var verdict, summary string
	if err = d.QueryRow(`SELECT verdict,summary FROM finding_retests WHERE id=$1`, review.ID).Scan(&verdict, &summary); err != nil || verdict != "confirmed" || summary != "fixture review" {
		t.Fatalf("review lost during archive restore: %v", err)
	}
	if err = d.CompleteTaskArchiveRestore(a.ID); err != nil {
		t.Fatal(err)
	}
}

func TestAuditDeliverySnapshotTracksReportVersion(t *testing.T) {
	d, task, f, c := auditDBFixture(t)
	in, err := d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || len(in.Findings) != 1 || in.Findings[0].Case == nil || in.Findings[0].ReportFresh {
		t.Fatalf("initial delivery snapshot: %+v %v", in, err)
	}
	version := int64(1)
	if _, err = d.SetFindingReportVersionByNodeID(t.Context(), f.NodeID, "reviewable report", &version); err != nil {
		t.Fatal(err)
	}
	in, err = d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || !in.Findings[0].ReportFresh {
		t.Fatal("current report was not recognized", err)
	}
	c.Impact = "revised claim"
	if _, err = d.SaveAuditRecord(t.Context(), 0, f.FindingID, "finding_case", 1, c, "worker"); err != nil {
		t.Fatal(err)
	}
	in, err = d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || in.Findings[0].ReportFresh {
		t.Fatal("old report covered revised material", err)
	}
	if _, err = d.SaveAuditRecord(t.Context(), 0, f.FindingID, "coverage_ledger", 2, map[string]any{}, "worker"); err == nil {
		t.Fatal("finding accepted task-only coverage record")
	}
}
