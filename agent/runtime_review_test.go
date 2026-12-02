package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestPlannerRuntimeBoundsSuccessfulWriteLoop(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		for _, budget := range []struct {
			name      string
			configure bool
			duration  time.Duration
			wantSecs  int64
			taskLimit time.Duration
		}{
			{name: "default", wantSecs: 300},
			{name: "shorter", configure: true, duration: time.Minute, wantSecs: 60},
			{name: "configured_1200", configure: true, duration: 20 * time.Minute, wantSecs: 1200},
			{name: "unlimited", configure: true, wantSecs: 0},
			{name: "task_deadline", configure: true, duration: 20 * time.Minute, wantSecs: 90, taskLimit: 90 * time.Second},
		} {
			t.Run(fmt.Sprint(nonStreaming, "/", budget.name), func(t *testing.T) {
				d := testDB(t)
				defer d.Close()
				task, err := d.CreateTaskWithOptions("bounded planner", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
				if err != nil {
					t.Fatal(err)
				}
				defer d.DeleteTask(task.ID)
				store := d.Exploration(task.ExplorationID)
				if _, err = store.AddGoal(map[string]any{"text": "open"}, "fixture"); err != nil {
					t.Fatal(err)
				}
				if _, err = store.AddIntent(map[string]any{"summary": "worker owns inspection"}, 1, nil, "fixture"); err != nil {
					t.Fatal(err)
				}
				calls := 0
				firstInput := ""
				provider := progressTestProvider{respond: func(req llm.CompletionRequest) []llm.StreamEvent {
					calls++
					if calls == 1 {
						firstInput = req.Messages[len(req.Messages)-1].Text()
					}
					return progressCall(fmt.Sprint(calls), "Write", `{"file_path":"repeat.md","content":"相同的计划草稿"}`)
				}}
				planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 200000, 0)
				if budget.configure {
					planner.SetRunTimeout(budget.duration)
				}
				planner.SetNonStreaming(func() bool { return nonStreaming })
				ctx := t.Context()
				if budget.taskLimit > 0 {
					ctx = WithTaskClock(ctx, TaskClock{DeadlineUnix: time.Now().Add(budget.taskLimit).Unix()})
				}
				var result db.Activity
				met, _, err := planner.Plan(ctx, task.ID, nil, store, task.Goal, nil, func(a db.Activity) {
					if a.Kind == "result" {
						result = a
					}
				})
				if err != nil || met || calls > 26 {
					t.Fatalf("unbounded/incorrect planner: calls=%d met=%v err=%v", calls, met, err)
				}
				var meta struct {
					Checkpoint runCheckpoint `json:"run_checkpoint"`
				}
				if json.Unmarshal(result.Metadata, &meta) != nil || meta.Checkpoint.Reason != "max_turns" {
					t.Fatal("missing bounded checkpoint", string(result.Metadata))
				}
				gotBudget := meta.Checkpoint.BudgetSeconds
				if budget.taskLimit > 0 {
					if gotBudget <= 0 || gotBudget > budget.wantSecs || gotBudget < budget.wantSecs-5 {
						t.Fatalf("task deadline did not clamp configured budget: got=%d want near %d", gotBudget, budget.wantSecs)
					}
				} else if gotBudget != budget.wantSecs {
					t.Fatalf("configured budget was not honored: got=%d want=%d", gotBudget, budget.wantSecs)
				}
				wantPromptBudget := "不限时"
				if gotBudget > 0 {
					wantPromptBudget = fmt.Sprintf("%d 秒", gotBudget)
				}
				if !strings.Contains(firstInput, "本轮主探索预算："+wantPromptBudget) {
					t.Fatalf("planner prompt disagrees with runtime budget: want=%s", wantPromptBudget)
				}
			})
		}
	}
}

func TestPlannerRuntimeStopsUnknownToolWithChangingArguments(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		t.Run(fmt.Sprint(nonStreaming), func(t *testing.T) {
			d := testDB(t)
			defer d.Close()
			task, err := d.CreateTaskWithOptions("unknown tool loop", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			store := d.Exploration(task.ExplorationID)
			if _, err = store.AddGoal(map[string]any{"text": "open"}, "fixture"); err != nil {
				t.Fatal(err)
			}
			calls := 0
			provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
				calls++
				return progressCall(fmt.Sprint(calls), "Bash", fmt.Sprintf(`{"command":"echo %d"}`, calls))
			}}
			planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 200000, 0)
			planner.SetNonStreaming(func() bool { return nonStreaming })
			var result db.Activity
			_, _, err = planner.Plan(t.Context(), task.ID, nil, store, task.Goal, nil, func(a db.Activity) {
				if a.Kind == "result" {
					result = a
				}
			})
			var loop *toolLoopError
			if calls != 3 || !errors.As(err, &loop) || !errors.Is(err, ErrPlannerNoProgress) || errors.Is(err, ErrPlannerModelError) {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			if !result.IsError || !strings.Contains(result.Detail, "同类错误") {
				t.Fatal("wrong terminal", result)
			}
		})
	}
}

func TestFindingCasePatchPreservesEvidenceAndRejectsStaleOrUnknown(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("patch fixture", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../examples/audit-demo/source/app.py")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "app.py"), source, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var original audit.Case
	if err = json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": original.ThreatModel})
	if res, err := ts.saveThreatModel().Call(t.Context(), input, nil); err != nil || res.IsError {
		t.Fatal(res, err)
	}
	out := callReportFinding(t, ts, map[string]any{"vulnclass": "path traversal", "severity": "high", "summary": "patch fixture", "audit_case": original})
	fid := findingIDFrom(t, out)
	defer d.DeleteFinding(fid)
	rs, err := d.AuditHistory(t.Context(), 0, fid)
	if err != nil {
		t.Fatal(err)
	}
	var before audit.Case
	json.Unmarshal(audit.Summarize(rs).Case.Document, &before)
	patch := map[string]any{"poc": map[string]any{"negative_control": "新建隔离会话，正常输入不得包含 canary"}}
	input, _ = json.Marshal(map[string]any{"finding_id": fid, "expected_revision": audit.Summarize(rs).Revision, "case_patch": patch})
	res, err := ts.saveFindingAudit().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal(res.Flatten(), err)
	}
	rs, err = d.AuditHistory(t.Context(), 0, fid)
	if err != nil {
		t.Fatal(err)
	}
	var after audit.Case
	json.Unmarshal(audit.Summarize(rs).Case.Document, &after)
	if audit.Digest(before.Evidence) != audit.Digest(after.Evidence) || audit.Digest(before.Trace) != audit.Digest(after.Trace) || audit.Digest(before.Controls) != audit.Digest(after.Controls) || after.PoC.NegativeControl == before.PoC.NegativeControl || after.PoC.Artifact != before.PoC.Artifact {
		t.Fatal("patch lost prior material")
	}
	if res, err = ts.saveFindingAudit().Call(t.Context(), input, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "版本已变化") {
		t.Fatal("stale patch accepted", res, err)
	}
	for _, bad := range []string{`{"poc":null}`, `{"poc":{"negative_contorl":"typo"}}`, `{"source_revision":"other"}`, `{}`} {
		if _, err := mergeCasePatch(audit.Summarize(rs).Case.Document, json.RawMessage(bad)); err == nil {
			t.Fatal("invalid patch accepted", bad)
		}
	}
	beforeProgress, err := ts.ts.PlannerProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	input, _ = json.Marshal(map[string]any{"finding_id": fid, "expected_revision": audit.Summarize(rs).Revision, "case_patch": map[string]any{"impact": "引用不变，补充影响边界"}})
	res, err = ts.saveFindingAudit().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal(res, err)
	}
	afterProgress, err := ts.ts.PlannerProgress(t.Context())
	if err != nil || !afterProgress.AdvancedSince(beforeProgress) {
		t.Fatal("finding-only revision did not advance planner", err, beforeProgress, afterProgress)
	}
	rs, err = d.AuditHistory(t.Context(), 0, fid)
	if err != nil {
		t.Fatal(err)
	}
	after.PoC = nil
	input, _ = json.Marshal(map[string]any{"finding_id": fid, "expected_revision": audit.Summarize(rs).Revision, "audit_case": after})
	res, err = ts.saveFindingAudit().Call(t.Context(), input, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "replace_reason") {
		t.Fatal("silent PoC loss accepted", res.Flatten(), err)
	}
	input, _ = json.Marshal(map[string]any{"finding_id": fid, "expected_revision": audit.Summarize(rs).Revision, "audit_case": after, "replace_reason": "fixture撤销旧PoC，保留缺口，不宣称完成"})
	res, err = ts.saveFindingAudit().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal("explicit material correction rejected", res.Flatten(), err)
	}
}

func TestCoveragePatchKeepsPriorChecksAndHostPending(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("coverage patch fixture", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(t.TempDir())
	root := ts.auditRoot()
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.txt", "app.go"} {
		if err = os.WriteFile(filepath.Join(root, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	patch := audit.CoverageLedger{Revision: "fixture-source", ManifestHash: manifest.SHA256, Files: []audit.FileCoverage{{Path: "a.txt", Status: "excluded", Reason: "fixture data, no executable entry"}}}
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "ledger_patch": patch})
	res, err := ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal(res.Flatten(), err)
	}
	rs, err := ts.ts.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ledger audit.CoverageLedger
	json.Unmarshal(audit.Summarize(rs).Coverage.Document, &ledger)
	if len(ledger.Files) != 3 || audit.AssessCoverage(&ledger, manifest).PendingFiles != 2 {
		t.Fatal("omitted files were not retained pending", ledger)
	}
	patch.Files = []audit.FileCoverage{{Path: "b.txt", Status: "excluded", Reason: "second fixture data, not code"}}
	patchJSON, _ := json.Marshal(patch)
	patchFile := filepath.Join(filepath.Dir(root), "batch.json")
	if err = os.WriteFile(patchFile, patchJSON, 0600); err != nil {
		t.Fatal(err)
	}
	input, _ = json.Marshal(map[string]any{"expected_revision": 1, "ledger_patch_path": "batch.json"})
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal(res.Flatten(), err)
	}
	rs, err = ts.ts.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(audit.Summarize(rs).Coverage.Document, &ledger)
	assessment := audit.AssessCoverage(&ledger, manifest)
	if assessment.ExcludedFiles != 2 || assessment.PendingFiles != 1 || assessment.Ready {
		t.Fatal("patch erased prior classifications or bypassed gate", assessment)
	}
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || !res.IsError {
		t.Fatal("stale patch accepted", res, err)
	}
	patch.ManifestHash = "wrong"
	input, _ = json.Marshal(map[string]any{"expected_revision": 2, "ledger_patch": patch})
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || !res.IsError {
		t.Fatal("stale source accepted", res, err)
	}
	patch.ManifestHash = manifest.SHA256
	patch.Files = []audit.FileCoverage{{Path: "outside.txt", Status: "reviewed"}}
	input, _ = json.Marshal(map[string]any{"expected_revision": 2, "ledger_patch": patch})
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || !res.IsError {
		t.Fatal("unknown source accepted", res, err)
	}
	replacement := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: patch.Revision, ManifestHash: manifest.SHA256}
	input, _ = json.Marshal(map[string]any{"expected_revision": 2, "ledger": replacement})
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "replace_reason") {
		t.Fatal("silent coverage rollback accepted", res.Flatten(), err)
	}
	input, _ = json.Marshal(map[string]any{"expected_revision": 2, "ledger": replacement, "replace_reason": "fixture撤销分类，重新检查，保留pending"})
	res, err = ts.saveAuditCoverage().Call(t.Context(), input, nil)
	if err != nil || res.IsError {
		t.Fatal("explicit coverage reset rejected", res.Flatten(), err)
	}
}
