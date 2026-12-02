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

func TestIndependentModelPlannerSavesModelWithoutAuditTools(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("model only", "交付独立威胁模型", db.TaskCreateOptions{TaskMode: audit.ModeThreatModel, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.EnsureGoalDecomposition(t.Context(), task.ID); err != nil {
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
	in, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": model})
	provider := &modelingTestProvider{input: in}
	planner := NewPlanner(provider, "fixture", workspace, nil, 200000, 4)
	planner.SetNonStreaming(func() bool { return true })
	met, _, err := planner.Plan(t.Context(), task.ID, nil, d.Exploration(task.ExplorationID), task.Goal, nil, nil)
	if err != nil || met {
		t.Fatal("model declared full audit done", met, err)
	}
	if provider.first.MaxTokens != 8192 {
		t.Fatal("planner budget not applied", provider.first.MaxTokens)
	}
	for _, tool := range provider.first.Tools {
		if tool.Name == "add_intent" || tool.Name == "report_finding" || tool.Name == "save_audit_coverage" || tool.Name == "prove_goal" {
			t.Fatal("model-only planner can launch audit", tool.Name)
		}
	}
	system := strings.Join(provider.first.System, " ")
	if strings.Contains(system, "本轮所有产物只能是") || !strings.Contains(system, "独立威胁建模") {
		t.Fatal("model-only planner inherited conflicting intent instructions")
	}
	status, err := d.ThreatModelingStatus(t.Context(), task.ID)
	if err != nil || status.State != "ready" {
		t.Fatal(status, err)
	}
	var total, metGoals int
	err = d.QueryRow(`SELECT count(*),count(*) FILTER(WHERE state='met') FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID).Scan(&total, &metGoals)
	if err != nil || total != 1 || metGoals != 1 {
		t.Fatalf("model-only task acquired audit goals: total=%d met=%d err=%v", total, metGoals, err)
	}
}

func TestIndependentAuditAgentReportsWithoutModelAndUpgradesPagingSchemas(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("audit only", "审计源码", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c audit.Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.ThreatIDs = nil
	c.ThreatModel = nil
	c.ThreatModelHash = ""
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	out := callReportFinding(t, ts, map[string]any{"vulnclass": "path traversal", "severity": "high", "summary": "standalone fixture", "audit_case": c})
	id := findingIDFrom(t, out)
	defer d.DeleteFinding(id)
	rs, err := d.AuditHistory(t.Context(), 0, id)
	if err != nil {
		t.Fatal(err)
	}
	if q := audit.Summarize(rs).Quality; q.State != "poc_generated" {
		t.Fatal("standalone evidence blocked by absent model", q)
	}
	read, _ := json.Marshal(map[string]any{"finding_id": fmt.Sprint(id)})
	view, readErr := ts.getAuditContext().Call(t.Context(), read, nil)
	viewJSON, _ := json.Marshal(view)
	if readErr != nil || view.IsError || !strings.Contains(string(viewJSON), "poc_generated") {
		t.Fatal("paged context lost quality state", view, readErr)
	}
	for _, tool := range []string{"get_audit_context", "get_audit_coverage", "save_audit_coverage"} {
		schema := pagedAuditSchema(tool)
		if schema == nil {
			t.Fatal(tool)
		}
		encoded, _ := json.Marshal(schema)
		if tool == "save_audit_coverage" && !strings.Contains(string(encoded), "ledger_path") {
			t.Fatal("file submission hidden by schema")
		}
	}
}

func TestIndependentCoverageFileSubmissionKeepsFullLedgerAndSmallReceipt(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("coverage file", "逐批保存覆盖", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c audit.Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	l := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: "local-demo-v1", ManifestHash: manifest.SHA256, Evidence: c.Evidence, Files: []audit.FileCoverage{{Path: "app.py", Status: "reviewed", Reason: "fixture source inspection"}}, Units: []audit.CoverageUnit{{Surface: "Handler.do_GET", Boundary: "caller/filesystem", Subsystem: "api", AttackClass: "path traversal", Lifecycle: "read", Status: "reviewed", Paths: []string{"app.py"}, EvidenceIDs: []string{c.Evidence[0].ID}, Invariant: "file path must remain inside ROOT", Method: "source", Result: "fixture source checked"}}}
	b, _ = json.Marshal(l)
	file := filepath.Join(filepath.Dir(root), "coverage.json")
	if err = os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(map[string]any{"expected_revision": 0, "ledger_path": "coverage.json"})
	res, err := ts.saveAuditCoverage().Call(t.Context(), in, nil)
	if err != nil || res.IsError {
		t.Fatal(res, err)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), "fixture source inspection") {
		t.Fatal("receipt echoed complete ledger")
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	var saved audit.CoverageLedger
	if err = json.Unmarshal(rs[0].Document, &saved); err != nil || len(saved.Files) != len(manifest.Files) {
		t.Fatal("file submission lost full material", saved, err)
	}
	res, err = ts.getAuditCoverage().Call(t.Context(), json.RawMessage(`{"section":"files","limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatal(res, err)
	}
	encoded, _ = json.Marshal(res)
	if !strings.Contains(string(encoded), "read_projection") {
		t.Fatal("coverage read ignored paging", string(encoded))
	}
}
