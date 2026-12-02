package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAuditAgentRecordsGroundedFindingAndFlagsFabrication(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("structured audit tool", "local code", nil, 0, 0)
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
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c audit.Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAuditWorkspace(workspace)
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": c.ThreatModel})
	result, err := ts.saveThreatModel().Call(t.Context(), input, nil)
	if err != nil || result.IsError {
		t.Fatalf("save model: %+v %v", result, err)
	}
	out := callReportFinding(t, ts, map[string]any{"vulnclass": "path traversal", "severity": "high", "summary": "test case", "audit_case": c})
	id := findingIDFrom(t, out)
	defer d.DeleteFinding(id)
	rs, err := d.AuditHistory(t.Context(), 0, id)
	if err != nil {
		t.Fatal(err)
	}
	if audit.Summarize(rs).Quality.State != "poc_generated" {
		t.Fatal("agent did not persist verified case")
	}
	c.Evidence[0].Snippet = "invented source"
	out = callReportFinding(t, ts, map[string]any{"vulnclass": "unverified case", "severity": "low", "summary": "test gap", "audit_case": c})
	id2 := findingIDFrom(t, out)
	defer d.DeleteFinding(id2)
	rs, err = d.AuditHistory(t.Context(), 0, id2)
	if err != nil {
		t.Fatal(err)
	}
	if q := audit.Summarize(rs).Quality; q.State != "needs_validation" || len(q.Gaps) == 0 {
		t.Fatal("fabricated citation promoted to complete evidence")
	}
	other, err := d.CreateTask("foreign finding scope fixture", "local source", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	foreign := NewToolSet(d.Exploration(other.ExplorationID), "worker")
	foreign.SetTaskID(other.ID)
	input, _ = json.Marshal(map[string]any{"finding_id": id, "expected_revision": 0, "audit_case": c})
	rejected, err := foreign.saveFindingAudit().Call(t.Context(), input, nil)
	if err != nil || !rejected.IsError || !strings.Contains(rejected.Flatten(), "list_findings") || !strings.Contains(rejected.Flatten(), "save_audit_coverage") {
		t.Fatalf("foreign material accepted or missing recovery guidance: %+v %v", rejected, err)
	}
}

func TestAuditCaseContractSurvivesEditedToolSchema(t *testing.T) {
	ts := NewToolSet(nil, "")
	tool := ts.addFinding()
	tools := requireAuditCaseSchema([]actool.CoreTool{DecorateTool(tool, "custom description", map[string]any{"type": "object", "properties": map[string]any{}, "required": []string{"summary"}})})
	raw, _ := json.Marshal(tools[0].InputSchema())
	var schema map[string]json.RawMessage
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var required []string
	if err := json.Unmarshal(schema["required"], &required); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range required {
		found = found || x == "audit_case"
	}
	if !found || tools[0].Description() != "custom description" {
		t.Fatal("evidence contract lost or description overwritten")
	}
	legacy := map[string]any{"type": "object", "properties": map[string]any{"audit_case": map[string]any{"type": "object", "description": "operator case guidance", "properties": map[string]any{"source_revision": map[string]any{"type": "string", "description": "operator revision guidance"}}}}}
	updated := requireAuditCaseSchema([]actool.CoreTool{DecorateTool(ts.saveFindingAudit(), "operator tool guidance", legacy)})
	b, _ := json.Marshal(updated[0].InputSchema())
	var current map[string]any
	if err := json.Unmarshal(b, &current); err != nil {
		t.Fatal(err)
	}
	caseSchema := current["properties"].(map[string]any)["audit_case"].(map[string]any)
	properties := caseSchema["properties"].(map[string]any)
	if caseSchema["description"] != "operator case guidance" || properties["reasoning"] == nil || properties["source_revision"].(map[string]any)["description"] != "operator revision guidance" {
		t.Fatal("old nested schema was not upgraded without losing operator prose")
	}
}

func TestAuditFinalGoalCannotBypassCoverageGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("audit gate", "local source contract", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	workspace := t.TempDir()
	ts.SetAuditWorkspace(workspace)
	root := ts.auditRoot()
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "app.go"), []byte("checked source"), 0600); err != nil {
		t.Fatal(err)
	}
	goal, err := d.Exploration(task.ExplorationID).AddGoal(map[string]any{"text": "complete audit materials"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	fact, err := d.Exploration(task.ExplorationID).AddNode("fact", map[string]any{"summary": "test source was read"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": fact})
	res, err := ts.proveGoal().Call(t.Context(), proof, nil)
	if err != nil || !res.IsError || ts.GoalMet {
		t.Fatalf("goal bypassed missing audit materials: %+v %v", res, err)
	}
	node, err := d.Exploration(task.ExplorationID).GetNode(goal)
	if err != nil || node.State != "open" {
		t.Fatal("failed gate changed goal state")
	}
	res, err = ts.goalMet().Call(t.Context(), []byte(`{"reason":"done"}`), nil)
	if err != nil || !res.IsError || ts.GoalMet {
		t.Fatal("legacy goal_met bypassed audit gate")
	}
	refs := []audit.SourceEvidence{{ID: "source", Path: "app.go", StartLine: 1, EndLine: 1, Snippet: "checked source"}}
	m := audit.ThreatModel{SchemaVersion: audit.Version, Scope: "test source only", Revision: "test-v1", Components: []audit.Component{{ID: "app", Name: "app", Kind: "process"}}, Evidence: refs}
	for _, s := range "STRIDE" {
		m.Coverage = append(m.Coverage, audit.Coverage{ComponentID: "app", STRIDE: string(s), Status: "reviewed", Reason: "contract fixture"})
	}
	raw, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": m})
	res, err = ts.saveThreatModel().Call(t.Context(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("model: %+v %v", res, err)
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	l := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: m.Revision, ManifestHash: manifest.SHA256, Evidence: refs,
		Files: []audit.FileCoverage{{Path: "app.go", Status: "reviewed", Reason: "contract fixture"}},
		Units: []audit.CoverageUnit{{Surface: "app.go", Boundary: "caller/resource", Subsystem: "app", AttackClass: "authorization", Lifecycle: "default", Status: "reviewed", Paths: []string{"app.go"}, EvidenceIDs: []string{"source"}, Invariant: "test invariant", Method: "source", Result: "contract fixture"}}}
	records, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	l.ModelHash = audit.Summarize(records).Model.ContentHash
	raw, _ = json.Marshal(map[string]any{"expected_revision": 1, "ledger": l})
	res, err = ts.saveAuditCoverage().Call(t.Context(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("coverage: %+v %v", res, err)
	}
	res, err = ts.proveGoal().Call(t.Context(), proof, nil)
	if err != nil || res.IsError || !ts.GoalMet {
		t.Fatalf("complete zero-finding materials were blocked: %+v %v", res, err)
	}
	if err = os.WriteFile(filepath.Join(root, "new.go"), []byte("unchecked"), 0600); err != nil {
		t.Fatal(err)
	}
	ts.GoalMet = false
	res, err = ts.goalMet().Call(t.Context(), []byte(`{"reason":"reuse old audit"}`), nil)
	if err != nil || !res.IsError || ts.GoalMet {
		t.Fatal("new source reused old completion")
	}
}
