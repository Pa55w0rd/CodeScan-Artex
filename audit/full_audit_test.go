package audit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFullAuditModelReadyStillRequiresCoverageAndBoundFindings(t *testing.T) {
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model ThreatModel
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	if err = PrepareThreatModel(t.Context(), root, &model); err != nil {
		t.Fatal(err)
	}
	in := DeliveryInput{TaskMode: ModeFullAudit, RequireModeling: true, TaskRecords: appendDeliveryRecord(t, nil, "threat_model", model)}
	g, err := InspectDelivery(t.Context(), root, in)
	if err != nil || g.Ready || !strings.Contains(strings.Join(g.Gaps, " "), "覆盖") {
		t.Fatal("model-only material completed a full audit", g, err)
	}
	manifest, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	l := CoverageLedger{SchemaVersion: CoverageVersion, Revision: model.Revision, ModelHash: in.TaskRecords[0].ContentHash, ManifestHash: manifest.SHA256, Evidence: model.Evidence}
	for _, f := range manifest.Files {
		status, reason := "excluded", "supporting fixture data; handler review is recorded in app.py"
		if f.Path == "app.py" {
			status = "reviewed"
			reason = "fixture handler and path invariant inspected"
		}
		l.Files = append(l.Files, FileCoverage{Path: f.Path, Status: status, Reason: reason})
	}
	l.Units = []CoverageUnit{{Surface: model.EntryPoints[0].Locator, Boundary: model.Boundaries[0].Name, Subsystem: "demo", AttackClass: "path traversal", Lifecycle: "read", Status: "reviewed", Paths: []string{"app.py"}, EvidenceIDs: []string{model.Evidence[0].ID}, Invariant: "resolved path must stay within ROOT", Method: "source", Result: "fixture source reviewed"}}
	if err = PrepareCoverage(t.Context(), root, &l); err != nil {
		t.Fatal(err)
	}
	in.TaskRecords = appendDeliveryRecord(t, in.TaskRecords, "coverage_ledger", l)
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || !g.Ready {
		t.Fatal("complete zero-finding fixture could not deliver", g, err)
	}
	b, err = os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.TaskMode = ModeCodeAudit
	c.ThreatIDs = nil
	c.ThreatModel = nil
	c.ThreatModelHash = ""
	in.Findings = []DeliveryFinding{{ID: 1, Case: &c, ReportFresh: true}}
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready || !strings.Contains(strings.Join(g.Gaps, " "), "威胁模型") {
		t.Fatal("full audit accepted standalone-case bypass", g, err)
	}
}
