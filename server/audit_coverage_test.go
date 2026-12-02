package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestAuditCoverageAPIRejectsStaleSourceAndKeepsModelBinding(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	tid := *row.TaskID
	root := s.sourceRoot(tid)
	if err = copyDirTree("../examples/audit-demo/source", root); err != nil {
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
	modelBody, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": c.ThreatModel})
	if w := request("PUT", fmt.Sprintf("/api/tasks/%d/threat-model", tid), string(modelBody)); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	path := fmt.Sprintf("/api/tasks/%d/audit/coverage", tid)
	w := request("GET", path, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var response struct {
		ModelHash  string                   `json:"threat_model_sha256"`
		Revision   int                      `json:"revision"`
		Manifest   audit.SourceManifest     `json:"source_manifest"`
		Assessment audit.CoverageAssessment `json:"assessment"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Revision != 1 || response.Assessment.Ready {
		t.Fatal("unplanned audit was marked complete")
	}
	l := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: c.Revision, ManifestHash: response.Manifest.SHA256, Evidence: c.Evidence,
		Units: []audit.CoverageUnit{{Surface: "app.py:Handler.do_GET", Boundary: "public/files", Subsystem: "demo", AttackClass: "file access", Lifecycle: "read", Status: "reviewed", Paths: []string{"app.py"}, EvidenceIDs: c.Trace, Invariant: "public directory containment", Method: "source", Result: "fixture was checked"}}}
	l.ModelHash = response.ModelHash
	for _, file := range response.Manifest.Files {
		status, reason := "excluded", "fixture canary or public data, not executable code"
		if file.Path == "app.py" {
			status, reason = "reviewed", "checked fixture handler"
		}
		l.Files = append(l.Files, audit.FileCoverage{Path: file.Path, Status: status, Reason: reason})
	}
	body, _ := json.Marshal(map[string]any{"expected_revision": 1, "ledger": l})
	w = request("PUT", path, string(body))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil || !response.Assessment.Ready || response.Revision != 2 {
		t.Fatalf("coverage save: %+v %v", response, err)
	}
	// Coverage shares the task chain, but must not be decoded as its threat model.
	caseBody, _ := json.Marshal(map[string]any{"expected_revision": 0, "audit_case": c})
	w = request("PUT", fmt.Sprintf("/api/exploration/findings/%d/audit", f.FindingID), string(caseBody))
	if w.Code != 200 {
		t.Fatal("coverage broke model binding", w.Code, w.Body)
	}
	gate := request("GET", fmt.Sprintf("/api/tasks/%d/audit/gate", tid), "")
	if gate.Code != 200 {
		t.Fatal(gate.Code, gate.Body)
	}
	var g audit.DeliveryGate
	if err = json.Unmarshal(gate.Body.Bytes(), &g); err != nil || g.Ready {
		t.Fatal("unreviewed STRIDE/report gaps were hidden", err)
	}
	export := request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-zip", f.FindingID), "")
	if export.Code != 200 {
		t.Fatal(export.Code, export.Body)
	}
	bundlePath := filepath.Join(t.TempDir(), "coverage-evidence.zip")
	if err = os.WriteFile(bundlePath, export.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err = audit.VerifyBundle(bundlePath); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(export.Body.Bytes()), int64(export.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	foundCoverage := false
	for _, file := range z.File {
		foundCoverage = foundCoverage || file.Name == fmt.Sprintf("audit/%d/coverage-ledger.json", f.FindingID)
	}
	if !foundCoverage {
		t.Fatal("export lost task coverage ledger")
	}
	if err = os.WriteFile(filepath.Join(root, "new-handler.py"), []byte("new entry"), 0600); err != nil {
		t.Fatal(err)
	}
	stale, _ := json.Marshal(map[string]any{"expected_revision": 2, "ledger": l})
	if w = request("PUT", path, string(stale)); w.Code != 422 {
		t.Fatal("stale source accepted", w.Code, w.Body)
	}
	if w = request("GET", path, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Assessment.Ready || response.Assessment.PendingFiles != 1 {
		t.Fatalf("new file hidden: %+v %v", response, err)
	}
}
