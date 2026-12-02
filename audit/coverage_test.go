package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ledgerFixture(t *testing.T, root string) CoverageLedger {
	t.Helper()
	m, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "app.go"))
	if err != nil {
		t.Fatal(err)
	}
	l := CoverageLedger{SchemaVersion: CoverageVersion, Revision: "test-v1", ManifestHash: m.SHA256,
		Files:    []FileCoverage{{Path: "app.go", Status: "reviewed", Reason: "checked test invariant"}},
		Evidence: []SourceEvidence{{ID: "code", Path: "app.go", StartLine: 1, EndLine: 1, Snippet: string(b)}},
		Units:    []CoverageUnit{{Surface: "handler", Boundary: "caller/resource", Subsystem: "api", AttackClass: "authorization", Lifecycle: "read", Status: "reviewed", Paths: []string{"app.go"}, EvidenceIDs: []string{"code"}, Invariant: "owner is checked", Method: "source", Result: "test source was inspected"}},
	}
	if err = PrepareCoverage(t.Context(), root, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSourceInventoryIncludesHiddenAndRuntimeDirectories(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{".github/workflows/ci.yml": "jobs: {}", "dist/entry.js": "production entry", "app.go": "source", ".git/config": "git metadata"} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 3 || m.Files[0].Path != ".github/workflows/ci.yml" || m.Files[2].Path != "dist/entry.js" {
		t.Fatal(m.Files)
	}
	if err = os.WriteFile(filepath.Join(root, "new.go"), []byte("new entry"), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := SnapshotSource(t.Context(), root)
	if err != nil || next.SHA256 == m.SHA256 {
		t.Fatalf("new file failed to invalidate inventory: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := SnapshotSource(ctx, root); err == nil {
		t.Fatal("canceled inventory succeeded")
	}
}

func TestCoverageRejectsStaleOrUnsupportedCompletion(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("real source"), 0600); err != nil {
		t.Fatal(err)
	}
	l := ledgerFixture(t, root)
	if a := AssessCoverage(&l, l.Manifest); !a.Ready || a.ReviewedFiles != 1 {
		t.Fatal(a)
	}
	l.Evidence[0].Snippet = "invented source"
	l.Evidence[0].Verified = true
	if err := PrepareCoverage(t.Context(), root, &l); err != nil {
		t.Fatal(err)
	}
	if AssessCoverage(&l, l.Manifest).Ready {
		t.Fatal("model verified flag bypassed source verification")
	}
	l = ledgerFixture(t, root)
	if err := os.WriteFile(filepath.Join(root, "parallel-writer.go"), []byte("unchecked writer"), 0600); err != nil {
		t.Fatal(err)
	}
	current, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if AssessCoverage(&l, current).Ready {
		t.Fatal("old checks cover newly added file")
	}
	if PrepareCoverage(t.Context(), root, &l) == nil {
		t.Fatal("stale manifest accepted")
	}
	l.ManifestHash = current.SHA256
	if err = PrepareCoverage(t.Context(), root, &l); err != nil {
		t.Fatal(err)
	}
	if a := AssessCoverage(&l, current); a.Ready || a.PendingFiles != 1 {
		t.Fatal(a)
	}
	l.Files[1].Status = "excluded"
	if AssessCoverage(&l, current).Ready {
		t.Fatal("unjustified exclusion accepted")
	}
	l.Files[1].Reason = "explicitly outside this test's source scope"
	if a := AssessCoverage(&l, current); !a.Ready || a.ExcludedFiles != 1 || a.ReviewedFiles != 1 {
		t.Fatal(a)
	}
	l.Units[0].EvidenceIDs = []string{"missing"}
	if AssessCoverage(&l, current).Ready {
		t.Fatal("dangling semantic check accepted")
	}
}

func TestCoverageInventoryDoesNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("platform does not permit test symlinks")
	}
	m, err := SnapshotSource(t.Context(), root)
	if err != nil || len(m.Files) != 1 || m.Files[0].Kind != "unsupported" || m.Files[0].SHA256 != "" {
		t.Fatalf("link was followed: %+v %v", m, err)
	}
}

func appendDeliveryRecord(t *testing.T, rs []Record, kind string, doc any) []Record {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	r := Record{Kind: kind, SubjectID: 1, Revision: len(rs) + 1, Document: b, ContentHash: Digest(json.RawMessage(b)), Actor: "test", CreatedAt: "2026-10-28T00:00:00Z"}
	if len(rs) > 0 {
		r.PreviousHash = rs[len(rs)-1].EventHash
	}
	r.EventHash = r.Hash()
	return append(rs, r)
}

func TestDeliveryGateChecksFreshReportsAndCurrentSource(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("real source"), 0600); err != nil {
		t.Fatal(err)
	}
	l := ledgerFixture(t, root)
	m := ThreatModel{SchemaVersion: Version, Scope: "contract test", Revision: l.Revision, Components: []Component{{ID: "app", Name: "test", Kind: "process"}}, Evidence: l.Evidence}
	for _, s := range "STRIDE" {
		m.Coverage = append(m.Coverage, Coverage{ComponentID: "app", STRIDE: string(s), Status: "reviewed", Reason: "contract test marker"})
	}
	in := DeliveryInput{TaskRecords: appendDeliveryRecord(t, nil, "threat_model", m)}
	l.ModelHash = in.TaskRecords[0].ContentHash
	in.TaskRecords = appendDeliveryRecord(t, in.TaskRecords, "coverage_ledger", l)
	g, err := InspectDelivery(t.Context(), root, in)
	if err != nil || !g.Ready || g.FindingCount != 0 {
		t.Fatalf("zero-finding delivery should be valid: %+v %v", g, err)
	}
	modelChanged := in
	m.Scope = "revised trust model"
	modelChanged.TaskRecords = appendDeliveryRecord(t, append([]Record{}, in.TaskRecords...), "threat_model", m)
	if g, err = InspectDelivery(t.Context(), root, modelChanged); err != nil || g.Ready {
		t.Fatalf("old semantic checks reused a revised model: %+v %v", g, err)
	}
	in.ActiveIntents = 1
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready {
		t.Fatalf("active work was ignored: %+v %v", g, err)
	}
	in.ActiveIntents = 0
	in.Findings = []DeliveryFinding{{ID: 10}}
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready || !strings.Contains(strings.Join(g.Gaps, " "), "缺少结构化") {
		t.Fatalf("legacy finding bypassed gate: %+v %v", g, err)
	}
	in.Findings = nil
	if err = os.WriteFile(filepath.Join(root, "app.go"), []byte("changed source"), 0600); err != nil {
		t.Fatal(err)
	}
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready {
		t.Fatalf("changed source reused old coverage: %+v %v", g, err)
	}
}
