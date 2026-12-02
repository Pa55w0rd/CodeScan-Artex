package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIndependentAuditDeliveryDoesNotRequireModelButKeepsCoverage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("real source"), 0600); err != nil {
		t.Fatal(err)
	}
	l := ledgerFixture(t, root)
	in := DeliveryInput{TaskMode: ModeCodeAudit, TaskRecords: appendDeliveryRecord(t, nil, "coverage_ledger", l)}
	g, err := InspectDelivery(t.Context(), root, in)
	if err != nil || !g.Ready {
		t.Fatalf("independent audit blocked by missing model: %+v %v", g, err)
	}
	in.TaskMode = ModeLegacy
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready || !strings.Contains(strings.Join(g.Gaps, " "), "缺少任务威胁模型") {
		t.Fatalf("legacy lost its model gate: %+v %v", g, err)
	}
	in.TaskMode = ModeCodeAudit
	if err = os.WriteFile(filepath.Join(root, "new.go"), []byte("new source"), 0600); err != nil {
		t.Fatal(err)
	}
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready {
		t.Fatalf("new unreviewed file passed: %+v %v", g, err)
	}
}

func TestIndependentModelDeliveryDoesNotRequireAuditLedgerOrPoC(t *testing.T) {
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var m ThreatModel
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if err = PrepareThreatModel(t.Context(), root, &m); err != nil {
		t.Fatal(err)
	}
	in := DeliveryInput{TaskMode: ModeThreatModel, RequireModeling: true, TaskRecords: appendDeliveryRecord(t, nil, "threat_model", m)}
	g, err := InspectDelivery(t.Context(), root, in)
	if err != nil || !g.Ready {
		t.Fatalf("model-only delivery blocked: %+v %v", g, err)
	}
	in.ActiveIntents = 1
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready {
		t.Fatalf("mixed active audit intent accepted: %+v %v", g, err)
	}
	in.ActiveIntents = 0
	if err = os.WriteFile(filepath.Join(root, "new.py"), []byte("new source"), 0600); err != nil {
		t.Fatal(err)
	}
	if g, err = InspectDelivery(t.Context(), root, in); err != nil || g.Ready {
		t.Fatalf("stale model passed: %+v %v", g, err)
	}
}

func TestIndependentAuditCaseKeepsEvidenceAndPoCRequirements(t *testing.T) {
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.ThreatIDs = nil
	c.ThreatModel = nil
	c.ThreatModelHash = ""
	c.TaskMode = ModeCodeAudit
	if q := c.Assess(); q.State != "poc_generated" {
		t.Fatalf("standalone case still needs model: %+v", q)
	}
	c.PoC = nil
	if q := c.Assess(); len(q.Gaps) == 0 || q.State == "poc_generated" {
		t.Fatalf("missing PoC accepted: %+v", q)
	}
}
