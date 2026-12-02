package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func modelingFixture(t *testing.T) ThreatModel {
	t.Helper()
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var m ThreatModel
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if err = PrepareThreatModel(t.Context(), "../examples/audit-demo/source", &m); err != nil {
		t.Fatal(err)
	}
	if s := AssessModeling(&m, true, ""); s.State != "ready" {
		t.Fatalf("fixture: %+v", s)
	}
	return m
}

func TestModelingFoundationAllowsUnknownsWithoutInventingFindings(t *testing.T) {
	m := modelingFixture(t)
	m.Threats = nil
	if s := AssessModeling(&m, true, ""); s.State != "ready" {
		t.Fatalf("zero threats must be legitimate: %+v", s)
	}
	m.EntryPoints[0].Status = "unknown"
	m.EntryPoints[0].ValidationPlan = "核对实际路由挂载与部署条件"
	if s := AssessModeling(&m, true, ""); s.State != "ready" {
		t.Fatalf("planned unknown must not deadlock auditing: %+v", s)
	}
	m.EntryPoints[0].ValidationPlan = ""
	if s := AssessModeling(&m, true, ""); s.State != "draft" {
		t.Fatal("unplanned unknown accepted", s)
	}
	m = modelingFixture(t)
	m.Controls[5].ValidationPlan = ""
	if s := AssessModeling(&m, true, ""); s.State != "draft" {
		t.Fatal("unknown dependency behavior treated as reviewed", s)
	}
	m = modelingFixture(t)
	m.ElementCoverage = m.ElementCoverage[1:]
	if s := AssessModeling(&m, true, ""); s.State != "draft" {
		t.Fatal("flow STRIDE omission accepted", s)
	}
}

func TestModelingHostRejectsSelfCertifiedEvidenceAndStaleSource(t *testing.T) {
	m := modelingFixture(t)
	m.Evidence[0].Snippet = "invented code"
	m.Evidence[0].Verified = true
	m.ManifestHash = strings.Repeat("f", 64)
	if err := PrepareThreatModel(t.Context(), "../examples/audit-demo/source", &m); err != nil {
		t.Fatal(err)
	}
	if m.Evidence[0].Verified || m.ManifestHash == strings.Repeat("f", 64) {
		t.Fatal("caller-owned certification accepted")
	}
	if AssessModeling(&m, true, "").State != "draft" {
		t.Fatal("fabrication released dispatch")
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	m = modelingFixture(t)
	status := AssessModeling(&m, true, "")
	if got := RecheckModelingSource(t.Context(), dir, status); got.State != "ready" {
		t.Fatal(got)
	}
	// A new file outside every quoted line still invalidates the model snapshot.
	if err := os.WriteFile(filepath.Join(dir, "new-route.go"), []byte("package newroute\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := RecheckModelingSource(t.Context(), dir, status); got.State != "stale" {
		t.Fatal("unquoted source change ignored", got)
	}
	if got := AssessModeling(&m, true, strings.Repeat("0", 64)); got.State != "stale" {
		t.Fatal(got)
	}
}

func TestModelingRejectsDanglingAndDuplicateReferences(t *testing.T) {
	for _, change := range []func(*ThreatModel){
		func(m *ThreatModel) { m.EntryPoints[0].ComponentID = "absent" },
		func(m *ThreatModel) { m.Flows[0].EvidenceIDs = []string{"absent"} },
		func(m *ThreatModel) { m.ElementCoverage[0].ID = "absent" },
		func(m *ThreatModel) { m.ElementCoverage = append(m.ElementCoverage, m.ElementCoverage[0]) },
		func(m *ThreatModel) { m.Controls = append(m.Controls, m.Controls[0]) },
		func(m *ThreatModel) { m.Assumptions[0].Status = "confirmed" },
	} {
		m := modelingFixture(t)
		change(&m)
		if m.Validate() == nil {
			t.Fatal("invalid modeling reference/status accepted")
		}
	}
}

func TestModelingLegacyReadabilityDoesNotBypassNewSourceAudit(t *testing.T) {
	c := fixture(t)
	if err := c.ThreatModel.Validate(); err != nil {
		t.Fatal(err)
	}
	if s := AssessModeling(c.ThreatModel, true, ""); s.State != "draft" {
		t.Fatal("legacy model bypassed new foundation", s)
	}
	if s := AssessModeling(nil, false, ""); s.Required || s.State != "not_required" {
		t.Fatal(s)
	}
	if s := AssessModeling(c.ThreatModel, false, ""); s.Required || s.State != "not_required" {
		t.Fatal("legacy task was forced to migrate", s)
	}
	if s := AssessModeling(nil, true, ""); s.State != "pending" {
		t.Fatal(s)
	}
}
