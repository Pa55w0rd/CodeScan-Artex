package server

import (
	"fmt"
	"github.com/Autumn-27/artex/audit"
	"strings"
	"testing"
)

func TestCodeMapAPIAndFoundationTranscriptSessions(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *row.TaskID
	if err = copyDirTree("../examples/audit-demo/source", s.sourceRoot(id)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE tasks SET source_path='source' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	w := request("GET", fmt.Sprintf("/api/tasks/%d/code-map?section=files", id), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "source_manifest_sha256") || !strings.Contains(w.Body.String(), "app.py") {
		t.Fatal(w.Code, w.Body)
	}
	for _, role := range []string{"codeanalyst", "threatmodeler"} {
		filter, ok := parseActivitySession(role)
		if !ok || filter.Worker != role || filter.NodeID != nil {
			t.Fatal(role, filter, ok)
		}
		a, err := s.m.pg.GetAgentByKey(role)
		if err != nil || a == nil || !a.Builtin {
			t.Fatal("缺少内置独立角色", role, a, err)
		}
	}
}

func TestFoundationRoutingAcrossTaskModesAndStaleMaterials(t *testing.T) {
	for _, mode := range []string{audit.ModeCodeAudit, audit.ModeFullAudit, audit.ModeThreatModel} {
		t.Run(mode, func(t *testing.T) {
			code := audit.CodeMapStatus{Required: true, State: "pending"}
			model := audit.ModelingStatus{Required: mode != audit.ModeCodeAudit, State: "pending"}
			if got := foundationRole(code, model); got != "codeanalyst" {
				t.Fatal(got)
			}
			code.State = "ready"
			want := "threatmodeler"
			if mode == audit.ModeCodeAudit {
				want = "planner"
			}
			if got := foundationRole(code, model); got != want {
				t.Fatal(got, want)
			}
			model.State = "ready"
			if got := foundationRole(code, model); got != "planner" {
				t.Fatal(got)
			}
			code.State = "stale"
			if got := foundationRole(code, model); got != "codeanalyst" {
				t.Fatal("过期地图被跳过", got)
			}
		})
	}
}

func seedReadyCodeMapFixture(t *testing.T, s *Server, id int64, root string, model *audit.ThreatModel) *audit.Record {
	t.Helper()
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{}
	for _, file := range manifest.Files {
		paths = append(paths, file.Path)
	}
	refs := []string{}
	for _, e := range model.Evidence {
		refs = append(refs, e.ID)
	}
	m := &audit.CodeMap{SchemaVersion: audit.CodeMapVersion, Revision: model.Revision, ManifestHash: manifest.SHA256, Purpose: "测试源码地图", Capabilities: "测试静态依据", Evidence: model.Evidence, Entries: model.EntryPoints, Unknowns: []audit.ModelAssumption{{ID: "dynamic", Statement: "运行配置尚未提供", Status: "unknown", ValidationPlan: "部署前提供实际配置"}}}
	for _, c := range model.Components {
		m.Modules = append(m.Modules, audit.CodeModule{ID: c.ID, Name: c.Name, Responsibility: "样例模块事实", Paths: paths, EvidenceIDs: refs})
	}
	for _, kind := range audit.SurfaceKinds {
		state := "not_applicable"
		for _, e := range m.Entries {
			if e.Kind == kind {
				state = "checked"
			}
		}
		m.Surfaces = append(m.Surfaces, audit.SurfaceReview{ID: kind, Status: state, Reason: "已复核完整测试样例", EvidenceIDs: refs})
	}
	if _, err = audit.PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal(err)
	}
	if status := audit.AssessCodeMap(m, manifest, true); status.State != "ready" {
		t.Fatal(status)
	}
	rs, err := s.m.pg.AuditHistory(t.Context(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.m.pg.SaveAuditRecord(t.Context(), id, 0, "code_map", audit.Summarize(rs).Revision, m, "codeanalyst")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.EnsureCodeUnderstanding(t.Context(), id, root); err != nil {
		t.Fatal(err)
	}
	return r
}
