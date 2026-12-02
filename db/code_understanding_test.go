package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestCodeMapCASOwnershipModelBindingAndSourceDrift(t *testing.T) {
	d, task, _, _ := auditDBFixture(t)
	if _, err := d.Exec(`UPDATE tasks SET source_path='source' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	before, err := d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || !before.RequireCodeMap {
		t.Fatal("未启动的源码任务可绕过地图交付检查", before, err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("def handle(): pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	m := &audit.CodeMap{SchemaVersion: audit.CodeMapVersion, Revision: "test", ManifestHash: manifest.SHA256, Purpose: "样例", Capabilities: "静态文本", Modules: []audit.CodeModule{{ID: "app", Name: "应用", Responsibility: "处理输入", Paths: []string{"app.py"}, EvidenceIDs: []string{"e"}}}, Evidence: []audit.SourceEvidence{{ID: "e", Path: "app.py", StartLine: 1, EndLine: 1, Snippet: "def handle(): pass"}}, Unknowns: []audit.ModelAssumption{{ID: "calls", Statement: "动态调用未知", Status: "unknown", ValidationPlan: "补充运行配置"}}}
	for _, kind := range audit.SurfaceKinds {
		m.Surfaces = append(m.Surfaces, audit.SurfaceReview{ID: kind, Status: "not_applicable", Reason: "已检查样例的全部注册代码", EvidenceIDs: []string{"e"}})
	}
	if _, err = audit.PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal(err)
	}
	r, err := d.SaveAuditRecord(t.Context(), task.ID, 0, "code_map", 1, m, "codeanalyst")
	if err != nil {
		t.Fatal(err)
	}
	status, err := d.EnsureCodeUnderstanding(t.Context(), task.ID, root)
	if err != nil || status.State != "ready" {
		t.Fatal(status, err)
	}
	modeling, err := d.ThreatModelingStatus(t.Context(), task.ID)
	if err != nil || modeling.State != "stale" {
		t.Fatal("旧模型未失效", modeling, err)
	}
	var count int
	if _, err = d.EnsureCodeUnderstanding(t.Context(), task.ID, root); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'audit_phase'='code_understanding'`, task.ExplorationID).Scan(&count); err != nil || count != 1 {
		t.Fatal("阶段重复", count, err)
	}
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "coverage_ledger", r.Revision, map[string]any{"code_map_sha256": "old"}, "planner"); err == nil {
		t.Fatal("接受过期地图绑定")
	}
	if _, err = d.SaveAuditRecord(t.Context(), task.ID, 0, "code_map", 0, m, "codeanalyst"); err == nil {
		t.Fatal("接受过期CAS")
	}
	other, err := d.CreateTask("其他任务", "读地图", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err = d.Exploration(other.ExplorationID).CodeUnderstandingStatus(t.Context(), task.ID, root); err == nil {
		t.Fatal("跨任务读取地图")
	}
	if err = os.WriteFile(filepath.Join(root, ".env"), []byte("NEW=true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status, err = d.EnsureCodeUnderstanding(t.Context(), task.ID, root)
	if err != nil || status.State != "stale" {
		t.Fatal(status, err)
	}
	input, err := d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || !input.RequireCodeMap {
		t.Fatal(input, err)
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = audit.VerifyRecords(rs); err != nil {
		t.Fatal(err)
	}
	var restored audit.CodeMap
	if err = json.Unmarshal(audit.Summarize(rs).CodeMap.Document, &restored); err != nil || restored.Purpose != m.Purpose {
		t.Fatal(restored, err)
	}
}
