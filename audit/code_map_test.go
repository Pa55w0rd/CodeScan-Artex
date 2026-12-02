package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func codeMapFixture(t *testing.T) (string, *CodeMap, *SourceManifest) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("package app\nfunc Handle() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	m := &CodeMap{SchemaVersion: CodeMapVersion, Revision: "test-source", ManifestHash: manifest.SHA256, Purpose: "HTTP测试服务", Capabilities: "Go语法导航，动态调用未知", Modules: []CodeModule{{ID: "app", Name: "应用", Responsibility: "注册接口", Paths: []string{"app.go"}, EvidenceIDs: []string{"e"}}}, Entries: []EntryPoint{{ID: "get", Kind: "http", Locator: "GET /example", Handler: "Handle", ComponentID: "app", Authentication: "待检查的认证链", Authorization: "待审对象授权", Exposure: "external", Condition: "静态注册", Status: "confirmed", EvidenceIDs: []string{"e"}}}, Evidence: []SourceEvidence{{ID: "e", Path: "app.go", StartLine: 2, EndLine: 2, Snippet: "func Handle() {}"}}, Relations: []CodeRelation{{ID: "dynamic", Kind: "call", From: "Handle", To: "unknown", Detail: "运行时扩展调用", Status: "unknown", ValidationPlan: "需要运行配置和扩展源码"}}}
	for _, kind := range SurfaceKinds {
		status := "not_applicable"
		if kind == "http" {
			status = "checked"
		}
		m.Surfaces = append(m.Surfaces, SurfaceReview{ID: kind, Status: status, Reason: "已核对整个测试样例注册位置", EvidenceIDs: []string{"e"}})
	}
	if _, err = PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal(err)
	}
	return root, m, manifest
}

func TestCodeMapRequiresSourceEvidenceAndCompleteFileInventory(t *testing.T) {
	root, m, manifest := codeMapFixture(t)
	if s := AssessCodeMap(m, manifest, true); s.State != "ready" {
		t.Fatal(s)
	}
	// A forged host flag cannot turn a fabricated quote into verified evidence.
	m.Evidence[0].Snippet = "invented"
	m.Evidence[0].Verified = true
	if _, err := PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal(err)
	}
	if s := AssessCodeMap(m, manifest, true); s.State == "ready" || m.Evidence[0].Verified {
		t.Fatal("fabricated source accepted", s)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("DEBUG=true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if s := AssessCodeMap(m, changed, true); s.State != "stale" {
		t.Fatal("source change not detected", s)
	}
	m.ManifestHash = changed.SHA256
	if s := AssessCodeMap(m, changed, true); !strings.Contains(strings.Join(s.Gaps, "|"), ".env") {
		t.Fatal("hidden config missing from denominator", s)
	}
}

func TestCodeMapPatchRetainsOtherModulesAndRejectsProjection(t *testing.T) {
	_, m, _ := codeMapFixture(t)
	next, err := MergeCodeMap(m, json.RawMessage(`{"relations":[{"id":"second","kind":"dependency","from":"lock","to":"unknown","detail":"缺缓存","status":"unknown","evidence_ids":[],"validation_plan":"补充依赖源码"}]}`))
	if err != nil || len(next.Modules) != 1 || len(next.Relations) != 2 || len(next.Evidence) != 1 {
		t.Fatal(next, err)
	}
	if _, err = MergeCodeMap(m, json.RawMessage(`{"partial":true,"document":{}}`)); err == nil {
		t.Fatal("read projection accepted as write")
	}
	if _, err = MergeCodeMap(m, json.RawMessage(`{"modules":[{"id":"same"},{"id":"same"}]}`)); err == nil {
		t.Fatal("duplicate ids accepted")
	}
}

func TestCodeMapDoesNotConferAuditCoverage(t *testing.T) {
	_, m, _ := codeMapFixture(t)
	checks := RequiredMapChecks(m)
	if len(checks) != 2 || checks[0].Status != "planned" {
		t.Fatal(checks)
	}
	l := &CoverageLedger{CodeMapHash: Digest(m), Units: checks}
	if gaps := CodeMapCoverageGaps(m, l); len(gaps) != 2 {
		t.Fatal("map treated as audit", gaps)
	}
	for i := range l.Units {
		l.Units[i].Status = "reviewed"
		l.Units[i].Method = "structure"
	}
	if len(CodeMapCoverageGaps(m, l)) == 0 {
		t.Fatal("structure inspection closed semantic checks")
	}
	for i := range l.Units {
		l.Units[i].Method = "source"
	}
	if gaps := CodeMapCoverageGaps(m, l); len(gaps) != 0 {
		t.Fatal(gaps)
	}
	l.CodeMapHash = "old"
	if len(CodeMapCoverageGaps(m, l)) == 0 {
		t.Fatal("outdated map binding accepted")
	}
}

func TestCodeMapSurfaceContradictionAndUnknownPlan(t *testing.T) {
	_, m, manifest := codeMapFixture(t)
	m.Surfaces[0].Status = "not_applicable"
	if s := AssessCodeMap(m, manifest, true); s.State == "ready" {
		t.Fatal("excluded known HTTP entry", s)
	}
	m.Relations[0].ValidationPlan = ""
	if s := AssessCodeMap(m, manifest, true); !strings.Contains(strings.Join(s.Gaps, "|"), "核验计划") {
		t.Fatal(s)
	}
}

func TestCodeMapDirectoryInventoryIsHostEnumeratedAndStillNotAudited(t *testing.T) {
	root, m, _ := codeMapFixture(t)
	if err := os.Mkdir(filepath.Join(root, "src"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "service.py"), []byte("def run(): pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	m.ManifestHash = manifest.SHA256
	m.Modules[0].PathPrefixes = []string{"src/"}
	if _, err = PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal(err)
	}
	if len(m.Modules[0].Paths) != 1 {
		t.Fatal("不应把目录内文件复制进模块正文", m.Modules)
	}
	if s := AssessCodeMap(m, manifest, true); s.State != "ready" {
		t.Fatal("前缀未参与宿主文件归属检查", s)
	}
	if checks := RequiredMapChecks(m); checks[0].Status != "planned" {
		t.Fatal(checks)
	}
	m.Modules[0].PathPrefixes = []string{"../escape"}
	if _, err = PrepareCodeMap(t.Context(), root, m); err == nil {
		t.Fatal("接受目录越界")
	}
}

func TestCodeMapMissingLocalPrefixRetainsDraftAndValidEvidence(t *testing.T) {
	root, m, manifest := codeMapFixture(t)
	m.Modules = append(m.Modules, CodeModule{ID: "not-yet-found", Name: "待复核目录", Responsibility: "模型提出的候选模块", PathPrefixes: []string{"missing/"}, EvidenceIDs: []string{"e"}})
	if _, err := PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal("候选目录错误丢弃了其他草稿", err)
	}
	s := AssessCodeMap(m, manifest, true)
	if s.State != "draft" || !strings.Contains(strings.Join(s.Gaps, "|"), "missing/") || !m.Evidence[0].Verified {
		t.Fatal("错误目录应保留明确缺口且不能放行", s)
	}
}

func TestCodeMapFutureEvidenceReferenceIsDraftUntilActualQuoteArrives(t *testing.T) {
	root, m, manifest := codeMapFixture(t)
	m.Modules[0].EvidenceIDs = []string{"next-batch-evidence"}
	if _, err := PrepareCodeMap(t.Context(), root, m); err != nil {
		t.Fatal("跨批次引用应作为明确缺口保留", err)
	}
	s := AssessCodeMap(m, manifest, true)
	if s.State != "draft" || !strings.Contains(strings.Join(s.Gaps, "|"), "next-batch-evidence") {
		t.Fatal("缺失的引用被当成真实证据", s)
	}
}
