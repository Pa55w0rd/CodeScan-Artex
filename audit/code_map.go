package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
)

const CodeMapVersion = "artex-code-map/v1"
const CodeUnderstandingPhase = "code_understanding"

var SurfaceKinds = []string{"http", "rpc", "graphql", "websocket", "event", "job", "cli", "library", "other"}

type CodeModule struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Responsibility string   `json:"responsibility"`
	Paths          []string `json:"paths"`
	PathPrefixes   []string `json:"path_prefixes,omitempty"`
	EvidenceIDs    []string `json:"evidence_ids"`
}

type SurfaceReview struct {
	ID             string   `json:"id"`     // one of SurfaceKinds
	Status         string   `json:"status"` // checked / not_applicable / unknown
	Reason         string   `json:"reason"`
	EvidenceIDs    []string `json:"evidence_ids"`
	ValidationPlan string   `json:"validation_plan,omitempty"`
}

// CodeRelation distinguishes a source fact from an inference or unresolved edge.
// It also records dependency versions/origins without inventing a call graph.
type CodeRelation struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"` // call / dataflow / dependency / lifecycle
	From           string   `json:"from"`
	To             string   `json:"to"`
	Detail         string   `json:"detail"`
	Status         string   `json:"status"` // confirmed / inferred / unknown
	EvidenceIDs    []string `json:"evidence_ids"`
	ValidationPlan string   `json:"validation_plan,omitempty"`
}

type CodeMap struct {
	SchemaVersion string            `json:"schema_version"`
	Revision      string            `json:"source_revision"`
	ManifestHash  string            `json:"source_manifest_sha256"`
	Purpose       string            `json:"purpose"`
	Capabilities  string            `json:"analysis_capabilities"`
	Modules       []CodeModule      `json:"modules"`
	Entries       []EntryPoint      `json:"entry_points"`
	Surfaces      []SurfaceReview   `json:"surface_reviews"`
	Relations     []CodeRelation    `json:"relations"`
	Evidence      []SourceEvidence  `json:"evidence"`
	Unknowns      []ModelAssumption `json:"unknowns"`
}

type CodeMapStatus struct {
	Required     bool     `json:"required"`
	State        string   `json:"state"`
	Revision     int      `json:"revision"` // task chain CAS revision, not the source label
	MapHash      string   `json:"code_map_sha256,omitempty"`
	ManifestHash string   `json:"source_manifest_sha256,omitempty"`
	Modules      int      `json:"module_count"`
	Entries      int      `json:"entry_point_count"`
	Gaps         []string `json:"gaps"`
}

func PrepareCodeMap(ctx context.Context, root string, m *CodeMap) (*SourceManifest, error) {
	manifest, err := SnapshotSource(ctx, root)
	if err != nil {
		return nil, err
	}
	if m.SchemaVersion != CodeMapVersion || strings.TrimSpace(m.Revision) == "" || m.ManifestHash != manifest.SHA256 {
		return nil, fmt.Errorf("代码地图版本/源码摘要无效，请读取 get_code_map 的当前源码清单")
	}
	m.Evidence = VerifySources(root, m.Evidence)
	// Keep directory selectors compact. Membership is enumerated against the
	// fresh manifest during assessment, without copying thousands of paths into
	// every module projection. Missing local prefixes remain explicit draft gaps.
	return manifest, m.Validate()
}

func (m *CodeMap) Validate() error {
	refs := map[string]bool{}
	for _, e := range m.Evidence {
		if e.ID == "" || refs[e.ID] {
			return fmt.Errorf("地图证据 ID 为空或重复：%s", e.ID)
		}
		refs[e.ID] = true
	}
	check := func(id string, evidence []string, ids map[string]bool) error {
		if id == "" || ids[id] {
			return fmt.Errorf("地图条目 ID 为空或重复：%s", id)
		}
		ids[id] = true
		seenRefs := map[string]bool{}
		for _, ref := range evidence {
			if strings.TrimSpace(ref) == "" || seenRefs[ref] {
				return fmt.Errorf("地图 %s 的证据 ID 为空或重复", id)
			}
			seenRefs[ref] = true
		}
		return nil
	}
	modules := map[string]bool{}
	for _, x := range m.Modules {
		if err := check(x.ID, x.EvidenceIDs, modules); err != nil {
			return err
		}
		for _, prefix := range x.PathPrefixes {
			p := strings.TrimSuffix(prefix, "/")
			if p == "." || !fs.ValidPath(p) || strings.ContainsAny(p, ":\\") {
				return fmt.Errorf("模块前缀必须在源码目录内：%s", prefix)
			}
		}
	}
	ids := map[string]bool{}
	for _, x := range m.Entries {
		if err := check(x.ID, x.EvidenceIDs, ids); err != nil {
			return err
		}
		if !oneOf(x.Status, "confirmed", "unknown") || !oneOf(x.Kind, SurfaceKinds...) || !modules[x.ComponentID] {
			return fmt.Errorf("入口 %s 的状态、种类或模块引用无效", x.ID)
		}
	}
	ids = map[string]bool{}
	for _, x := range m.Surfaces {
		if err := check(x.ID, x.EvidenceIDs, ids); err != nil {
			return err
		}
		if !oneOf(x.ID, SurfaceKinds...) || !oneOf(x.Status, "checked", "not_applicable", "unknown") {
			return fmt.Errorf("暴露面复核 %s 无效", x.ID)
		}
	}
	ids = map[string]bool{}
	for _, x := range m.Relations {
		if err := check(x.ID, x.EvidenceIDs, ids); err != nil {
			return err
		}
		if !oneOf(x.Kind, "call", "dataflow", "dependency", "lifecycle") || !oneOf(x.Status, "confirmed", "inferred", "unknown") {
			return fmt.Errorf("关系 %s 的类型或精度无效", x.ID)
		}
	}
	ids = map[string]bool{}
	for _, x := range m.Unknowns {
		if err := check(x.ID, x.EvidenceIDs, ids); err != nil {
			return err
		}
		if strings.TrimSpace(x.Statement) == "" || strings.TrimSpace(x.ValidationPlan) == "" {
			return fmt.Errorf("未知项 %s 必须说明事实缺口及核验计划", x.ID)
		}
	}
	return nil
}

// AssessCodeMap checks traceability and inventory coverage, never semantic truth.
func AssessCodeMap(m *CodeMap, manifest *SourceManifest, required bool) CodeMapStatus {
	s := CodeMapStatus{Required: required, State: "not_required", Gaps: []string{}}
	if !required {
		return s
	}
	s.State = "pending"
	if m == nil {
		s.Gaps = append(s.Gaps, "尚未提交共享代码地图")
		return s
	}
	s.State, s.MapHash, s.ManifestHash, s.Modules, s.Entries = "draft", Digest(m), m.ManifestHash, len(m.Modules), len(m.Entries)
	gapSeen := map[string]bool{}
	gap := func(text string) {
		if !gapSeen[text] {
			s.Gaps = append(s.Gaps, text)
			gapSeen[text] = true
		}
	}
	if m.SchemaVersion != CodeMapVersion || m.Revision == "" {
		gap("代码地图版本无效")
	}
	if err := m.Validate(); err != nil {
		gap(err.Error())
	}
	if manifest != nil && m.ManifestHash != manifest.SHA256 {
		s.State = "stale"
		gap("代码地图对应的源码已变化")
		return s
	}
	if strings.TrimSpace(m.Purpose) == "" || strings.TrimSpace(m.Capabilities) == "" || len(m.Modules) == 0 {
		gap("缺少系统目的、分析能力边界或模块")
	}
	verified := map[string]bool{}
	for _, e := range m.Evidence {
		verified[e.ID] = e.Verified
		if !e.Verified {
			gap("地图证据未核验：" + e.ID + " " + e.Reason)
		}
	}
	proof := func(ids []string) bool {
		if len(ids) == 0 {
			return false
		}
		for _, id := range ids {
			if !verified[id] {
				if _, exists := verified[id]; !exists {
					gap("引用的源码证据尚未提交：" + id)
				}
				return false
			}
		}
		return true
	}
	paths := map[string]bool{}
	knownPaths := map[string]bool{}
	if manifest != nil {
		for _, f := range manifest.Files {
			knownPaths[f.Path] = true
		}
	}
	for _, x := range m.Modules {
		if x.Name == "" || x.Responsibility == "" || (len(x.Paths) == 0 && len(x.PathPrefixes) == 0) || !proof(x.EvidenceIDs) {
			gap("模块职责/源码依据不完整：" + x.ID)
		}
		for _, p := range x.Paths {
			paths[p] = true
			if manifest != nil && !knownPaths[p] {
				gap("模块含非当前清单路径：" + p)
			}
		}
		if manifest != nil {
			for _, prefix := range x.PathPrefixes {
				p := strings.TrimSuffix(prefix, "/")
				matched := false
				for _, file := range manifest.Files {
					if strings.HasPrefix(file.Path, p+"/") {
						paths[file.Path] = true
						matched = true
					}
				}
				if !matched {
					gap("模块前缀没有匹配当前源码文件：" + x.ID + " / " + prefix)
				}
			}
		}
	}
	if manifest != nil {
		for _, f := range manifest.Files {
			if !paths[f.Path] {
				gap("尚未归入模块的文件：" + f.Path)
			}
		}
	}
	seen := map[string]bool{}
	entryKinds := map[string]int{}
	for _, e := range m.Entries {
		entryKinds[e.Kind]++
	}
	for _, x := range m.Surfaces {
		seen[x.ID] = true
		if x.Status == "unknown" || x.Reason == "" || !proof(x.EvidenceIDs) {
			gap("暴露面分类尚未完成交叉复核：" + x.ID)
		}
		if x.Status == "checked" && entryKinds[x.ID] == 0 {
			gap("暴露面已检查但没有登记对应入口：" + x.ID)
		}
		if x.Status == "not_applicable" && entryKinds[x.ID] > 0 {
			gap("暴露面排除与已登记入口矛盾：" + x.ID)
		}
	}
	for _, kind := range SurfaceKinds {
		if !seen[kind] {
			gap("缺少暴露面分类复核：" + kind)
		}
	}
	for _, x := range m.Entries {
		if x.Locator == "" || x.Handler == "" || x.Authentication == "" || x.Authorization == "" || x.Condition == "" || x.Exposure == "" || !proof(x.EvidenceIDs) {
			gap("入口、挂载条件或权限依据不完整：" + x.ID)
		}
		if x.Status == "unknown" && x.ValidationPlan == "" {
			gap("入口未知项缺少核验计划：" + x.ID)
		}
	}
	for _, x := range m.Relations {
		if x.From == "" || x.To == "" || x.Detail == "" || (x.Status == "confirmed" && !proof(x.EvidenceIDs)) || (x.Status != "confirmed" && x.ValidationPlan == "") {
			gap("调用/依赖关系缺少依据或核验计划：" + x.ID)
		}
	}
	if len(m.Relations) == 0 && len(m.Unknowns) == 0 {
		gap("缺少调用、数据流、依赖或生命周期的分析依据与未知项计划")
	}
	if len(s.Gaps) == 0 {
		s.State = "ready"
	}
	return s
}

// RequiredMapChecks is a host-generated audit denominator. A map is not an audit
// receipt; these units remain planned until separately evidenced in the ledger.
func RequiredMapChecks(m *CodeMap) []CoverageUnit {
	units := []CoverageUnit{}
	for _, e := range m.Entries {
		for _, class := range []string{"access_control", "input_to_sensitive_operation"} {
			units = append(units, CoverageUnit{Surface: "entry:" + e.ID, Boundary: e.Exposure, Subsystem: e.ComponentID, AttackClass: class, Lifecycle: "all", Status: "planned", Invariant: "核对 " + e.Locator + " 的实际可达性、权限及输入传播；未知条件保留阻塞"})
		}
	}
	return units
}

func CodeMapCoverageGaps(m *CodeMap, l *CoverageLedger) []string {
	gaps := []string{}
	for _, required := range RequiredMapChecks(m) {
		found := false
		if l != nil {
			for _, u := range l.Units {
				if u.Surface == required.Surface && u.AttackClass == required.AttackClass && u.Subsystem == required.Subsystem && u.Boundary == required.Boundary && u.Lifecycle == required.Lifecycle && ((u.Status == "reviewed" && u.Method == "source") || (u.Status == "not_applicable" && strings.TrimSpace(u.Reason) != "" && len(u.EvidenceIDs) > 0)) {
					found = true
					break
				}
			}
		}
		if !found {
			gaps = append(gaps, "入口待审："+required.Surface+" / "+required.AttackClass)
		}
	}
	if l != nil && l.CodeMapHash != Digest(m) {
		gaps = append(gaps, "覆盖账本未绑定当前代码地图")
	}
	return gaps
}

// MergeCodeMap upserts array items by stable ID. Unmentioned sections/items stay
// intact. Deletions require an explicit full replacement, reviewed separately.
func MergeCodeMap(current *CodeMap, patch json.RawMessage) (*CodeMap, error) {
	base := map[string]json.RawMessage{}
	if current != nil {
		b, _ := json.Marshal(current)
		_ = json.Unmarshal(b, &base)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(patch, &fields); err != nil {
		return nil, err
	}
	for key, value := range fields {
		switch key {
		case "modules", "entry_points", "surface_reviews", "relations", "evidence", "unknowns":
			var old, next []json.RawMessage
			_ = json.Unmarshal(base[key], &old)
			if err := json.Unmarshal(value, &next); err != nil {
				return nil, err
			}
			positions := map[string]int{}
			id := func(raw json.RawMessage) string {
				var x struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(raw, &x)
				return x.ID
			}
			for i, raw := range old {
				positions[id(raw)] = i
			}
			seen := map[string]bool{}
			for _, raw := range next {
				k := id(raw)
				if k == "" || seen[k] {
					return nil, fmt.Errorf("增量 %s 的 ID 为空或重复", key)
				}
				seen[k] = true
				if i, ok := positions[k]; ok {
					old[i] = raw
				} else {
					old = append(old, raw)
				}
			}
			base[key], _ = json.Marshal(old)
		case "schema_version", "source_revision", "source_manifest_sha256", "purpose", "analysis_capabilities":
			base[key] = value
		default:
			return nil, fmt.Errorf("未知代码地图字段：%s", key)
		}
	}
	b, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	var m CodeMap
	err = json.Unmarshal(b, &m)
	return &m, err
}
