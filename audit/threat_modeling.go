package audit

import (
	"context"
	"fmt"
	"strings"
)

const ModelingMethodology = "code-first-stride/v2"
const ModelingPhase = "threat_modeling"

var ControlDomains = []string{"authentication", "authorization", "input_output", "data_protection", "configuration", "dependencies", "logging", "availability"}

type SystemContext struct {
	Purpose           string   `json:"purpose"`
	Stack             []string `json:"stack"`
	Assets            []string `json:"assets"`
	Deployment        string   `json:"deployment"`
	AIApplicability   string   `json:"ai_applicability"`             // observed capabilities or evidence-backed non-applicability
	BoundaryRationale string   `json:"boundary_rationale,omitempty"` // required if no boundary was identified
}

type EntryPoint struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`    // http/rpc/graphql/websocket/cli/job/event/library/other
	Locator        string   `json:"locator"` // full route + method, operation, symbol or trigger
	Handler        string   `json:"handler"`
	ComponentID    string   `json:"component_id"`
	Authentication string   `json:"authentication"`
	Authorization  string   `json:"authorization"`
	Exposure       string   `json:"exposure"`
	Condition      string   `json:"condition"`
	Status         string   `json:"status"` // confirmed / unknown; static confirmation is not runtime verification
	ValidationPlan string   `json:"validation_plan,omitempty"`
	EvidenceIDs    []string `json:"evidence_ids"`
}

type ControlReview struct {
	Domain         string   `json:"domain"`
	Status         string   `json:"status"` // effective / partial / missing / unknown / not_applicable
	Reason         string   `json:"reason"`
	EvidenceIDs    []string `json:"evidence_ids"`
	ValidationPlan string   `json:"validation_plan,omitempty"`
}

type ModelAssumption struct {
	ID             string   `json:"id"`
	Statement      string   `json:"statement"`
	Status         string   `json:"status"` // supported / unknown / out_of_scope
	EvidenceIDs    []string `json:"evidence_ids"`
	ValidationPlan string   `json:"validation_plan,omitempty"`
}

type ElementCoverage struct {
	Kind        string   `json:"kind"` // flow / boundary / entry_point
	ID          string   `json:"id"`
	STRIDE      string   `json:"stride"`
	Status      string   `json:"status"`
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type ModelingStatus struct {
	TaskMode     string   `json:"task_mode,omitempty"`
	Required     bool     `json:"required"`
	State        string   `json:"state"` // pending / draft / ready / stale / not_required
	Gaps         []string `json:"gaps"`
	ModelHash    string   `json:"model_sha256,omitempty"`
	ManifestHash string   `json:"source_manifest_sha256,omitempty"`
}

func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}

// Extra fields remain optional for archived v1 models. New source-backed runs
// require the v2 foundation; this does not certify any threat as exploitable.
func (m *ThreatModel) validateModeling() error {
	if m.Methodology != "" && m.Methodology != ModelingMethodology {
		return fmt.Errorf("未知威胁建模方法版本")
	}
	refs, _ := evidenceIDs(m.Evidence)
	checkRefs := func(owner string, ids []string) error {
		seen := map[string]bool{}
		for i, id := range ids {
			if !refs[id] || seen[id] {
				return fmt.Errorf("%s.evidence_ids[%d] 引用了不存在或重复的证据 ID %q；请在 evidence 数组提供真实源码证据，或修正引用，不能仅声明 ID", owner, i, id)
			}
			seen[id] = true
		}
		return nil
	}
	elements := map[string]bool{}
	components := map[string]bool{}
	for _, c := range m.Components {
		components[c.ID] = true
		if err := checkRefs("components["+c.ID+"]", c.EvidenceIDs); err != nil {
			return err
		}
	}
	for _, f := range m.Flows {
		elements["flow:"+f.ID] = true
		if err := checkRefs("flows["+f.ID+"]", f.EvidenceIDs); err != nil {
			return err
		}
	}
	for _, b := range m.Boundaries {
		elements["boundary:"+b.ID] = true
		if err := checkRefs("boundaries["+b.ID+"]", b.EvidenceIDs); err != nil {
			return err
		}
	}
	for _, e := range m.EntryPoints {
		key := "entry_point:" + e.ID
		if strings.TrimSpace(e.ID) == "" || elements[key] || !components[e.ComponentID] || !oneOf(e.Status, "confirmed", "unknown") {
			return fmt.Errorf("入口 ID、组件或核验状态无效")
		}
		elements[key] = true
		if err := checkRefs("entry_points["+e.ID+"]", e.EvidenceIDs); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for i, c := range m.Controls {
		if c.Domain == "" || seen[c.Domain] || !oneOf(c.Status, "effective", "partial", "missing", "unknown", "not_applicable") {
			return fmt.Errorf("control_reviews[%d] 的 domain 为空/重复，或 status 无效；状态仅允许 effective / partial / missing / unknown / not_applicable", i)
		}
		seen[c.Domain] = true
		if err := checkRefs("control_reviews["+c.Domain+"]", c.EvidenceIDs); err != nil {
			return err
		}
	}
	seen = map[string]bool{}
	for _, a := range m.Assumptions {
		if a.ID == "" || seen[a.ID] || a.Statement == "" || !oneOf(a.Status, "supported", "unknown", "out_of_scope") {
			return fmt.Errorf("假设 ID、说明或状态无效")
		}
		seen[a.ID] = true
		if err := checkRefs("assumptions["+a.ID+"]", a.EvidenceIDs); err != nil {
			return err
		}
	}
	seen = map[string]bool{}
	for _, c := range m.ElementCoverage {
		key := c.Kind + ":" + c.ID + ":" + c.STRIDE
		if !elements[c.Kind+":"+c.ID] || !stride(c.STRIDE) || seen[key] || !oneOf(c.Status, "reviewed", "not_reviewed", "not_applicable") || c.Reason == "" {
			return fmt.Errorf("数据流、边界或入口覆盖记录无效或重复")
		}
		seen[key] = true
		if err := checkRefs("element_coverage["+c.Kind+":"+c.ID+":"+c.STRIDE+"]", c.EvidenceIDs); err != nil {
			return err
		}
	}
	return nil
}

// FoundationGaps describes P1-P5 preparation. Unknown runtime/dependency facts
// are allowed with an explicit validation plan, to be investigated during P6.
func (m *ThreatModel) FoundationGaps() []string {
	out := m.Gaps()
	if m.Methodology != ModelingMethodology {
		out = append(out, "需要源码驱动的 v2 威胁模型")
	}
	if m.ManifestHash == "" {
		out = append(out, "缺少宿主核验的源码清单摘要")
	}
	if m.Context == nil || strings.TrimSpace(m.Context.Purpose) == "" || len(m.Context.Stack) == 0 || len(m.Context.Assets) == 0 || strings.TrimSpace(m.Context.Deployment) == "" || strings.TrimSpace(m.Context.AIApplicability) == "" {
		out = append(out, "系统上下文未完整登记：目的、技术栈、保护资产、部署及 AI 能力适用性")
	}
	if len(m.Evidence) == 0 {
		out = append(out, "缺少实际源码证据")
	}
	if len(m.Flows) == 0 {
		out = append(out, "尚未梳理调用或数据流")
	}
	if len(m.Boundaries) == 0 && (m.Context == nil || strings.TrimSpace(m.Context.BoundaryRationale) == "") {
		out = append(out, "未识别信任边界时必须说明源码检查范围和依据")
	}
	grounded := func(label string, ids []string) {
		if len(ids) == 0 {
			out = append(out, label+" 缺少源码依据")
		}
	}
	for _, c := range m.Components {
		grounded("组件 "+c.ID, c.EvidenceIDs)
	}
	for _, b := range m.Boundaries {
		grounded("边界 "+b.ID, b.EvidenceIDs)
	}
	for _, f := range m.Flows {
		grounded("数据流 "+f.ID, f.EvidenceIDs)
		if strings.TrimSpace(f.Protection) == "" {
			out = append(out, "数据流 "+f.ID+" 未说明认证、授权及传输保护或未知项")
		}
	}
	if len(m.EntryPoints) == 0 {
		out = append(out, "尚未登记入口或触发点清单")
	}
	elements := []string{}
	for _, f := range m.Flows {
		elements = append(elements, "flow:"+f.ID)
	}
	for _, b := range m.Boundaries {
		elements = append(elements, "boundary:"+b.ID)
	}
	for _, e := range m.EntryPoints {
		elements = append(elements, "entry_point:"+e.ID)
		grounded("入口 "+e.ID, e.EvidenceIDs)
		if strings.TrimSpace(e.Kind) == "" || strings.TrimSpace(e.Locator) == "" || strings.TrimSpace(e.Handler) == "" || strings.TrimSpace(e.Authentication) == "" || strings.TrimSpace(e.Authorization) == "" || strings.TrimSpace(e.Exposure) == "" || strings.TrimSpace(e.Condition) == "" {
			out = append(out, "入口 "+e.ID+" 的定位、处理函数、权限、暴露面或启用条件不完整")
		}
		if e.Status == "unknown" && strings.TrimSpace(e.ValidationPlan) == "" {
			out = append(out, "入口 "+e.ID+" 缺少未知项核验计划")
		}
	}
	seen := map[string]bool{}
	for _, c := range m.ElementCoverage {
		if c.Status != "not_reviewed" && len(c.EvidenceIDs) > 0 {
			seen[c.Kind+":"+c.ID+":"+c.STRIDE] = true
		}
	}
	for _, el := range elements {
		for _, s := range "STRIDE" {
			if !seen[el+":"+string(s)] {
				out = append(out, el+" 的 "+string(s)+" 类威胁尚未有依据地评审")
			}
		}
	}
	domains := map[string]bool{}
	for _, c := range m.Controls {
		domains[c.Domain] = true
		if strings.TrimSpace(c.Reason) == "" {
			out = append(out, "控制领域 "+c.Domain+" 缺少依据或检查范围")
		}
		if c.Status == "unknown" {
			if strings.TrimSpace(c.ValidationPlan) == "" {
				out = append(out, "控制领域 "+c.Domain+" 缺少核验计划")
			}
		} else {
			grounded("控制领域 "+c.Domain, c.EvidenceIDs)
		}
	}
	for _, d := range ControlDomains {
		if !domains[d] {
			out = append(out, "尚未检查控制领域："+d)
		}
	}
	for _, a := range m.Assumptions {
		if a.Status == "unknown" && strings.TrimSpace(a.ValidationPlan) == "" {
			out = append(out, "未知假设 "+a.ID+" 缺少核验计划")
		}
		if a.Status != "unknown" {
			grounded("假设 "+a.ID, a.EvidenceIDs)
		}
	}
	for _, t := range m.Threats {
		grounded("威胁 "+t.ID, t.EvidenceIDs)
		if len(t.FlowIDs) == 0 || strings.TrimSpace(t.ValidationPlan) == "" {
			out = append(out, "威胁 "+t.ID+" 缺少数据流关联或可证伪的验证计划")
		}
	}
	return out
}

func AssessModeling(m *ThreatModel, required bool, currentHash string) ModelingStatus {
	s := ModelingStatus{Required: required, State: "pending", Gaps: []string{}}
	if !required {
		s.State = "not_required"
	}
	if m == nil {
		if required {
			s.Gaps = append(s.Gaps, "任务启动后由规划者先建立威胁模型")
		}
		return s
	}
	s.ModelHash, s.ManifestHash = Digest(m), m.ManifestHash
	if !required {
		if err := m.Validate(); err != nil {
			s.Gaps = append(s.Gaps, err.Error())
		} else {
			s.Gaps = m.Gaps()
		}
		return s
	}
	if err := m.Validate(); err != nil {
		s.Gaps = append(s.Gaps, err.Error())
	} else {
		s.Gaps = m.FoundationGaps()
	}
	s.State = "draft"
	if len(s.Gaps) == 0 {
		s.State = "ready"
	}
	if currentHash != "" && m.ManifestHash != currentHash {
		s.State = "stale"
		s.Gaps = append(s.Gaps, "源码清单已变化，需要重新建模并核对受影响的审计记录")
	}
	return s
}

// Recheck immediately before dispatch and on planning/resume. The final
// delivery gate takes its own fresh snapshot; a filesystem is not a DB lock.
func RecheckModelingSource(ctx context.Context, root string, status ModelingStatus) ModelingStatus {
	if !status.Required || status.ManifestHash == "" {
		return status
	}
	manifest, err := SnapshotSource(ctx, root)
	if err != nil {
		status.State = "stale"
		status.Gaps = append(status.Gaps, err.Error())
	} else if manifest.SHA256 != status.ManifestHash {
		status.State = "stale"
		status.Gaps = append(status.Gaps, "源码清单已变化，需要重新建模并核对受影响的审计记录")
	}
	return status
}

// PrepareThreatModel is shared by HTTP and agent writes. Source fingerprints
// and quote verification are host-owned even if the caller submitted them.
func PrepareThreatModel(ctx context.Context, root string, m *ThreatModel) error {
	if err := m.Validate(); err != nil {
		return err
	}
	m.ManifestHash = ""
	m.Evidence = VerifySources(root, m.Evidence)
	if m.Methodology == ModelingMethodology {
		manifest, err := SnapshotSource(ctx, root)
		if err != nil {
			return err
		}
		m.ManifestHash = manifest.SHA256
		files := map[string]string{}
		for _, f := range manifest.Files {
			files[f.Path] = f.SHA256
		}
		for i := range m.Evidence {
			e := &m.Evidence[i]
			if e.Verified && (files[e.Path] == "" || files[e.Path] != e.SHA256) {
				e.Verified = false
				e.Reason = "引用核验与清单快照不一致，源码可能在检查期间变化"
			}
		}
	}
	return nil
}
