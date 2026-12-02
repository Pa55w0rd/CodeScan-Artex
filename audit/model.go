// Package audit defines the evidence contracts shared by agents, exports and
// the operator-run PoC verifier. It does not invoke models or execute commands.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const Version = "artex-audit/v1"

// Verified and SHA256 are assigned by the host, never trusted from the model.
type SourceEvidence struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Snippet   string `json:"snippet"`
	SHA256    string `json:"sha256,omitempty"`
	Verified  bool   `json:"verified"`
	Reason    string `json:"reason,omitempty"`
}

type Component struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"` // external_entity / process / data_store
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

type Boundary struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	ComponentIDs []string `json:"component_ids"`
	EvidenceIDs  []string `json:"evidence_ids,omitempty"`
}

type Flow struct {
	ID          string   `json:"id"`
	From        string   `json:"from"`
	To          string   `json:"to"`
	Data        string   `json:"data"`
	BoundaryIDs []string `json:"boundary_ids"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Protection  string   `json:"protection,omitempty"` // authentication, authorization and transport, including unknowns
}

type Threat struct {
	ID             string   `json:"id"`
	STRIDE         string   `json:"stride"`
	Scenario       string   `json:"scenario"`
	Preconditions  []string `json:"preconditions"`
	FlowIDs        []string `json:"flow_ids"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Mitigation     string   `json:"mitigation"`
	ValidationPlan string   `json:"validation_plan,omitempty"`
}

type Coverage struct {
	ComponentID string `json:"component_id"`
	STRIDE      string `json:"stride"`
	Status      string `json:"status"` // reviewed / not_reviewed / not_applicable
	Reason      string `json:"reason"`
}

type ThreatModel struct {
	CodeMapHash     string            `json:"code_map_sha256,omitempty"`
	SchemaVersion   string            `json:"schema_version"`
	Scope           string            `json:"scope"`
	Revision        string            `json:"source_revision"`
	Components      []Component       `json:"components"`
	Boundaries      []Boundary        `json:"boundaries"`
	Flows           []Flow            `json:"flows"`
	Threats         []Threat          `json:"threats"`
	Evidence        []SourceEvidence  `json:"evidence"`
	Coverage        []Coverage        `json:"coverage"`
	Methodology     string            `json:"methodology,omitempty"`
	ManifestHash    string            `json:"source_manifest_sha256,omitempty"` // assigned by the host
	Context         *SystemContext    `json:"context,omitempty"`
	EntryPoints     []EntryPoint      `json:"entry_points,omitempty"`
	Controls        []ControlReview   `json:"control_reviews,omitempty"`
	Assumptions     []ModelAssumption `json:"assumptions,omitempty"`
	ElementCoverage []ElementCoverage `json:"element_coverage,omitempty"`
}

type Control struct {
	EvidenceID string `json:"evidence_id"`
	Outcome    string `json:"outcome"` // effective / ineffective / missing
	Reason     string `json:"reason"`
}

type Request struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type HTTPPoC struct {
	Baseline       Request         `json:"baseline"`
	Attack         Request         `json:"attack"`
	BaselineStatus int             `json:"baseline_status"`
	AttackStatus   int             `json:"attack_status"`
	ProofContains  string          `json:"proof_contains"`
	Oracle         *ResponseOracle `json:"oracle,omitempty"`
}

// A manual/code PoC remains unexecuted; HTTP has an optional local runner.
type PoC struct {
	Kind            string   `json:"kind"` // http / code / manual
	Environment     []string `json:"environment"`
	Setup           []string `json:"setup"`
	Steps           []string `json:"steps"`
	Artifact        string   `json:"artifact"`
	Expected        string   `json:"expected"`
	NegativeControl string   `json:"negative_control"`
	Cleanup         []string `json:"cleanup"`
	HTTP            *HTTPPoC `json:"http,omitempty"`
}

type Case struct {
	TaskMode        string           `json:"task_mode,omitempty"` // host-derived; never a caller-controlled bypass
	SchemaVersion   string           `json:"schema_version"`
	Revision        string           `json:"source_revision"`
	ThreatModelHash string           `json:"threat_model_hash,omitempty"`
	ThreatModel     *ThreatModel     `json:"threat_model,omitempty"` // host-frozen snapshot survives task deletion
	ThreatIDs       []string         `json:"threat_ids"`
	Evidence        []SourceEvidence `json:"evidence"`
	SourceID        string           `json:"source_id"`
	SinkID          string           `json:"sink_id"`
	Trace           []string         `json:"trace"`
	Controls        []Control        `json:"controls"`
	Preconditions   []string         `json:"preconditions"`
	Impact          string           `json:"impact"`
	Remediation     string           `json:"remediation"`
	PoC             *PoC             `json:"poc,omitempty"`
	Reasoning       *Reasoning       `json:"reasoning,omitempty"`
}

type Quality struct {
	State       string   `json:"state"`
	Gaps        []string `json:"gaps"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

func Digest(v any) string {
	b, _ := json.Marshal(v)
	// PostgreSQL JSONB reorders keys. Hash canonical JSON rather than its layout.
	var value any
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		b, _ = json.Marshal(value)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func stride(s string) bool { return len(s) == 1 && strings.Contains("STRIDE", s) }

func evidenceIDs(refs []SourceEvidence) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, e := range refs {
		if strings.TrimSpace(e.ID) == "" || ids[e.ID] {
			return nil, fmt.Errorf("源码证据 ID 为空或重复：%q", e.ID)
		}
		ids[e.ID] = true
	}
	return ids, nil
}

func (c *Case) Validate() error {
	if !ValidTaskMode(c.TaskMode) {
		return fmt.Errorf("未知审计材料任务类型")
	}
	if c.SchemaVersion != Version {
		return fmt.Errorf("不支持的审计契约版本")
	}
	if c.ThreatModel != nil {
		if err := c.ThreatModel.Validate(); err != nil {
			return err
		}
		if c.Revision != c.ThreatModel.Revision {
			return fmt.Errorf("漏洞与威胁模型的源码版本不一致")
		}
		ids := map[string]bool{}
		for _, x := range c.ThreatModel.Threats {
			ids[x.ID] = true
		}
		for _, id := range c.ThreatIDs {
			if !ids[id] {
				return fmt.Errorf("威胁模型快照中没有威胁：%s", id)
			}
		}
	}
	ids, err := evidenceIDs(c.Evidence)
	if err != nil {
		return err
	}
	refs := append(append([]string{}, c.Trace...), c.SourceID, c.SinkID)
	for _, x := range c.Controls {
		refs = append(refs, x.EvidenceID)
		if x.Outcome != "effective" && x.Outcome != "ineffective" && x.Outcome != "missing" {
			return fmt.Errorf("未知安全控制结论")
		}
	}
	for _, id := range refs {
		if id != "" && !ids[id] {
			return fmt.Errorf("源码证据引用不存在：%s", id)
		}
	}
	if c.PoC != nil && c.PoC.Kind != "http" && c.PoC.Kind != "code" && c.PoC.Kind != "manual" {
		return fmt.Errorf("未知 PoC 类型")
	}
	if err := c.validateReasoning(ids); err != nil {
		return err
	}
	return nil
}

// Assess never promotes source matching or generated text to dynamic proof.
func (c *Case) Assess() Quality {
	q := Quality{State: "needs_validation", Gaps: []string{}, Fingerprint: c.Fingerprint()}
	gap := func(ok bool, text string) {
		if !ok {
			q.Gaps = append(q.Gaps, text)
		}
	}
	gap(c.Revision != "", "缺少源码版本标识")
	q.Gaps = append(q.Gaps, c.reasoningGaps()...)
	if c.TaskMode != ModeCodeAudit || c.ThreatModel != nil || c.ThreatModelHash != "" || len(c.ThreatIDs) > 0 {
		gap(c.ThreatModelHash != "" && len(c.ThreatIDs) > 0, "未关联威胁模型及威胁条目")
		gap(c.ThreatModel != nil && Digest(c.ThreatModel) == c.ThreatModelHash, "威胁模型快照缺失或摘要不匹配")
	}
	if c.ThreatModel != nil {
		for _, e := range c.ThreatModel.Evidence {
			gap(e.Verified, "威胁模型源码引用未校验："+e.ID)
		}
	}
	gap(len(c.Evidence) > 0, "缺少源码证据")
	for _, e := range c.Evidence {
		gap(e.Verified, "源码引用未通过校验："+e.ID+" "+e.Reason)
	}
	gap(c.SourceID != "" && c.SinkID != "" && len(c.Trace) >= 2, "缺少 Source→Sink 证据路径")
	if len(c.Trace) > 0 {
		gap(c.Trace[0] == c.SourceID && c.Trace[len(c.Trace)-1] == c.SinkID, "证据路径首尾与 Source/Sink 不一致")
	}
	gap(len(c.Controls) > 0, "缺少安全控制与绕过条件分析")
	for _, x := range c.Controls {
		gap(x.EvidenceID != "" && strings.TrimSpace(x.Reason) != "", "安全控制缺少源码依据或理由")
	}
	gap(nonempty(c.Preconditions) && strings.TrimSpace(c.Impact) != "" && strings.TrimSpace(c.Remediation) != "", "缺少前置条件、影响或修复建议")
	gap(c.PoC != nil, "未提供 PoC")
	if p := c.PoC; p != nil {
		gap(nonempty(p.Environment) && nonempty(p.Setup) && nonempty(p.Steps), "PoC 缺少环境、准备或执行步骤")
		gap(p.Kind == "http" || strings.TrimSpace(p.Artifact) != "", "PoC 缺少复现载荷")
		gap(strings.TrimSpace(p.Expected) != "" && strings.TrimSpace(p.NegativeControl) != "" && nonempty(p.Cleanup), "PoC 缺少成功判据、阴性对照或清理步骤")
		if p.Kind == "http" {
			gap(validHTTPContract(p.HTTP), "HTTP PoC 的请求、状态码或成功判据不完整")
		}
	}
	if len(q.Gaps) == 0 {
		q.State = "poc_generated"
	}
	return q
}

func nonempty(xs []string) bool {
	if len(xs) == 0 {
		return false
	}
	for _, x := range xs {
		if strings.TrimSpace(x) == "" {
			return false
		}
	}
	return true
}
func validHTTPContract(p *HTTPPoC) bool {
	if p == nil || p.BaselineStatus < 100 || p.BaselineStatus > 599 || p.AttackStatus < 100 || p.AttackStatus > 599 || !validResponseOracle(p) {
		return false
	}
	for _, r := range []Request{p.Baseline, p.Attack} {
		u, err := url.Parse(r.Path)
		if err != nil || strings.TrimSpace(r.Method) == "" || !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") || u.IsAbs() || u.Host != "" || u.Fragment != "" {
			return false
		}
		for k := range r.Headers {
			if strings.EqualFold(k, "Host") {
				return false
			}
		}
	}
	return true
}
