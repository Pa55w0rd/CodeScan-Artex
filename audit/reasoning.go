package audit

import (
	"fmt"
	"strings"
)

// Reasoning records the claim and attempts to disprove it. The host validates
// references and chain continuity; it does not pretend to prove code semantics.
type Reasoning struct {
	EntryPoint        string         `json:"entry_point"`
	AttackerControl   string         `json:"attacker_control"`
	TrustBoundary     string         `json:"trust_boundary"`
	RootCause         string         `json:"root_cause"`
	Sink              string         `json:"sink"`
	ViolatedInvariant string         `json:"violated_invariant"`
	Steps             []CausalStep   `json:"steps"`
	CounterChecks     []CounterCheck `json:"counter_checks"`
	Unknowns          []string       `json:"unknowns"`
	Variants          VariantSearch  `json:"variants"`
}

type CausalStep struct {
	FromID string `json:"from_id"`
	ToID   string `json:"to_id"`
	Reason string `json:"reason"`
}

type CounterCheck struct {
	Question    string   `json:"question"`
	EvidenceIDs []string `json:"evidence_ids"`
	Outcome     string   `json:"outcome"` // supports_claim / refutes_claim / unknown
	Reason      string   `json:"reason"`
}

type VariantSearch struct {
	Status   string   `json:"status"` // performed / not_applicable / pending
	Patterns []string `json:"patterns"`
	Scope    []string `json:"scope"`
	Result   string   `json:"result"`
}

// Fingerprint is a grouping hint, not an automatic merge or a verdict. Line
// numbers, severity, wording of impact and PoC changes do not define identity.
func (c *Case) Fingerprint() string {
	r := c.Reasoning
	if r == nil || !nonempty([]string{r.EntryPoint, r.TrustBoundary, r.RootCause, r.Sink}) {
		return ""
	}
	return Digest([]string{strings.TrimSpace(r.EntryPoint), strings.TrimSpace(r.TrustBoundary), strings.TrimSpace(r.RootCause), strings.TrimSpace(r.Sink)})
}

func (c *Case) validateReasoning(ids map[string]bool) error {
	if c.Reasoning == nil {
		return nil // Old material remains readable, with explicit quality gaps.
	}
	r := c.Reasoning
	for _, s := range r.Steps {
		if !ids[s.FromID] || !ids[s.ToID] {
			return fmt.Errorf("传播步骤引用了不存在的源码证据")
		}
	}
	for _, check := range r.CounterChecks {
		if check.Outcome != "supports_claim" && check.Outcome != "refutes_claim" && check.Outcome != "unknown" {
			return fmt.Errorf("未知反证检查结论")
		}
		for _, id := range check.EvidenceIDs {
			if !ids[id] {
				return fmt.Errorf("反证检查引用了不存在的源码证据：%s", id)
			}
		}
	}
	if r.Variants.Status != "performed" && r.Variants.Status != "not_applicable" && r.Variants.Status != "pending" {
		return fmt.Errorf("未知同类变体检查状态")
	}
	return nil
}

func (c *Case) reasoningGaps() []string {
	r := c.Reasoning
	if r == nil {
		return []string{"缺少攻击者控制、信任边界、逐跳传播与反证检查"}
	}
	gaps := []string{}
	if c.Fingerprint() == "" || !nonempty([]string{r.AttackerControl, r.ViolatedInvariant}) {
		gaps = append(gaps, "缺少稳定根因、入口、Sink、攻击者能力或被破坏的不变式")
	}
	if len(c.Trace) < 2 || len(r.Steps) != len(c.Trace)-1 {
		gaps = append(gaps, "逐跳解释数量与 Source→Sink 路径不一致")
	} else {
		for i, s := range r.Steps {
			if s.FromID != c.Trace[i] || s.ToID != c.Trace[i+1] || strings.TrimSpace(s.Reason) == "" {
				gaps = append(gaps, "传播解释未逐一连接真实证据路径")
				break
			}
		}
	}
	if len(r.CounterChecks) == 0 {
		gaps = append(gaps, "尚未检查上游约束、框架防护或其他反证")
	}
	for _, check := range r.CounterChecks {
		if !nonempty([]string{check.Question, check.Reason}) || !nonempty(check.EvidenceIDs) || check.Outcome != "supports_claim" {
			gaps = append(gaps, "反证检查尚未闭合或已经反驳当前断言："+check.Question)
		}
	}
	if len(r.Unknowns) > 0 {
		gaps = append(gaps, "决定性未知事实尚未解决："+strings.Join(r.Unknowns, "；"))
	}
	v := r.Variants
	if strings.TrimSpace(v.Result) == "" || (v.Status != "performed" && v.Status != "not_applicable") ||
		(v.Status == "performed" && (!nonempty(v.Patterns) || !nonempty(v.Scope))) {
		gaps = append(gaps, "未完成同根因变体检查或未说明不适用依据")
	}
	return gaps
}
