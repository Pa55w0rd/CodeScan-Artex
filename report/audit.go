package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func findingAuditMarkdown(f *db.DBFinding) string {
	s := audit.Summarize(f.AuditRecords)
	var b strings.Builder
	b.WriteString("\n## 结构化证据链与复现状态\n\n")
	fmt.Fprintf(&b, "验证状态：**%s**；材料版本：%d。源码匹配只证明引用存在；PoC 生成不表示已经执行。\n\n", s.Quality.State, s.Revision)
	for _, gap := range s.Quality.Gaps {
		fmt.Fprintf(&b, "- 待补充：%s\n", gap)
	}
	if s.Case == nil {
		return b.String() + "\n"
	}
	var c audit.Case
	if json.Unmarshal(s.Case.Document, &c) != nil {
		return b.String()
	}
	fmt.Fprintf(&b, "\n源码版本：`%s`；审计契约 SHA-256：`%s`。\n\n威胁模型：`%s`；威胁：%s。\n\n证据路径：%s。\n\n", c.Revision, s.Case.ContentHash, c.ThreatModelHash, strings.Join(c.ThreatIDs, ", "), strings.Join(c.Trace, " → "))
	if r := c.Reasoning; r != nil {
		fmt.Fprintf(&b, "根因指纹：`%s`。\n\n攻击者能力：%s\n\n信任边界：%s\n\n被破坏的不变式：%s\n\n", c.Fingerprint(), r.AttackerControl, r.TrustBoundary, r.ViolatedInvariant)
		for _, step := range r.Steps {
			fmt.Fprintf(&b, "- %s → %s：%s\n", step.FromID, step.ToID, step.Reason)
		}
		b.WriteString("\n### 反证与同类变体检查\n\n")
		for _, check := range r.CounterChecks {
			fmt.Fprintf(&b, "- %s（%s，证据 %s）：%s\n", check.Question, check.Outcome, strings.Join(check.EvidenceIDs, ", "), check.Reason)
		}
		for _, unknown := range r.Unknowns {
			fmt.Fprintf(&b, "- 待验证事实：%s\n", unknown)
		}
		fmt.Fprintf(&b, "\n变体检查：%s；范围：%s；模式：%s；结果：%s。\n\n", r.Variants.Status, strings.Join(r.Variants.Scope, ", "), strings.Join(r.Variants.Patterns, ", "), r.Variants.Result)
	}
	for _, e := range c.Evidence {
		fmt.Fprintf(&b, "### 源码证据 %s\n\n`%s:%d-%d`；校验：%t；文件 SHA-256：`%s`。\n\n", e.ID, e.Path, e.StartLine, e.EndLine, e.Verified, e.SHA256)
		b.WriteString(codeBlock(e.Snippet))
		if e.Reason != "" {
			fmt.Fprintf(&b, "校验说明：%s\n\n", e.Reason)
		}
	}
	b.WriteString("### 安全控制与成立条件\n\n")
	for _, x := range c.Controls {
		fmt.Fprintf(&b, "- %s（%s）：%s\n", x.EvidenceID, x.Outcome, x.Reason)
	}
	for _, x := range c.Preconditions {
		fmt.Fprintf(&b, "- 前置条件：%s\n", x)
	}
	fmt.Fprintf(&b, "\n影响：%s\n\n修复：%s\n\n", c.Impact, c.Remediation)
	if p := c.PoC; p != nil {
		fmt.Fprintf(&b, "### PoC（%s）\n\n", p.Kind)
		for _, x := range p.Environment {
			fmt.Fprintf(&b, "- 环境：%s\n", x)
		}
		for _, x := range p.Setup {
			fmt.Fprintf(&b, "- 准备：%s\n", x)
		}
		b.WriteString("\n")
		for i, x := range p.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, x)
		}
		b.WriteString("\n" + codeBlock(p.Artifact))
		if p.HTTP != nil {
			raw, _ := json.MarshalIndent(p.HTTP, "", "  ")
			b.WriteString(codeBlock(string(raw)))
		}
		fmt.Fprintf(&b, "成功判据：%s\n\n阴性对照：%s\n\n", p.Expected, p.NegativeControl)
		for _, x := range p.Cleanup {
			fmt.Fprintf(&b, "- 清理：%s\n", x)
		}
	}
	for _, r := range s.Executions {
		var e audit.Execution
		if json.Unmarshal(r.Document, &e) != nil {
			continue
		}
		fmt.Fprintf(&b, "\n### 执行记录 v%d\n\n- 运行器：%s\n- 结果：%s\n- 判据说明：%s\n- 对应契约 SHA-256：%s\n- 当前契约匹配：%t\n", r.Revision, e.Runner, e.Outcome, e.Reason, e.CaseHash, e.CaseHash == s.Case.ContentHash)
		for _, x := range e.Limitations {
			fmt.Fprintf(&b, "- 验证边界：%s\n", x)
		}
	}
	for _, raw := range f.AuditReviews {
		var review struct {
			ID                                 int64
			Status, Verdict, Summary, Evidence string
		}
		if json.Unmarshal(raw, &review) != nil {
			continue
		}
		verdict := review.Verdict
		if verdict == "" {
			verdict = "尚未给出结论"
		}
		fmt.Fprintf(&b, "\n### 独立复核 #%d\n\n状态：%s；结论：%s。\n\n%s\n\n", review.ID, review.Status, verdict, review.Summary)
		if review.Evidence != "" {
			b.WriteString(codeBlock(review.Evidence))
		}
	}
	return b.String() + "\n"
}

func codeBlock(s string) string {
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	return fence + "\n" + s + "\n" + fence + "\n\n"
}
