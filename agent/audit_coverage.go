package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/audit"
	actool "github.com/Autumn-27/norma/tool"
)

func reasoningSchema() map[string]any {
	return obj(map[string]any{
		"entry_point": str("稳定的相对路径/入口符号，不含行号"), "attacker_control": str("攻击者可控数据、已有身份和权限"),
		"trust_boundary": str("具体主体/资源/租户的信任边界"), "root_cause": str("稳定根因类别，不用易变的漏洞标题"),
		"sink": str("稳定的相对路径/危险操作符号，不含行号"), "violated_invariant": str("被实际破坏的安全不变式"),
		"steps":          arraySchema(obj(map[string]any{"from_id": str("trace 当前证据 ID"), "to_id": str("trace 下一个证据 ID"), "reason": str("调用/赋值/权限上下文如何传播；不允许用行号相近代替因果")}, "from_id", "to_id", "reason")),
		"counter_checks": arraySchema(obj(map[string]any{"question": str("可能推翻断言的上游/框架防护或替代解释"), "evidence_ids": stringsSchema(), "outcome": str("supports_claim / refutes_claim / unknown"), "reason": str("实际检查与结论；缺源码保留 unknown，不直接判误报")}, "question", "evidence_ids", "outcome", "reason")),
		"unknowns":       stringsSchema(),
		"variants":       obj(map[string]any{"status": str("performed / not_applicable / pending"), "patterns": stringsSchema(), "scope": stringsSchema(), "result": str("从已知实例逐步泛化的实际检索与逐项复核结果；或不适用依据。声明检索不等于自动覆盖签收")}, "status", "patterns", "scope", "result"),
	}, "entry_point", "attacker_control", "trust_boundary", "root_cause", "sink", "violated_invariant", "steps", "counter_checks", "unknowns", "variants")
}

func coverageLedgerSchema() map[string]any {
	return obj(map[string]any{
		"code_map_sha256": str("get_code_map返回的当前代码地图摘要；已有地图时必须显式绑定"), "schema_version": str(audit.CoverageVersion), "source_revision": str("实际源码版本；关联威胁模型时须与其一致"), "source_manifest_sha256": str("get_audit_coverage 返回的当前清单摘要，禁止猜测"), "threat_model_sha256": str("独立代码审计可留空；旧组合任务必须绑定当前威胁模型摘要"),
		"files": arraySchema(obj(map[string]any{"path": str("清单中的原样相对路径"), "status": str("pending / reviewed / excluded"), "reason": str("实际检查范围或明确排除依据；目录名本身不足以排除")}, "path", "status", "reason")),
		"units": arraySchema(obj(map[string]any{
			"surface": str("真实入口/接口/后台触发点"), "boundary": str("信任边界"), "subsystem": str("子系统"), "attack_class": str("实际攻击类别；规划时覆盖适用的注入/认证/授权/文件/SSRF/加密/泄露/DoS/业务/依赖/CI/前端/AI风险"), "lifecycle": str("read/write/delete/restore/default 等生命周期"),
			"status": str("planned / reviewed / blocked / not_applicable"), "paths": stringsSchema(), "evidence_ids": stringsSchema(), "invariant": str("实际检查的安全不变式"), "method": str("source / structure"), "result": str("实际语义检查结果；零命中不等于安全"), "reason": str("阻塞或不适用的具体依据"),
		}, "surface", "boundary", "subsystem", "attack_class", "lifecycle", "status", "paths", "evidence_ids", "invariant", "method", "result", "reason")),
		"evidence": sourceSchema(),
	}, "schema_version", "source_revision", "source_manifest_sha256", "threat_model_sha256", "files", "units", "evidence")
}

func (t *ToolSet) getAuditCoverage() actool.CoreTool {
	return t.readExpTool("get_audit_coverage", "分页读取宿主源码清单、覆盖账本及缺口；默认每类10项，section/offset续读。摘要哈希始终对应完整清单，partial=true不代表全覆盖。full=true显式读取完整结构。", obj(auditPageSchema()), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var page auditPageInput
		if err := json.Unmarshal(in, &page); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if page.Offset < 0 || page.Limit < 0 {
			return actool.Errorf("分页 offset/limit 不能为负数"), nil
		}
		if t.ts == nil || t.auditRoot() == "" {
			return actool.Errorf("需要任务及上传源码上下文"), nil
		}
		rs, err := t.ts.AuditHistory(ctx, t.taskID, 0)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		manifest, err := audit.SnapshotSource(ctx, t.auditRoot())
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		s := audit.Summarize(rs)
		var ledger *audit.CoverageLedger
		if s.Coverage != nil {
			ledger = &audit.CoverageLedger{}
			if err = json.Unmarshal(s.Coverage.Document, ledger); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ledger.Evidence = audit.VerifySources(t.auditRoot(), ledger.Evidence)
		}
		modelHash := ""
		if s.Model != nil {
			modelHash = s.Model.ContentHash
		}
		assessment := audit.AssessCoverage(ledger, manifest)
		if page.Full {
			return jsonResult(map[string]any{"revision": s.Revision, "source_manifest": manifest, "threat_model_sha256": modelHash, "ledger": ledger, "assessment": assessment})
		}
		if page.Section == "gaps" || page.Section == "assessment.gaps" {
			count := len(assessment.Gaps)
			start := min(page.Offset, count)
			limit := 40
			if page.Limit > 0 {
				limit = min(page.Limit, 40)
			}
			end := min(start+limit, count)
			assessment.Gaps = assessment.Gaps[start:end]
			paging := map[string]any{"gap_count": count, "offset": start, "returned": len(assessment.Gaps)}
			if end < count {
				paging["next_offset"] = end
			}
			return jsonResult(map[string]any{"revision": s.Revision, "assessment": assessment, "assessment_paging": paging, "view": "gap_projection"})
		}
		// section applies to ledger; the manifest always pages its files using the
		// same offset. Hash and assessment are computed on complete host material.
		manifestPage := page
		manifestPage.Section = "files"
		mp, err := pageAuditJSON(manifest, manifestPage)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var lp any
		if ledger != nil {
			lp, err = pageAuditJSON(ledger, page)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		gaps := boundedAuditGaps(assessment.Gaps)
		assessment.Gaps = assessment.Gaps[:min(len(assessment.Gaps), 40)]
		return jsonResult(map[string]any{"revision": s.Revision, "source_manifest": mp, "threat_model_sha256": modelHash, "ledger": lp, "assessment": assessment, "assessment_paging": gaps, "view": "read_projection"})
	})
}

func (t *ToolSet) saveAuditCoverage() actool.CoreTool {
	return t.writeExpTool("save_audit_coverage", "规划者保存覆盖账本。优先ledger_patch或ledger_patch_path小批合并：文件按path、证据按id、单元按语义维度更新，未提供条目保留。首次遗漏文件由宿主补pending，无需手写全仓清单。ledger/ledger_path为完整替换；四选一。使用最新revision与源码摘要，仍核验全部引用。", saveCoverageSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil || t.auditRoot() == "" {
			return actool.Errorf("需要任务及上传源码上下文"), nil
		}
		var a struct {
			Expected      *int                  `json:"expected_revision"`
			Ledger        *audit.CoverageLedger `json:"ledger"`
			LedgerPath    string                `json:"ledger_path"`
			Patch         *audit.CoverageLedger `json:"ledger_patch"`
			PatchPath     string                `json:"ledger_patch_path"`
			ReplaceReason string                `json:"replace_reason"`
		}
		if len(in) > 4<<20 {
			return actool.Errorf("覆盖账本超过大小上限"), nil
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Expected == nil || *a.Expected < 0 {
			return actool.Errorf("expected_revision必须使用当前实际版本"), nil
		}
		choices := 0
		for _, present := range []bool{a.Ledger != nil, a.LedgerPath != "", a.Patch != nil, a.PatchPath != ""} {
			if present {
				choices++
			}
		}
		if choices != 1 {
			return actool.Errorf("ledger、ledger_path、ledger_patch、ledger_patch_path必须且只能提供一项"), nil
		}
		if a.LedgerPath != "" || a.PatchPath != "" {
			path := a.LedgerPath
			if a.PatchPath != "" {
				path = a.PatchPath
			}
			b, err := t.readModelFile(path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			target := &a.Ledger
			if a.PatchPath != "" {
				target = &a.Patch
			}
			if err = json.Unmarshal(b, target); err != nil || *target == nil {
				return actool.Errorf("覆盖账本JSON无效"), nil
			}
		}
		rs, err := t.ts.AuditHistory(ctx, t.taskID, 0)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Patch != nil {
			if audit.Summarize(rs).Revision != *a.Expected {
				return actool.Errorf("审计材料版本已变化，请重新读取后提交"), nil
			}
			var base *audit.CoverageLedger
			if record := audit.Summarize(rs).Coverage; record != nil {
				if err = json.Unmarshal(record.Document, &base); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			a.Ledger, err = audit.MergeCoveragePatch(base, a.Patch)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		} else if strings.TrimSpace(a.ReplaceReason) == "" {
			var base *audit.CoverageLedger
			if record := audit.Summarize(rs).Coverage; record != nil {
				if err = json.Unmarshal(record.Document, &base); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err = coverageReplacementLoss(base, a.Ledger); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		mode, err := t.ts.TaskMode(ctx, t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := audit.BindCoverage(a.Ledger, audit.Summarize(rs).Model, mode); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := audit.PrepareCoverage(ctx, t.auditRoot(), a.Ledger); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		r, err := t.ts.SaveAuditRecord(ctx, t.taskID, 0, "coverage_ledger", *a.Expected, a.Ledger, t.worker)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		receipt := *r
		receipt.Document = nil
		assessment := audit.AssessCoverage(a.Ledger, a.Ledger.Manifest)
		gaps := boundedAuditGaps(assessment.Gaps)
		assessment.Gaps = assessment.Gaps[:min(len(assessment.Gaps), 40)]
		return jsonResult(map[string]any{"record": receipt, "assessment": assessment, "assessment_paging": gaps})
	})
}

func (t *ToolSet) getAuditDelivery() actool.CoreTool {
	return t.readExpTool("get_audit_gate", "核对当前任务类型的交付检查。代码审计检查源码覆盖/证据/反证/PoC和报告版本；独立建模检查模型。缺口默认最多40项，可用offset续读或full=true显式读取。ready_for_review不等于漏洞已复现。", auditGateSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var page auditPageInput
		if err := json.Unmarshal(in, &page); err != nil || page.Offset < 0 {
			return actool.Errorf("分页参数无效"), nil
		}
		if t.ts == nil || t.auditRoot() == "" {
			return actool.Errorf("需要任务及上传源码上下文"), nil
		}
		g, err := t.ts.AuditDelivery(ctx, t.taskID, t.auditRoot())
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if page.Full {
			return jsonResult(g)
		}
		count, coverageCount, reportCount := len(g.Gaps), len(g.Coverage.Gaps), len(g.Reports)
		start := min(page.Offset, count)
		end := min(start+40, count)
		coverageStart := min(page.Offset, coverageCount)
		coverageEnd := min(coverageStart+40, coverageCount)
		g.Gaps = g.Gaps[start:end]
		g.Coverage.Gaps = g.Coverage.Gaps[coverageStart:coverageEnd]
		reportStart := min(page.Offset, reportCount)
		reportEnd := min(reportStart+40, reportCount)
		g.Reports = g.Reports[reportStart:reportEnd]
		var next *int
		if end < count || coverageEnd < coverageCount || reportEnd < reportCount {
			v := max(end, coverageEnd, reportEnd)
			next = &v
		}
		return jsonResult(struct {
			*audit.DeliveryGate
			GapCount         int  `json:"gap_count"`
			CoverageGapCount int  `json:"coverage_gap_count"`
			ReportCheckCount int  `json:"report_check_count"`
			Next             *int `json:"next_offset"`
			Partial          bool `json:"partial"`
		}{g, count, coverageCount, reportCount, next, page.Offset > 0 || next != nil})
	})
}

func (t *ToolSet) requireAuditDelivery(ctx context.Context) error {
	if t.taskID > 0 && t.ts != nil {
		goals, err := t.ts.GoalDecompositionStatus(ctx, t.taskID)
		if err != nil {
			return err
		}
		if !goals.Ready() {
			return fmt.Errorf("目标拆解尚未完成（%s），不能将任务判定为完成", goals.State)
		}
	}
	if t.auditWorkspace == "" || t.taskID <= 0 {
		return nil
	}
	gate, err := t.ts.AuditDelivery(ctx, t.taskID, t.auditRoot())
	if err != nil {
		return fmt.Errorf("审计交付门禁未通过：%w", err)
	}
	if !gate.Ready {
		gaps := gate.Gaps
		if len(gaps) > 20 {
			gaps = gaps[:20]
		}
		return fmt.Errorf("审计交付门禁未通过，共 %d 项缺口；用 get_audit_gate 查看：%v", len(gate.Gaps), gaps)
	}
	return nil
}
