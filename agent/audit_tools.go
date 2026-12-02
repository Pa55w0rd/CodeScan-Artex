package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/audit"
	actool "github.com/Autumn-27/norma/tool"
)

func stringsSchema() map[string]any { return map[string]any{"type": "array", "items": str("条目")} }
func arraySchema(item map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": item, "maxItems": 128}
}

func modelArraySchema(item map[string]any) map[string]any {
	s := arraySchema(item)
	s["maxItems"] = 1024
	return s
}
func modelCoverageSchema(item map[string]any) map[string]any {
	s := arraySchema(item)
	s["maxItems"] = 32768
	return s
}
func modelSourceSchema() map[string]any {
	s := sourceSchema()
	s["maxItems"] = 4096
	return s
}

func sourceSchema() map[string]any {
	return arraySchema(obj(map[string]any{"id": str("本材料内唯一 ID"), "path": str("相对于当前任务 source 根目录的路径，禁止 ../"), "start_line": intp("实际起始行，1 开始"), "end_line": intp("实际末行，包含"), "snippet": str("指定行的原样代码；服务器重新读取核对，禁止合成传播行")}, "id", "path", "start_line", "end_line", "snippet"))
}

func requestSchema() map[string]any {
	return obj(map[string]any{"method": str("HTTP 方法"), "path": str("当前本地 origin 内路径，如 /api/items?id=1"), "headers": map[string]any{"type": "object", "additionalProperties": str("头部值；敏感凭据使用占位符")}, "body": str("请求正文")}, "method", "path")
}

func AuditCaseSchema() map[string]any {
	return obj(map[string]any{
		"schema_version": str(audit.Version), "source_revision": str("上传源码包或提交的稳定版本标识"), "threat_model_hash": str("get_audit_context 返回的模型摘要，变更后重新读取"), "threat_ids": stringsSchema(),
		"evidence": sourceSchema(), "source_id": str("攻击者可控入口的源码证据 ID"), "sink_id": str("危险操作的源码证据 ID"), "trace": stringsSchema(),
		"controls":      arraySchema(obj(map[string]any{"evidence_id": str("安全控制或缺失控制检查范围的源码证据 ID"), "outcome": str("effective / ineffective / missing"), "reason": str("为何有效、可绕过或缺失；不能只凭未搜索到而断言缺失")}, "evidence_id", "outcome", "reason")),
		"reasoning":     reasoningSchema(),
		"preconditions": stringsSchema(), "impact": str("实际安全影响和攻击者权限"), "remediation": str("具体修复方式"),
		"poc": obj(map[string]any{
			"kind": str("http / code / manual"), "environment": stringsSchema(), "setup": stringsSchema(), "steps": stringsSchema(), "artifact": str("可复现代码或原始载荷，不能仅写建议"), "expected": str("漏洞专属可观察的成功判据"), "negative_control": str("正常输入或低权限角色的阴性对照及预期"), "cleanup": stringsSchema(),
			"http": obj(map[string]any{"baseline": requestSchema(), "attack": requestSchema(), "baseline_status": intp("基线预期状态码"), "attack_status": intp("攻击预期状态码"), "proof_contains": str("正文专属标记；与 oracle 二选一，不能用HTTP 200或通用报错代替"), "oracle": obj(map[string]any{"kind": str("json_value"), "pointer": str("RFC6901 JSON Pointer，如 /owner/id；空字符串表示整个JSON"), "equals": map[string]any{"description": "仅漏洞成功时指定字段应出现的精确JSON值，禁止放真实敏感数据"}}, "kind", "pointer", "equals")}, "baseline", "attack", "baseline_status", "attack_status"),
		}, "kind", "environment", "setup", "steps", "expected", "negative_control", "cleanup"),
	}, "schema_version", "source_revision", "evidence", "source_id", "sink_id", "trace", "reasoning")
}

func threatModelSchema() map[string]any {
	schema := obj(map[string]any{
		"code_map_sha256": str("get_code_map返回的当前代码地图摘要；已有地图时必须显式绑定"), "schema_version": str(audit.Version), "scope": str("已读审计范围及未知范围"), "source_revision": str("源码稳定版本标识"), "evidence": modelSourceSchema(),
		"methodology":      str(audit.ModelingMethodology),
		"context":          obj(map[string]any{"purpose": str("系统目的和已读取的审计范围"), "stack": stringsSchema(), "assets": stringsSchema(), "deployment": str("源码/配置支持的部署形态，未知条件明确标注"), "ai_applicability": str("根据源码确认是否涉及模型、工具、代理、记忆/RAG；存在时纳入上下文、委托权限与记忆污染边界，未发现时说明检查依据，不虚构能力"), "boundary_rationale": str("没有识别到信任边界时的具体检查范围和理由")}, "purpose", "stack", "assets", "deployment", "ai_applicability"),
		"components":       modelArraySchema(obj(map[string]any{"id": str("组件 ID"), "name": str("组件名称"), "kind": str("external_entity / process / data_store"), "evidence_ids": stringsSchema()}, "id", "name", "kind", "evidence_ids")),
		"boundaries":       modelArraySchema(obj(map[string]any{"id": str("边界 ID"), "name": str("信任边界名称"), "component_ids": stringsSchema(), "evidence_ids": stringsSchema()}, "id", "name", "component_ids", "evidence_ids")),
		"flows":            modelArraySchema(obj(map[string]any{"id": str("数据流 ID"), "from": str("来源组件 ID"), "to": str("目的组件 ID"), "data": str("传输的数据和权限上下文"), "boundary_ids": stringsSchema(), "evidence_ids": stringsSchema(), "protection": str("实际认证、授权、传输保护及缺失/未知项")}, "id", "from", "to", "data", "protection", "evidence_ids")),
		"entry_points":     modelArraySchema(obj(map[string]any{"id": str("入口 ID"), "kind": str("http/rpc/graphql/websocket/cli/job/event/library/other"), "locator": str("完整方法+组合 URI，或 RPC 操作/函数符号/任务触发方式，不猜测运行地址"), "handler": str("处理函数或注册位置"), "component_id": str("所属组件 ID"), "authentication": str("实际身份校验链及其源码位置，缺失/未知如实写明"), "authorization": str("实际角色、对象、租户、数据范围授权及缺失/未知项"), "exposure": str("外部/内部/管理/本地或未知"), "condition": str("配置、前缀、网关、环境及动态注册条件；无条件也明确说明"), "status": str("confirmed=静态依据已对齐 / unknown=仍需核对"), "validation_plan": str("未知项如何验证、所需权限或环境"), "evidence_ids": stringsSchema()}, "id", "kind", "locator", "handler", "component_id", "authentication", "authorization", "exposure", "condition", "status", "evidence_ids")),
		"control_reviews":  modelArraySchema(obj(map[string]any{"domain": str("至少覆盖 authentication/authorization/input_output/data_protection/configuration/dependencies/logging/availability；AI 目标补充上下文、工具委托和记忆边界"), "status": str("effective / partial / missing / unknown / not_applicable"), "reason": str("实际检查范围、依据、反证和适用性；未搜索到不代表不存在"), "evidence_ids": stringsSchema(), "validation_plan": str("unknown 时必须说明核验计划")}, "domain", "status", "reason", "evidence_ids")),
		"assumptions":      modelArraySchema(obj(map[string]any{"id": str("假设 ID"), "statement": str("部署、依赖、可达性或权限假设；不得将假设写成已确认事实"), "status": str("supported / unknown / out_of_scope"), "evidence_ids": stringsSchema(), "validation_plan": str("未知事实所需验证步骤和条件")}, "id", "statement", "status", "evidence_ids")),
		"threats":          modelArraySchema(obj(map[string]any{"id": str("威胁 ID"), "stride": str("S/T/R/I/D/E 中的一项"), "scenario": str("具体攻击场景与影响，威胁假设不等于漏洞"), "preconditions": stringsSchema(), "flow_ids": stringsSchema(), "evidence_ids": stringsSchema(), "mitigation": str("安全控制或待验证缓解措施"), "validation_plan": str("支持/推翻此假设所需的逐跳源码核对、反证和 PoC 计划")}, "id", "stride", "scenario", "flow_ids", "evidence_ids", "validation_plan")),
		"coverage":         modelCoverageSchema(obj(map[string]any{"component_id": str("组件 ID"), "stride": str("S/T/R/I/D/E"), "status": str("reviewed / not_reviewed / not_applicable"), "reason": str("实际检查范围、证据与剩余缺口")}, "component_id", "stride", "status", "reason")),
		"element_coverage": modelCoverageSchema(obj(map[string]any{"kind": str("flow / boundary / entry_point"), "id": str("对应数据流、边界或入口的 ID"), "stride": str("S/T/R/I/D/E"), "status": str("reviewed / not_reviewed / not_applicable；评审威胁适用性不等于动态验证"), "reason": str("实际检查依据和剩余缺口"), "evidence_ids": stringsSchema()}, "kind", "id", "stride", "status", "reason", "evidence_ids")),
	}, "schema_version", "scope", "source_revision", "components")
	props := schema["properties"].(map[string]any)
	for _, rule := range []struct {
		field, key string
		values     []string
	}{
		{"components", "kind", []string{"external_entity", "process", "data_store"}},
		{"entry_points", "status", []string{"confirmed", "unknown"}},
		{"control_reviews", "status", []string{"effective", "partial", "missing", "unknown", "not_applicable"}},
		{"assumptions", "status", []string{"supported", "unknown", "out_of_scope"}},
		{"element_coverage", "kind", []string{"flow", "boundary", "entry_point"}},
		{"coverage", "status", []string{"reviewed", "not_reviewed", "not_applicable"}},
		{"element_coverage", "status", []string{"reviewed", "not_reviewed", "not_applicable"}},
		{"coverage", "stride", []string{"S", "T", "R", "I", "D", "E"}},
		{"element_coverage", "stride", []string{"S", "T", "R", "I", "D", "E"}},
		{"threats", "stride", []string{"S", "T", "R", "I", "D", "E"}},
	} {
		array := props[rule.field].(map[string]any)
		item := array["items"].(map[string]any)["properties"].(map[string]any)
		item[rule.key].(map[string]any)["enum"] = rule.values
	}
	return schema
}

func (t *ToolSet) SetAuditWorkspace(workspace string) { t.auditWorkspace = workspace }
func (t *ToolSet) auditRoot() string {
	if t.auditWorkspace == "" || t.taskID <= 0 {
		return ""
	}
	return filepath.Join(t.auditWorkspace, "tasks", strconv.FormatInt(t.taskID, 10), "source")
}

func (t *ToolSet) prepareAuditCase(ctx context.Context, c *audit.Case) error {
	mode, err := t.ts.TaskMode(ctx, t.taskID)
	if err != nil {
		return err
	}
	c.TaskMode = ""
	if mode == audit.ModeCodeAudit {
		c.TaskMode = mode
	}
	if err := c.Validate(); err != nil {
		return err
	}
	records, err := t.ts.AuditHistory(ctx, t.taskID, 0)
	if err != nil {
		return err
	}
	var model *audit.ThreatModel
	if current := audit.Summarize(records).Model; current != nil {
		model = &audit.ThreatModel{}
		if err := json.Unmarshal(current.Document, model); err != nil {
			return err
		}
	}
	if err := audit.BindThreats(c, model); err != nil {
		return err
	}
	c.Evidence = audit.VerifySources(t.auditRoot(), c.Evidence)
	return nil
}

func (t *ToolSet) getAuditContext() actool.CoreTool {
	props := auditPageSchema()
	props["finding_id"] = idp("可选：独立漏洞编号，不是探索节点 ID")
	return t.readExpTool("get_audit_context", "分页读取当前任务威胁模型或 finding_id 对应漏洞材料。返回 revision、记录摘要和 read_projection；按 section/offset 续读，partial=true不能视作完整材料。仅 full=true 返回原完整结构。不能读取其他任务证据。", obj(props), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a auditPageInput
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Offset < 0 || a.Limit < 0 {
			return actool.Errorf("分页 offset/limit 不能为负数"), nil
		}
		taskID, fid := t.taskID, pid(a.FindingID)
		if fid > 0 {
			taskID = 0
		}
		rs, err := t.ts.AuditHistory(ctx, taskID, fid)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		result := audit.Summarize(rs)
		if fid == 0 {
			status, err := t.ts.ThreatModelingStatus(ctx, t.taskID, t.auditRoot())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result.Modeling = &status
			if result.Model == nil {
				result.Quality = audit.Quality{State: status.State, Gaps: status.Gaps}
			}
		}
		if !a.Full {
			page := map[string]any{"revision": result.Revision, "quality": boundedAuditQuality(result.Quality), "view": "read_projection"}
			if result.Modeling != nil {
				status := *result.Modeling
				page["modeling_gap_count"] = len(status.Gaps)
				start := min(max(a.Offset, 0), len(status.Gaps))
				limit := 40
				if a.Limit > 0 {
					limit = min(a.Limit, 40)
				}
				end := min(start+limit, len(status.Gaps))
				status.Gaps = status.Gaps[start:end]
				page["modeling"] = &status
				if end < len(result.Modeling.Gaps) {
					page["modeling_gaps_next_offset"] = end
				}
			}
			var selected *audit.Record
			if fid == 0 {
				selected = result.Model
			} else {
				selected = result.Case
			}
			if a.Section == "quality" {
				page["view"] = "quality_projection"
				return jsonResult(page)
			}
			if a.Section == "gaps" || a.Section == "modeling.gaps" {
				page["view"] = "gap_projection"
				if fid > 0 {
					if a.Section == "modeling.gaps" {
						return actool.Errorf("漏洞材料没有 modeling.gaps；请使用 section=gaps 读取质量缺口"), nil
					}
					start := min(a.Offset, len(result.Quality.Gaps))
					limit := 40
					if a.Limit > 0 {
						limit = min(a.Limit, 40)
					}
					end := min(start+limit, len(result.Quality.Gaps))
					quality := boundedAuditQuality(result.Quality)
					quality["gaps"] = result.Quality.Gaps[start:end]
					quality["offset"] = start
					quality["gaps_truncated"] = start > 0 || end < len(result.Quality.Gaps)
					if end < len(result.Quality.Gaps) {
						quality["next_offset"] = end
					}
					page["quality"] = quality
					page["hint"] = "漏洞质量缺口位于 quality.gaps；使用 quality.next_offset 继续读取。"
				} else {
					page["hint"] = "模型缺口位于 modeling.gaps；使用 modeling_gaps_next_offset 继续读取。"
				}
				return jsonResult(page)
			}
			projected, err := pageAuditRecord(selected, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if fid == 0 {
				page["model"] = projected
			} else {
				page["case"] = projected
				page["execution_count"] = len(result.Executions)
			}
			if fid == 0 {
				page["submission"] = map[string]any{"example": map[string]any{"expected_revision": result.Revision, "model_path": "audit/threat-model.json"}, "hint": "分段维护完整模型文件，再用实际revision提交；分页投影不能覆盖完整模型。code_audit不要求威胁模型。"}
			} else {
				page["submission"] = map[string]any{"finding_id": fid, "expected_revision": result.Revision, "hint": "通过save_finding_audit提交完整audit_case；分页投影不是完整材料。执行观测由操作员独立导入，不得自行宣称PoC已执行。"}
			}
			return jsonResult(page)
		}
		if fid == 0 {
			return jsonResult(struct {
				audit.Summary
				Submission any `json:"submission"`
			}{result, map[string]any{"example": map[string]any{"expected_revision": result.Revision, "model_path": "audit/threat-model.json"}, "hint": "模型 JSON 放当前任务目录，优先用 Write/Edit 分段维护文件，再以小参数保存；model 与 model_path 二选一。保留已有组件和证据，所有 *_ids 须引用同一模型中的真实 ID。草稿允许尚未登记的模块为空，缺口由宿主返回，不能制造证据凑齐。"}})
		}
		return jsonResult(result)
	})
}

func (t *ToolSet) saveThreatModel() actool.CoreTool {
	return t.writeExpTool("save_threat_model", "保存当前任务威胁模型。推荐先用 Write/Edit 在当前任务目录构建完整模型 JSON 文件，再用 expected_revision 和 model_path 小参数提交，避免巨大内联参数被截断。小模型也可用 model 内联；二选一。先 get_audit_context 读取版本，禁止发送 {} 或猜版本。草稿可逐步补齐，源码引用由宿主核验。", saveThreatModelSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Expected  *int            `json:"expected_revision"`
			Model     json.RawMessage `json:"model"`
			ModelPath string          `json:"model_path"`
		}
		if len(in) > 4<<20 {
			return actool.Errorf("威胁模型超过 4 MiB 上限"), nil
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Expected == nil || *a.Expected < 0 {
			return actool.Errorf("expected_revision 必须是 get_audit_context 返回的当前非负整数版本；禁止用空参数重试"), nil
		}
		inline := len(a.Model) > 0 && string(a.Model) != "null"
		file := strings.TrimSpace(a.ModelPath) != ""
		if inline == file {
			return actool.Errorf("必须提供 model 或 model_path 中的一项。推荐先 Write/Edit 模型文件，再用 {\"expected_revision\":0,\"model_path\":\"audit/threat-model.json\"} 提交。"), nil
		}
		if file {
			b, err := t.readModelFile(a.ModelPath)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.Model = b
		}
		model, err := decodeThreatModel(a.Model)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := audit.PrepareThreatModel(ctx, t.auditRoot(), &model); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		r, err := t.ts.SaveAuditRecord(ctx, t.taskID, 0, "threat_model", *a.Expected, &model, t.worker)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		status, err := t.ts.ThreatModelingStatus(ctx, t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notify != nil && r.Revision > *a.Expected {
			t.notify()
		}
		// Return a receipt, not another full copy of a potentially large model.
		receipt := *r
		receipt.Document = nil
		gaps := model.FoundationGaps()
		gapCount := len(gaps)
		if len(gaps) > 40 {
			gaps = gaps[:40]
		}
		if len(status.Gaps) > 40 {
			status.Gaps = status.Gaps[:40]
		}
		return jsonResult(map[string]any{"record": receipt, "gaps": gaps, "gap_count": gapCount, "gaps_truncated": gapCount > 40, "modeling": status})
	})
}

func (t *ToolSet) saveFindingAudit() actool.CoreTool {
	return t.writeExpTool("save_finding_audit", "仅更新本任务已登记漏洞的证据与PoC。优先case_patch局部合并（如poc.negative_control、reasoning.variants），未提供字段保留，数组显式提供时整组替换。audit_case或audit_case_path为完整替换，三选一。finding_id读取真实回执，expected_revision读取get_audit_context；不能提交覆盖账本。本工具不执行PoC，修改后须同步平台漏洞报告。", saveFindingAuditSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf("需要当前任务和上传源码上下文"), nil
		}
		var a struct {
			FindingID     json.RawMessage `json:"finding_id"`
			Expected      *int            `json:"expected_revision"`
			Case          *audit.Case     `json:"audit_case"`
			CasePath      string          `json:"audit_case_path"`
			Patch         json.RawMessage `json:"case_patch"`
			ReplaceReason string          `json:"replace_reason"`
		}
		if len(in) > 1<<20 {
			return actool.Errorf("审计材料超过大小上限"), nil
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		fid := pid(a.FindingID)
		if fid <= 0 {
			return actool.Errorf("finding_id 无效"), nil
		}
		if a.Expected == nil || *a.Expected < 0 {
			return actool.Errorf("expected_revision必须使用get_audit_context返回的实际版本"), nil
		}
		rs, err := t.ts.AuditHistory(ctx, 0, fid)
		if err != nil {
			return actool.Errorf("无法读取当前任务的漏洞材料，未执行保存：" + err.Error() + "。先 list_findings 获取本任务真实 finding_id，再 get_audit_context 读取其 revision；禁止猜测编号或原样重试。若当前任务是覆盖账本，应把草稿路径及检查结果用 record_fact 交规划者通过 save_audit_coverage 提交。"), nil
		}
		if t.auditRoot() == "" {
			return actool.Errorf("需要当前任务和上传源码上下文"), nil
		}
		choices := 0
		for _, present := range []bool{a.Case != nil, a.CasePath != "", len(a.Patch) > 0} {
			if present {
				choices++
			}
		}
		if choices != 1 {
			return actool.Errorf("audit_case、audit_case_path、case_patch必须且只能提供一项"), nil
		}
		if a.CasePath != "" {
			raw, readErr := t.readModelFile(a.CasePath)
			if readErr != nil {
				return actool.Errorf(readErr.Error()), nil
			}
			if json.Unmarshal(raw, &a.Case) != nil || a.Case == nil {
				return actool.Errorf("漏洞材料文件必须是完整JSON对象"), nil
			}
		}
		if len(a.Patch) > 0 {
			s := audit.Summarize(rs)
			if s.Case == nil {
				return actool.Errorf("尚无完整漏洞材料，不能增量更新；请先提交audit_case或audit_case_path"), nil
			}
			if s.Revision != *a.Expected {
				return actool.Errorf("审计材料版本已变化，请重新读取后提交"), nil
			}
			a.Case, err = mergeCasePatch(s.Case.Document, a.Patch)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		} else if strings.TrimSpace(a.ReplaceReason) == "" {
			if record := audit.Summarize(rs).Case; record != nil {
				var before audit.Case
				if err = json.Unmarshal(record.Document, &before); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err = findingReplacementLoss(&before, a.Case); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
		}
		if err := t.prepareAuditCase(ctx, a.Case); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		r, err := t.ts.SaveAuditRecord(ctx, 0, fid, "finding_case", *a.Expected, a.Case, t.worker)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		receipt := *r
		receipt.Document = nil
		return jsonResult(map[string]any{"record": receipt, "quality": boundedAuditQuality(a.Case.Assess()), "case_counts": map[string]int{"evidence": len(a.Case.Evidence), "trace": len(a.Case.Trace), "controls": len(a.Case.Controls), "preconditions": len(a.Case.Preconditions)}, "report_hint": "审计链revision不是evidence_version；读取get_finding_traffic.version后用update_finding_report保存平台报告，其finding_id参数仍须传finding_node_id（不同于本工具的独立漏洞编号）。写Markdown文件不会更新平台报告。"})
	})
}

func auditWorkflowGuidance(tools []actool.CoreTool) string {
	for _, t := range tools {
		if t.Name() == "get_audit_context" || t.Name() == "report_finding" || t.Name() == "update_finding_report" {
			return "\n\n**结构化审计交付**：先读取 get_audit_context 的任务类型和当前材料。full_audit 在同一任务中先建模、再审计，模型就绪后仍须完成代码审计交付；code_audit 直接审计，不要求建模或 threat_ids；threat_modeling 只交付模型，由宿主结束，不上报漏洞；legacy_audit 保留先建模再审计的流程。代码审计需按真实入口追踪 Source→Sink。每个漏洞在 report_finding.audit_case 中提交原样源码片段、逐跳证据 ID、安全控制及可绕过条件、攻击前提、影响、修复和 PoC（环境/依赖、准备、步骤、成功判据、阴性对照、清理）。未知范围如实写明，引用匹配只证明代码存在，不证明调用可达或利用成功；严禁合成中间行号。非 HTTP 漏洞给 code/manual PoC，不要强套请求报文。缺少条件仍保存发现并明确缺口，之后可用 save_finding_audit 补齐。生成 PoC 后的状态是 poc_generated，独立复核依然使用现有漏洞复核流程；不要把模型判断、退出码0、HTTP200或反射标记直接写成漏洞复现。动态验证由操作员通过 artex-audit 在本地复现环境执行，agent 不执行代码。报告必须逐项披露质量缺口及静态/动态证据边界。"
		}
	}
	return ""
}

// User-edited tool schemas from older databases still receive the current
// evidence contract. The handler accepts legacy callers but returns visible gaps.
func requireAuditCaseSchema(tools []actool.CoreTool) []actool.CoreTool {
	for i, tool := range tools {
		if schema := pagedAuditSchema(tool.Name()); schema != nil {
			tools[i] = DecorateTool(tool, tool.Description()+"\n当前契约：分页读取使用section/offset/limit或显式full；覆盖保存支持ledger_path与ledger二选一。", schema)
			continue
		}
		if tool.Name() == "save_threat_model" {
			raw, _ := json.Marshal(tool.InputSchema())
			var schema map[string]any
			if json.Unmarshal(raw, &schema) == nil {
				upgraded := currentAuditSchema(schema, saveThreatModelSchema())
				desc := tool.Description() + "\n可使用 model_path 从当前任务目录加载模型 JSON，避免大段内联参数截断；不能空参调用。"
				tools[i] = DecorateTool(tool, desc, upgraded)
			}
			continue
		}
		if tool.Name() != "report_finding" && tool.Name() != "save_finding_audit" {
			continue
		}
		if tool.Name() == "save_finding_audit" {
			raw, _ := json.Marshal(tool.InputSchema())
			var old map[string]any
			if json.Unmarshal(raw, &old) == nil {
				tools[i] = DecorateTool(tool, tool.Description()+"\n当前契约：audit_case/audit_case_path/case_patch三选一，保留finding_id和expected_revision顶层字段。局部修改优先case_patch，不要用分页投影覆盖完整材料；不能提交覆盖账本。", currentAuditSchema(old, saveFindingAuditSchema()))
			}
			continue
		}
		raw, err := json.Marshal(tool.InputSchema())
		if err != nil {
			continue
		}
		var schema map[string]any
		if json.Unmarshal(raw, &schema) != nil {
			continue
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			continue
		}
		oldCase, _ := props["audit_case"].(map[string]any)
		props["audit_case"] = currentAuditSchema(oldCase, AuditCaseSchema())
		required, _ := schema["required"].([]any)
		found := false
		for _, v := range required {
			if v == "audit_case" {
				found = true
			}
		}
		if !found {
			schema["required"] = append(required, "audit_case")
		}
		description := tool.Description()
		if tool.Name() == "save_finding_audit" {
			description += "\n当前契约：仅提交已登记漏洞的证据与 PoC，finding_id 必须读取 list_findings 的独立编号；不能提交覆盖账本。worker 用 record_fact 交接覆盖草稿路径，由规划者 save_audit_coverage 提交。"
		}
		tools[i] = DecorateTool(tool, description, schema)
	}
	return tools
}

// Schema structure belongs to the current code contract. Preserve operator
// prose/defaults while upgrading old nested schemas (reasoning and JSON oracle).
func currentAuditSchema(old, canonical map[string]any) map[string]any {
	for _, key := range []string{"description", "title", "default"} {
		if value, ok := old[key]; ok {
			canonical[key] = value
		}
	}
	if properties, ok := canonical["properties"].(map[string]any); ok {
		oldProperties, _ := old["properties"].(map[string]any)
		for key, value := range properties {
			current, currentOK := value.(map[string]any)
			previous, _ := oldProperties[key].(map[string]any)
			if currentOK {
				properties[key] = currentAuditSchema(previous, current)
			}
		}
	}
	if items, ok := canonical["items"].(map[string]any); ok {
		previous, _ := old["items"].(map[string]any)
		canonical["items"] = currentAuditSchema(previous, items)
	}
	return canonical
}
