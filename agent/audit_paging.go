package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/audit"
)

type auditPageInput struct {
	FindingID json.RawMessage `json:"finding_id"`
	Section   string          `json:"section"`
	Offset    int             `json:"offset"`
	Limit     int             `json:"limit"`
	Full      bool            `json:"full"`
}

func auditPageSchema() map[string]any {
	return map[string]any{"section": str("可选：读取 document 中指定字段，如 evidence/entry_points/reasoning/poc；缺口使用 gaps；默认每个数组前10项"), "offset": intp("数组起点，从0开始"), "limit": intp("每页项数，默认10，最多50"), "full": map[string]any{"type": "boolean", "description": "显式读取完整材料，默认false；大材料应分页，避免占满上下文"}}
}

func saveCoverageSchema() map[string]any {
	patch := coverageLedgerSchema()
	patch["required"] = []string{"source_revision", "source_manifest_sha256"}
	return obj(map[string]any{"expected_revision": intp("get_audit_coverage 返回的当前任务链 revision"), "ledger": coverageLedgerSchema(), "ledger_path": str("任务目录内完整覆盖账本JSON文件路径"), "ledger_patch": patch, "ledger_patch_path": str("任务目录内增量JSON；按path/证据ID/语义维度合并，只提交本批变化，其他条目原样保留。与ledger/ledger_path/ledger_patch四选一"), "replace_reason": str("整份替换确需撤销旧分类/单元/证据时填写实际依据；小批更新请用ledger_patch，不能为过门禁编造理由")}, "expected_revision")
}

func auditGateSchema() map[string]any {
	return obj(map[string]any{"offset": intp("缺口起点，从0开始，每页最多40项"), "full": map[string]any{"type": "boolean", "description": "显式读取完整缺口，默认false"}})
}

func pagedAuditSchema(name string) map[string]any {
	if name == "save_audit_coverage" {
		return saveCoverageSchema()
	}
	if name == "get_audit_gate" {
		return auditGateSchema()
	}
	if name != "get_audit_context" && name != "get_audit_coverage" {
		return nil
	}
	props := auditPageSchema()
	if name == "get_audit_context" {
		props["finding_id"] = idp("可选：独立漏洞ID")
	}
	return obj(props)
}

// pageAuditJSON is a read projection only. It never replaces the stored record
// or its content hash. Large individual items get an explicit omission marker.
func pageAuditJSON(document any, p auditPageInput) (map[string]any, error) {
	if p.Offset < 0 || p.Limit < 0 {
		return nil, fmt.Errorf("分页 offset/limit 不能为负数")
	}
	if p.Limit == 0 {
		p.Limit = 10
	}
	if p.Limit > 50 {
		p.Limit = 50
	}
	b, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	if p.Full {
		return map[string]any{"document": fields, "partial": false, "view": "full"}, nil
	}
	doc := map[string]any{}
	pages := map[string]any{}
	partial := false
	selected := p.Section == ""
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	remaining := 48 << 10
	for _, key := range keys {
		raw := fields[key]
		var items []json.RawMessage
		if len(raw) > 0 && raw[0] == '[' && json.Unmarshal(raw, &items) == nil {
			if p.Section != "" && p.Section != key {
				pages[key] = map[string]any{"total": len(items), "returned": 0, "next_offset": 0}
				partial = partial || len(items) > 0
				continue
			}
			selected = true
			start := min(p.Offset, len(items))
			end := min(start+p.Limit, len(items))
			page := make([]any, 0, end-start)
			for _, item := range items[start:end] {
				if len(item) > 8192 || len(item) > remaining {
					var id struct {
						ID   string `json:"id"`
						Path string `json:"path"`
					}
					_ = json.Unmarshal(item, &id)
					page = append(page, map[string]any{"id": id.ID, "path": id.Path, "omitted": true, "bytes": len(item), "hint": "单项超过8KiB或当前投影达到48KiB正文预算；使用section缩小读取范围、full=true显式读取，或按证据路径Read原文"})
					partial = true
				} else {
					page = append(page, item)
					remaining -= len(item)
				}
			}
			doc[key] = page
			var next any
			if end < len(items) {
				next = end
			}
			pages[key] = map[string]any{"total": len(items), "offset": start, "returned": len(page), "next_offset": next}
			partial = partial || start > 0 || end < len(items)
		} else {
			if p.Section == key {
				selected = true
			}
			if len(raw) > 8192 || len(raw) > remaining {
				doc[key] = map[string]any{"omitted": true, "bytes": len(raw), "hint": "字段超过8KiB；full=true可读取原文"}
				partial = true
			} else {
				doc[key] = raw
				remaining -= len(raw)
			}
		}
	}
	if !selected {
		return nil, fmt.Errorf("未知 section %q；可选字段：%s。缺口使用 section=gaps", p.Section, strings.Join(keys, ", "))
	}
	return map[string]any{"document": doc, "pages": pages, "partial": partial, "view": "read_projection", "hint": "分页投影不能作为完整模型覆盖保存；按 section + next_offset 取后续页，保留同一 revision"}, nil
}

func pageAuditRecord(record *audit.Record, p auditPageInput) (any, error) {
	if record == nil {
		return nil, nil
	}
	page, err := pageAuditJSON(record.Document, p)
	if err != nil {
		return nil, err
	}
	receipt := *record
	receipt.Document = nil
	page["record"] = receipt
	return page, nil
}

func boundedAuditGaps(gaps []string) map[string]any {
	return map[string]any{"gaps": gaps[:min(len(gaps), 40)], "gap_count": len(gaps), "gaps_truncated": len(gaps) > 40}
}

func boundedAuditQuality(quality audit.Quality) map[string]any {
	result := boundedAuditGaps(quality.Gaps)
	result["state"] = quality.State
	if quality.Fingerprint != "" {
		result["fingerprint"] = quality.Fingerprint
	}
	return result
}

func modelingPromptState(status audit.ModelingStatus) []byte {
	count := len(status.Gaps)
	status.Gaps = status.Gaps[:min(count, 40)]
	b, _ := json.Marshal(map[string]any{"modeling": status, "gap_count": count, "gaps_truncated": count > 40, "hint": "get_audit_context 使用offset分页查看后续缺口，不要把当前摘要当完整模型"})
	return b
}
