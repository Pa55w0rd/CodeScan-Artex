package agent

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/audit"
)

func saveFindingAuditSchema() map[string]any {
	partial := AuditCaseSchema()
	partialSchema(partial)
	props := partial["properties"].(map[string]any)
	for _, key := range []string{"task_mode", "threat_model", "schema_version", "source_revision"} {
		delete(props, key)
	}
	partial["description"] = "局部增量：对象递归合并，未提供字段保留；数组显式提供时整组替换。不能用null清除字段。首次登记/源码换版请用完整audit_case。"
	return obj(map[string]any{
		"finding_id":        idp("list_findings/report_finding 回执中的独立漏洞编号"),
		"expected_revision": intp("get_audit_context(finding_id=真实编号) 返回的当前 revision"),
		"audit_case":        AuditCaseSchema(),
		"audit_case_path":   str("任务目录内完整漏洞材料JSON；与audit_case/case_patch三选一"),
		"case_patch":        partial,
		"replace_reason":    str("整份替换确需移除旧证据/PoC/推理时填写实际依据；局部修改请用case_patch"),
	}, "finding_id", "expected_revision")
}

func partialSchema(schema map[string]any) {
	delete(schema, "required")
	if props, ok := schema["properties"].(map[string]any); ok {
		for _, value := range props {
			if child, ok := value.(map[string]any); ok {
				partialSchema(child)
			}
		}
	}
	// Arrays replace complete entries, so their items keep the complete schema.
}

func mergeCasePatch(current json.RawMessage, patch json.RawMessage) (*audit.Case, error) {
	var base, update map[string]json.RawMessage
	if json.Unmarshal(current, &base) != nil || base == nil {
		return nil, fmt.Errorf("当前漏洞材料不是完整对象，不能增量更新")
	}
	if json.Unmarshal(patch, &update) != nil || len(update) == 0 {
		return nil, fmt.Errorf("case_patch必须是非空对象")
	}
	for _, key := range []string{"task_mode", "threat_model", "schema_version", "source_revision"} {
		if _, ok := update[key]; ok {
			return nil, fmt.Errorf("增量不能修改绑定字段 %s；请提交完整audit_case重新核验", key)
		}
	}
	var merge func(map[string]json.RawMessage, map[string]json.RawMessage) error
	merge = func(dst, src map[string]json.RawMessage) error {
		for key, value := range src {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return fmt.Errorf("增量字段 %s 不能为null；未修改字段请省略", key)
			}
			var nested map[string]json.RawMessage
			if json.Unmarshal(value, &nested) == nil && nested != nil {
				previous := map[string]json.RawMessage{}
				_ = json.Unmarshal(dst[key], &previous)
				if previous == nil {
					previous = map[string]json.RawMessage{}
				}
				if err := merge(previous, nested); err != nil {
					return err
				}
				value, _ = json.Marshal(previous)
			}
			dst[key] = value
		}
		return nil
	}
	if err := merge(base, update); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(base)
	var result audit.Case
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return nil, fmt.Errorf("漏洞增量字段无效：%w", err)
	}
	return &result, nil
}
