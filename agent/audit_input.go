package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/audit"
	actool "github.com/Autumn-27/norma/tool"
)

const invalidAuditJSONKey = "__artex_invalid_audit_json"
const maxModelInput = 4 << 20

func saveThreatModelSchema() map[string]any {
	return obj(map[string]any{
		"expected_revision": intp("先用 get_audit_context 读取 revision；首次为 0，不可猜测或固定为 0"),
		"model":             threatModelSchema(),
		"model_path":        str("推荐：当前任务目录内的模型 JSON 文件，相对路径如 audit/threat-model.json，也支持任务内绝对路径。用 Write/Edit 分段构建，避免单次大段工具参数截断；不要写入 source 目录。与 model 二选一"),
	}, "expected_revision")
}

// The SDK normally validates first and replaces malformed streamed JSON with
// {}. This narrow boundary reports the original failure without allowing any
// malformed arguments to reach the write handler. Required revision/CAS remain.
type auditInputBoundary struct{ actool.CoreTool }

func (t *auditInputBoundary) AcceptsRawInput() bool { return true }

func (t *auditInputBoundary) recoveryHint() string {
	switch t.Name() {
	case "Write":
		return "请提供 file_path 和完整 content；若输入过长，请先创建合法 JSON 再分批 Edit。"
	case "Edit":
		return "请提供 file_path、唯一的 old_string 和不同的 new_string，修改前先读取当前文件。"
	case "MultiEdit":
		return "请提供 file_path 和 edits；每一步的 old_string 必须匹配前一步修改后的内容。"
	case "report_finding":
		return "请按工具定义提供完整漏洞字段，先读取实际材料；不要用空对象重试。"
	case "save_code_map":
		return "先get_code_map读取真实revision与源码摘要，再用map_patch小批提交；完整文件用map_path，替换已有地图提供replace_reason。"
	case "save_audit_coverage":
		return "先get_audit_coverage读取实际revision与源码摘要，优先用ledger_patch小批合并，或用ledger_patch_path提交任务目录内增量JSON；不要重写全仓、重复发送空对象。"
	case "save_finding_audit":
		return "先get_audit_context(finding_id=真实漏洞编号)读取实际revision，以顶层finding_id、expected_revision和case_patch提交局部修改；完整文档可用audit_case_path。不要把分页投影当完整材料。"
	default:
		return "先get_audit_context读取revision，再用Write/Edit维护完整模型JSON，以expected_revision和model_path提交；例如{\"expected_revision\":0,\"model_path\":\"audit/threat-model.json\"}中的0必须换成实际版本，不要重复发送空对象。"
	}
}

func (t *auditInputBoundary) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(in, &fields) == nil {
		if detail, ok := fields[invalidAuditJSONKey]; ok {
			return actool.Errorf(fmt.Sprintf("工具参数未形成完整 JSON，未执行保存。诊断：%s。%s", string(detail), t.recoveryHint())), nil
		}
		if t.Name() == "Write" || t.Name() == "Edit" || t.Name() == "MultiEdit" || t.Name() == "report_finding" {
			in = injectDefaults(in, t.InputSchema())
			_ = json.Unmarshal(in, &fields)
		}
		if len(fields) == 0 {
			return actool.Errorf(fmt.Sprintf("工具 %s 收到空参数 {}，未执行。请检查模型输出及网关传输。%s", t.Name(), t.recoveryHint())), nil
		}
	}
	// Norma's validator accepts JSON-decoded []any for required/enum, whereas
	// code-built schemas use []string. Normalize both representations first.
	schemaBytes, err := json.Marshal(t.InputSchema())
	if err != nil {
		return actool.Errorf("工具契约无法读取，未执行保存"), nil
	}
	var schema map[string]any
	if err = json.Unmarshal(schemaBytes, &schema); err != nil {
		return actool.Errorf("工具契约无法解析，未执行保存"), nil
	}
	if err := actool.ValidateInput(schema, in); err != nil {
		return actool.Errorf(fmt.Sprintf("工具参数校验失败，未执行保存：%v。%s", err, t.recoveryHint())), nil
	}
	return t.CoreTool.Call(ctx, in, tc)
}

func (t *ToolSet) readModelFile(path string) ([]byte, error) {
	if t.auditRoot() == "" {
		return nil, fmt.Errorf("模型文件需要当前任务工作目录")
	}
	base := filepath.Dir(t.auditRoot())
	path = strings.TrimSpace(path)
	if filepath.IsAbs(path) {
		var err error
		path, err = filepath.Rel(base, path)
		if err != nil {
			return nil, fmt.Errorf("模型文件必须位于当前任务目录")
		}
	}
	if !filepath.IsLocal(path) {
		return nil, fmt.Errorf("model_path 不可越过当前任务目录")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, fmt.Errorf("任务目录不可读取：%w", err)
	}
	defer root.Close()
	meta, err := root.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("模型文件不可读取：%w", err)
	}
	if !meta.Mode().IsRegular() {
		return nil, fmt.Errorf("模型文件必须是普通 JSON 文件")
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, fmt.Errorf("模型文件不可读取：%w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("模型文件必须是普通 JSON 文件")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxModelInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxModelInput {
		return nil, fmt.Errorf("模型文件超过 4 MiB 上限")
	}
	if err := jsonSyntaxError(b); err != nil {
		return nil, fmt.Errorf("JSON 文件无效，%s；修正后重试，已保存材料未被覆盖", err)
	}
	return b, nil
}

// jsonSyntaxError reports a location without including potentially sensitive file content.
func jsonSyntaxError(b []byte) error {
	var value json.RawMessage
	err := json.Unmarshal(b, &value)
	if err == nil {
		return nil
	}
	var syntax *json.SyntaxError
	if !errors.As(err, &syntax) {
		return err
	}
	offset := min(max(int(syntax.Offset)-1, 0), len(b))
	before := b[:offset]
	line := bytes.Count(before, []byte("\n")) + 1
	lastNewline := bytes.LastIndexByte(before, '\n')
	column := utf8.RuneCount(before[lastNewline+1:]) + 1
	return fmt.Errorf("第 %d 行，第 %d 列：%s", line, column, syntax.Error())
}

func decodeThreatModel(b []byte) (audit.ThreatModel, error) {
	var m audit.ThreatModel
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(b, &shape); err != nil {
		return m, fmt.Errorf("模型必须是 JSON 对象：%w", err)
	}
	if len(shape) == 0 {
		return m, fmt.Errorf("模型内容为空；不能用空对象替代已读取的模型")
	}
	if wrapped, ok := shape["model"]; ok {
		if _, hasSchema := shape["schema_version"]; !hasSchema {
			b = wrapped
		}
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("模型字段类型不正确：%w", err)
	}
	return m, nil
}
