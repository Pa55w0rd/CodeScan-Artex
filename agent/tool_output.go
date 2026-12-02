package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const defaultToolOutputBytes = 30000

// boundedToolResult runs before Norma's global output cap. Large structured
// reads return a valid JSON receipt and a complete file; text previews are cut
// only on UTF-8 boundaries. Tools that already captured output keep their file.
func boundedToolResult(name string, result actool.Result, tc *actool.ToolContext) actool.Result {
	limit := defaultToolOutputBytes
	if tc != nil && tc.MaxOutputChars > 0 {
		limit = tc.MaxOutputChars
	}
	for i, block := range result.Content {
		if block.Type != llm.BlockText {
			continue
		}
		text := block.Text
		if !utf8.ValidString(text) {
			replacement := "\uFFFD"
			if strings.Contains(text, "<persisted-output>") {
				replacement = ""
			}
			text = strings.ToValidUTF8(text, replacement)
		}
		if len(text) <= limit || strings.Contains(text, "<persisted-output>") || strings.Contains(text, "characters truncated]") {
			result.Content[i].Text = text
			continue
		}
		if structuredReadTool(name) && json.Valid([]byte(text)) {
			bounded, err := spillStructuredResult(text, tc, limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("读取结果超过输出限制且无法保存完整结果：%v；请缩小 limit 或指定 section", err))
			}
			result.Content[i].Text = bounded
			continue
		}
		cut := limit
		for cut > 0 && cut < len(text) && !utf8.RuneStart(text[cut]) {
			cut--
		}
		captureContext := actool.ToolContext{}
		if tc != nil {
			captureContext = *tc
		}
		captureContext.MaxOutputChars = max(cut, 1)
		result.Content[i].Text = strings.ToValidUTF8(actool.Capture(&captureContext, text), "")
	}
	return result
}

func structuredReadTool(name string) bool {
	switch name {
	case "get_audit_context", "get_code_map", "get_audit_coverage", "get_audit_gate":
		return true
	default:
		return false
	}
}

func spillStructuredResult(text string, tc *actool.ToolContext, limit int) (string, error) {
	if tc == nil || tc.OutputDir == "" {
		return "", fmt.Errorf("当前会话没有输出目录")
	}
	if err := os.MkdirAll(tc.OutputDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(tc.OutputDir, "output-json-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err = f.WriteString(text); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err = f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	ref := path
	if tc.WorkingDir != "" {
		if rel, err := filepath.Rel(tc.WorkingDir, path); err == nil && filepath.IsLocal(rel) {
			ref = filepath.ToSlash(rel)
		}
	}
	var original map[string]json.RawMessage
	_ = json.Unmarshal([]byte(text), &original)
	receipt := map[string]any{
		"partial": true, "view": "spilled_json", "full_output_path": ref, "output_bytes": len(text),
		"hint": "完整 JSON 保存在当前会话目录；可读取该文件，或指定 section 并减小 limit 后重新查询。模型缺口可用 section=gaps 分页。",
	}
	for _, key := range []string{"revision", "modeling_gap_count", "modeling_gaps_next_offset"} {
		if value, ok := original[key]; ok && len(value) < 128 {
			receipt[key] = value
		}
	}
	b, err := json.Marshal(receipt)
	if err != nil {
		os.Remove(path)
		return "", err
	}
	if len(b) > limit {
		delete(receipt, "hint")
		delete(receipt, "modeling_gap_count")
		delete(receipt, "modeling_gaps_next_offset")
		b, err = json.Marshal(receipt)
	}
	if err != nil || len(b) > limit {
		os.Remove(path)
		return "", fmt.Errorf("输出限制过小，无法返回完整结果的文件位置")
	}
	return string(b), nil
}
