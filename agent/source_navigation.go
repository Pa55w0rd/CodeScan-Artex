package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/audit"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) navigateSource() actool.CoreTool {
	return t.readExpTool("navigate_source", "有界只读源码导航。先Glob确定paths（最多32个，任务source内相对路径）。Go使用AST查声明、调用位置、函数边界；其他语言仅返回明确标记的文本候选，边界/调用图未知。结果带文件SHA256和稳定ID，不产生覆盖，不证明可达或无调用者。", obj(map[string]any{
		"paths": stringsSchema(), "operation": str("symbols / references / callees / boundary"), "query": str("符号名；callees为完整函数名"), "line": map[string]any{"type": "integer"}, "offset": map[string]any{"type": "integer"}, "limit": map[string]any{"type": "integer"},
	}, "paths", "operation"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.auditRoot() == "" {
			return actool.Errorf("需要任务及源码上下文"), nil
		}
		var req audit.NavigationRequest
		if err := json.Unmarshal(in, &req); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, err := audit.NavigateSource(ctx, t.auditRoot(), req)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(out)
	})
}
