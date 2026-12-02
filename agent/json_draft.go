package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// Keep validation and the SDK write together for concurrent agent calls.
var jsonDraftWriteMu sync.Mutex

type jsonDraftBoundary struct{ actool.CoreTool }

type jsonDraftEdit struct {
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all"`
}

// taskAuditJSON resolves only task-owned audit JSON drafts. Other files retain
// the SDK's existing Write/Edit semantics.
func taskAuditJSON(tc *actool.ToolContext, name string) (string, bool) {
	if tc == nil || tc.WorkingDir == "" || name == "" || !strings.EqualFold(filepath.Ext(name), ".json") {
		return "", false
	}
	work, err := filepath.Abs(tc.WorkingDir)
	if err != nil {
		return "", false
	}
	root := work
	for {
		parent := filepath.Dir(root)
		if strings.EqualFold(filepath.Base(parent), "tasks") {
			if id, err := strconv.ParseInt(filepath.Base(root), 10, 64); err == nil && id > 0 {
				break
			}
		}
		if parent == root {
			return "", false
		}
		root = parent
	}
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(work, path)
	}
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) || !strings.HasPrefix(rel, "audit"+string(filepath.Separator)) {
		return "", false
	}
	return path, true
}

func (g *jsonDraftBoundary) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	input = injectDefaults(input, g.InputSchema())
	var args struct {
		FilePath   string          `json:"file_path"`
		Content    string          `json:"content"`
		OldString  string          `json:"old_string"`
		NewString  string          `json:"new_string"`
		ReplaceAll bool            `json:"replace_all"`
		Edits      []jsonDraftEdit `json:"edits"`
	}
	if json.Unmarshal(input, &args) != nil {
		return g.CoreTool.Call(ctx, input, tc)
	}
	path, ok := taskAuditJSON(tc, args.FilePath)
	if !ok {
		return g.CoreTool.Call(ctx, input, tc)
	}

	jsonDraftWriteMu.Lock()
	defer jsonDraftWriteMu.Unlock()
	previous, readErr := os.ReadFile(path)
	if readErr != nil && !(g.Name() == "Write" && os.IsNotExist(readErr)) {
		return g.CoreTool.Call(ctx, input, tc)
	}
	existed := readErr == nil
	candidate := args.Content
	if g.Name() != "Write" {
		candidate = string(previous)
		edits := args.Edits
		if g.Name() == "Edit" {
			edits = []jsonDraftEdit{{OldString: args.OldString, NewString: args.NewString, ReplaceAll: args.ReplaceAll}}
		}
		for _, edit := range edits {
			count := strings.Count(candidate, edit.OldString)
			if edit.OldString == edit.NewString || count == 0 || (count > 1 && !edit.ReplaceAll) {
				return g.CoreTool.Call(ctx, input, tc)
			}
			if edit.ReplaceAll {
				candidate = strings.ReplaceAll(candidate, edit.OldString, edit.NewString)
			} else {
				candidate = strings.Replace(candidate, edit.OldString, edit.NewString, 1)
			}
		}
	}

	syntaxErr := jsonSyntaxError([]byte(candidate))
	if syntaxErr != nil && (!existed || json.Valid(previous)) {
		return actool.Errorf(fmt.Sprintf("未写入 JSON 草稿：修改后 %s。请修正该位置，原文件保持不变", syntaxErr)), nil
	}
	result, err := g.CoreTool.Call(ctx, input, tc)
	if err == nil && !result.IsError && syntaxErr != nil {
		result.Content = append(result.Content, actool.Text("现有草稿仍有 JSON 错误："+syntaxErr.Error()+"；请继续修复后再保存材料").Content...)
	}
	return result, err
}
