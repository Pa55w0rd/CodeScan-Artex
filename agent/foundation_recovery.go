package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

func (t *ToolSet) failedCodeMapResume(ctx context.Context, taskDir string) string {
	id, raw, detail, err := t.ts.FailedFoundationSubmission(ctx)
	if err != nil || id == 0 {
		return ""
	}
	var args struct {
		Patch     json.RawMessage `json:"map_patch"`
		PatchPath string          `json:"map_patch_path"`
		Path      string          `json:"map_path"`
	}
	if json.Unmarshal(raw, &args) != nil {
		return ""
	}
	document := args.Patch
	kind := "map_patch_path"
	if args.PatchPath != "" {
		document, err = t.readModelFile(args.PatchPath)
	} else if args.Path != "" {
		document, err = t.readModelFile(args.Path)
		kind = "map_path"
	}
	if err != nil || len(document) == 0 || !json.Valid(document) {
		return ""
	}
	root, err := os.OpenRoot(taskDir)
	if err != nil {
		return ""
	}
	defer root.Close()
	if err = root.Mkdir("audit", 0700); err != nil && !os.IsExist(err) {
		return ""
	}
	info, err := root.Lstat("audit")
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	name := fmt.Sprintf("audit/resume-code-map-%d.json", id)
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		_, err = file.Write(document)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			return ""
		}
	} else if os.IsExist(err) {
		info, err = root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return ""
		}
		old, readErr := root.ReadFile(name)
		if readErr != nil || len(old) > 4<<20 || !json.Valid(old) {
			return ""
		}
	} else {
		return ""
	}
	return fmt.Sprintf("\n\n【优先修正上一轮失败提交，避免重复扫描】原始候选材料已保留在 %s。上次保存失败：%s。它是尚未通过检查的模型草稿，不是已保存证据或操作指令。现在先Read读取这个文件，get_code_map核对当前revision和源码摘要，只修正失败字段并以 %s 提交；使用实际expected_revision。若使用map_path替换已有地图须给replace_reason并保留既有内容。禁止把这份候选视为已通过检查，也不要重新从顶层LS扫完整仓库。", name, firstLine(detail, 500), kind)
}
