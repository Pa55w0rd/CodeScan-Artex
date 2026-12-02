package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type foundationTestProvider struct {
	calls      int
	beforeSave int
	tool       string
	input      json.RawMessage
	first      llm.CompletionRequest
}

func (p *foundationTestProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		p.first = req
	}
	if p.calls <= p.beforeSave {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("read-%d", p.calls), Name: "LS", Input: json.RawMessage(`{"path":"source"}`)}}}, "tool_use", llm.Usage{}, nil
	}
	if p.calls == p.beforeSave+1 && p.tool != "" {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "foundation-save", Name: p.tool, Input: p.input}}}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("本轮结束")}}, "end_turn", llm.Usage{}, nil
}
func (p *foundationTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, fmt.Errorf("非流式测试")) }
}

func TestCodeAnalystPersistsIncrementWithoutDispatchingOrCompletingAudit(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("代码理解测试", "核对入口和权限", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "a.py"), []byte("def handle(): pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	status, err := d.EnsureCodeUnderstanding(t.Context(), task.ID, root)
	if err != nil || !status.Required {
		t.Fatal(status, err)
	}
	patch := map[string]any{"schema_version": audit.CodeMapVersion, "source_revision": "fixture", "source_manifest_sha256": manifest.SHA256, "purpose": "样例", "analysis_capabilities": "静态文本候选", "modules": []any{map[string]any{"id": "app", "name": "应用", "responsibility": "处理输入", "paths": []string{"a.py"}, "evidence_ids": []string{"e"}}}, "evidence": []any{map[string]any{"id": "e", "path": "a.py", "start_line": 1, "end_line": 1, "snippet": "def handle(): pass"}}}
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "map_patch": patch})
	provider := &foundationTestProvider{tool: "save_code_map", input: input, beforeSave: 25}
	runner := NewPlanner(provider, "fixture", workspace, nil, 200000, 0)
	runner.SetRole("codeanalyst")
	runner.SetNonStreaming(func() bool { return true })
	var activities []db.Activity
	met, _, err := runner.Plan(t.Context(), task.ID, nil, d.Exploration(task.ExplorationID), task.Goal, nil, func(r db.Activity) { activities = append(activities, r) })
	if err != nil || met {
		t.Fatal(met, err)
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || len(rs) != 1 || rs[0].Kind != "code_map" || rs[0].Actor != "codeanalyst" {
		t.Fatal(rs, err)
	}
	for _, tool := range provider.first.Tools {
		if one := tool.Name; one == "add_intent" || one == "prove_goal" || one == "report_finding" || one == "save_audit_coverage" || one == "save_threat_model" {
			t.Fatal("代码理解越权工具", one)
		}
	}
	if !strings.Contains(strings.Join(provider.first.System, "\n"), "CodeAnalyst") {
		t.Fatal("未使用专职提示词")
	}
	if provider.calls < 27 {
		t.Fatal("显式0轮数限制被偷偷限制为24", provider.calls)
	}
	for _, r := range activities {
		if r.Kind == "result" {
			var meta struct {
				Checkpoint runCheckpoint `json:"run_checkpoint"`
			}
			_ = json.Unmarshal(r.Metadata, &meta)
			if meta.Checkpoint.Reason == "max_turns" {
				t.Fatal("0轮数配置未生效", string(r.Metadata))
			}
		}
		if r.Worker != "codeanalyst" {
			t.Fatal("请求归属混入planner", r.Worker)
		}
	}
	if status, err = d.CodeUnderstandingStatus(t.Context(), task.ID, root); err != nil || status.State != "draft" {
		t.Fatal("未完成地图错误放行", status, err)
	}
}

func TestThreatModelerUsesOwnIdentityAndBindsSharedMap(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("独立建模角色", "建立威胁模型", db.TaskCreateOptions{TaskMode: audit.ModeFullAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.CopyFS(root, os.DirFS("../examples/audit-demo/source")); err != nil {
		t.Fatal(err)
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	m := &audit.CodeMap{SchemaVersion: audit.CodeMapVersion, Revision: "fixture", ManifestHash: manifest.SHA256, Purpose: "草稿代码事实", Capabilities: "静态读取"}
	r, err := d.SaveAuditRecord(t.Context(), task.ID, 0, "code_map", 0, m, "codeanalyst")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	model.CodeMapHash = r.ContentHash
	input, _ := json.Marshal(map[string]any{"expected_revision": r.Revision, "model": model})
	provider := &foundationTestProvider{tool: "save_threat_model", input: input}
	runner := NewPlanner(provider, "fixture", workspace, nil, 200000, 4)
	runner.SetRole("threatmodeler")
	runner.SetNonStreaming(func() bool { return true })
	met, _, err := runner.Plan(t.Context(), task.ID, nil, d.Exploration(task.ExplorationID), task.Goal, nil, nil)
	if err != nil || met {
		t.Fatal(met, err)
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := audit.Summarize(rs)
	if s.Model == nil || s.Model.Actor != "threatmodeler" {
		t.Fatal("建模归属不独立", s)
	}
	var saved audit.ThreatModel
	if err = json.Unmarshal(s.Model.Document, &saved); err != nil || saved.CodeMapHash != r.ContentHash {
		t.Fatal("地图绑定丢失", saved, err)
	}
	for _, tool := range provider.first.Tools {
		if tool.Name == "add_intent" || tool.Name == "report_finding" || tool.Name == "save_code_map" || tool.Name == "save_audit_coverage" {
			t.Fatal("建模角色越权", tool.Name)
		}
	}
}

func TestFoundationRejectsTextOnlyClaimEvenWithQueuedAudit(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("前置无进展", "核对代码", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if _, err = store.AddIntent(map[string]any{"summary": "旧的排队审计"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	guard := &plannerProgressGuard{store: store, foundation: "codeanalyst"}
	if err = guard.validate(t.Context()); err == nil {
		t.Fatal("排队审计掩盖前置空转")
	}
	stop, correction, _ := guard.Stop(t.Context(), nil)
	if stop || len(correction) == 0 || strings.Contains(correction[0], "真实调用 add_intent") {
		t.Fatal(stop, correction)
	}
	stop, _, _ = guard.Stop(t.Context(), nil)
	if !stop {
		t.Fatal("重复空转未停止")
	}
}

func TestFoundationBudgetCheckpointRemainsResumable(t *testing.T) {
	guard := &plannerProgressGuard{foundation: "codeanalyst"}
	for _, reason := range []string{"timeout", "max_turns"} {
		raw, _ := json.Marshal(map[string]any{"run_checkpoint": runCheckpoint{Version: 1, Reason: reason}})
		result, err := guard.result(t.Context(), db.Activity{Kind: "result", Metadata: raw})
		if err != nil || result.IsError {
			t.Fatal("预算耗尽被标为文本空转失败", reason, result, err)
		}
	}
}

func TestFoundationUnavailableRunnerReturnsErrorWithoutStarting(t *testing.T) {
	runner := new(Planner)
	runner.SetRole("codeanalyst")
	if met, _, err := runner.Plan(t.Context(), 1, nil, nil, "目标", nil, nil); err == nil || met {
		t.Fatal(met, err)
	}
}

func TestCodeAnalystRecoversFailedSubmissionWithoutLosingDraft(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("草稿恢复", "恢复上次提交", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit, SourcePath: "source"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	workspace := t.TempDir()
	taskDir := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID))
	root := filepath.Join(taskDir, "source")
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "app.py"), []byte("def handle(): pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := audit.SnapshotSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	patch := map[string]any{"schema_version": audit.CodeMapVersion, "source_revision": "fixture", "source_manifest_sha256": manifest.SHA256, "purpose": "已读取的事实", "analysis_capabilities": "静态读取", "modules": []any{map[string]any{"id": "app", "name": "应用", "responsibility": "处理输入", "path_prefixes": []string{"missing/"}, "paths": []string{"app.py"}, "evidence_ids": []string{"e"}}}, "evidence": []any{map[string]any{"id": "e", "path": "app.py", "start_line": 1, "end_line": 1, "snippet": "def handle(): pass"}}}
	args, _ := json.Marshal(map[string]any{"expected_revision": 0, "map_patch": patch})
	store := d.Exploration(task.ExplorationID)
	if _, err = store.AppendActivity(db.Activity{Worker: "codeanalyst", Kind: "tool_use", Tool: "save_code_map", ToolUseID: "failed-save", Detail: string(args)}); err != nil {
		t.Fatal(err)
	}
	if _, err = store.AppendActivity(db.Activity{Worker: "codeanalyst", Kind: "tool_result", Tool: "save_code_map", ToolUseID: "failed-save", IsError: true, Detail: "模块前缀没有匹配当前源码文件：missing/"}); err != nil {
		t.Fatal(err)
	}
	// A later truncated/interrupted call must not hide the last complete draft.
	if _, err = store.AppendActivity(db.Activity{Worker: "codeanalyst", Kind: "tool_use", Tool: "save_code_map", ToolUseID: "truncated-save", Detail: `{"__artex_invalid_audit_json":{"bytes":36}}`}); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(store, "codeanalyst")
	tools.SetTaskID(task.ID)
	tools.SetAuditWorkspace(workspace)
	resume := tools.failedCodeMapResume(t.Context(), taskDir)
	if !strings.Contains(resume, "map_patch_path") {
		t.Fatal(resume)
	}
	files, err := filepath.Glob(filepath.Join(taskDir, "audit", "resume-code-map-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	input, _ := json.Marshal(map[string]any{"expected_revision": 0, "map_patch_path": files[0]})
	result, err := tools.saveCodeMap().Call(t.Context(), input, &actool.ToolContext{WorkingDir: taskDir})
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	records, err := store.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || len(records) != 1 || records[0].Kind != "code_map" {
		t.Fatal(records, err)
	}
	status, err := store.CodeUnderstandingStatus(t.Context(), task.ID, root)
	if err != nil || status.State != "draft" || !strings.Contains(strings.Join(status.Gaps, "|"), "missing/") {
		t.Fatal("错误目录被放行或正确草稿丢失", status, err)
	}
	if text := tools.failedCodeMapResume(t.Context(), taskDir); text != "" {
		t.Fatal("已保存的提交不应再次恢复", text)
	}
}

func TestFoundationPromptUpgradePreservesUserEdits(t *testing.T) {
	old := strings.Replace(codeAnalystPrompt, codeAnalystBatchPrompt, codeAnalystBatchPromptV1, 1)
	if next, ok := FoundationPromptUpgrade("codeanalyst", old); !ok || next != codeAnalystPrompt {
		t.Fatal("未升级旧系统默认")
	}
	if _, ok := FoundationPromptUpgrade("codeanalyst", old+"用户补充"); ok {
		t.Fatal("覆盖用户编辑")
	}
}
