package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestTaskBudgetTerminalIsNotPlannerModelFailure(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("累计预算终态", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 1, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReserveTaskCall(t.Context(), task.ID, 1); err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(task.ExplorationID)
	if _, err = s.AddGoal(map[string]any{"text": "审计入口"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent { t.Fatal("预算耗尽仍请求模型"); return nil }}
	recorder := llmrec.Wrap(provider, d, "fixture", "fixture", "", "", func() bool { return false })
	planner := NewPlanner(recorder, "fixture", t.TempDir(), nil, 200000, 4)
	ctx := llmrec.WithTaskID(t.Context(), fmt.Sprint(task.ID))
	var result db.Activity
	_, _, err = planner.Plan(ctx, task.ID, nil, s, task.Goal, nil, func(a db.Activity) {
		if a.Kind == "result" {
			result = a
		}
	})
	if !errors.Is(err, db.ErrTaskBudgetExceeded) || errors.Is(err, ErrPlannerModelError) || errors.Is(err, ErrPlannerNoProgress) {
		t.Fatalf("预算被误归类：%v", err)
	}
	if !strings.Contains(result.Detail, "task_budget_exhausted") || strings.Contains(result.Detail, "终态**: `model_error`") {
		t.Fatal(result.Detail)
	}
}

func TestWorkerBatchIsolatesSourceAndRetainsReceipts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("版本化续跑", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "检查入口"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := s.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	root := filepath.Join(workspace, "tasks", fmt.Sprint(task.ID), "source")
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "app.go"), []byte("package demo\nfunc Entry() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var requests []int
	provider := progressTestProvider{respond: func(req llm.CompletionRequest) []llm.StreamEvent {
		requests = append(requests, len(req.Messages))
		return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "已保存本次检查记录"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	}}
	worker := NewWorker(provider, "fixture", workspace, transcript.NewStore(t.TempDir()), 200000, 4)
	for i := 0; i < 3; i++ {
		if i == 2 {
			if err = os.WriteFile(filepath.Join(root, "app.go"), []byte("package demo\nfunc NewEntry() {}\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		reason, _, err := worker.Execute(t.Context(), "worker", task.ID, nil, s, intent, nil, func(a db.Activity) {
			a.NodeID = &id
			if _, e := s.AppendActivity(a); e != nil {
				t.Error(e)
			}
		}, nil, nil)
		if err != nil || reason != harness.ReasonCompleted {
			t.Fatal(reason, err)
		}
	}
	rows, err := d.AuditBatches(t.Context(), task.ID, 10, 0)
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	if rows[0].BindingHash == rows[1].BindingHash || rows[1].BindingHash != rows[2].BindingHash || rows[1].Attempt != 2 {
		t.Fatal("绑定和尝试次数不正确", rows)
	}
	if len(requests) != 3 || requests[1] <= requests[0] || requests[2] != requests[0] {
		t.Fatal("源码变化后混用了旧上下文", requests)
	}
	var writes map[string]any
	if json.Unmarshal(rows[0].Writes, &writes) != nil || rows[0].State != "finished" {
		t.Fatal(rows[0])
	}
	rs, err := d.AuditHistory(t.Context(), task.ID, 0)
	if err != nil || len(rs) != 0 {
		t.Fatal("正常结束错误推进了语义覆盖", rs, err)
	}
}
