package server

import (
	"context"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type emptyPlannerProvider struct{ calls atomic.Int32 }

func (p *emptyPlannerProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("No tool calls needed. 已派发。")}}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 4}, nil
}
func (p *emptyPlannerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) { panic("fixture must use Complete") }
}

func TestPlannerNoProgressStopsMisleadingRunningState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("no-action planner fixture", "audit entries", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if _, err := task.Store.AddGoal(map[string]any{"text": "still open"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	provider := &emptyPlannerProvider{}
	planner := agent.NewPlanner(provider, "fixture", m.dir, nil, 200000, 6)
	planner.SetNonStreaming(func() bool { return true })
	e := NewEngine(m)
	e.debounce = time.Millisecond
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, new(agent.Worker) })
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); e.plannerLoop(ctx, task) }()
	task.Notify()
	for task.lifecycleSnapshot().Status != "failed" && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if task.lifecycleSnapshot().Status != "failed" {
		t.Fatal("empty planning stayed running", task.lifecycleSnapshot())
	}
	cancel()
	<-done
	if provider.calls.Load() != 2 {
		t.Fatal("correction did not stop after one retry", provider.calls.Load())
	}
	var state string
	if err := m.pg.QueryRow(`SELECT status FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&state); err != nil || state != "failed" {
		t.Fatal("failure state not persisted", state, err)
	}
	if open, err := task.Store.HasOpenGoal(); err != nil || !open {
		t.Fatal("empty planning completed or removed goals", open, err)
	}
	if active, err := task.Store.HasActiveIntent(); err != nil || active {
		t.Fatal("empty planning manufactured work", active, err)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='result' AND is_error AND metadata->'planner_validation'->>'code'='planner_no_progress'`, task.Store.ID()).Scan(&count); err != nil || count != 1 {
		t.Fatal("failed result not visible", count, err)
	}
}
