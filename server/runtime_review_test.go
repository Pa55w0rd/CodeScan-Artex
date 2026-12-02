package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type unavailablePlannerProvider struct{ calls atomic.Int32 }

func (p *unavailablePlannerProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 503: backend_unavailable")
}
func (p *unavailablePlannerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("use complete")
}

func TestPlannerRuntimeStopsAfterThreePersistedModelFailures(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("persistent model failures", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if _, err = task.Store.AddGoal(map[string]any{"text": "open"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	provider := &unavailablePlannerProvider{}
	planner := agent.NewPlanner(provider, "fixture", m.dir, nil, 200000, 0)
	planner.SetNonStreaming(func() bool { return true })
	e := NewEngine(m)
	e.debounce = time.Millisecond
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, new(agent.Worker) })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); e.plannerLoop(ctx, task) }()
	for task.lifecycleSnapshot().Status != "failed" && ctx.Err() == nil {
		task.Notify()
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if task.lifecycleSnapshot().Status != "failed" || provider.calls.Load() != 3 {
		t.Fatal("model failure spun indefinitely", task.lifecycleSnapshot(), provider.calls.Load())
	}
	streak, err := task.Store.PlannerModelErrorStreak(t.Context())
	if err != nil || streak != 3 {
		t.Fatal("failure streak not persisted", streak, err)
	}
	var count int
	if err = m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND metadata->'runtime_failure'->>'code'='planner_model_unavailable'`, task.Store.ID()).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing failure diagnostic", count, err)
	}
	if _, err = task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", IsError: false, Summary: "recovered"}); err != nil {
		t.Fatal(err)
	}
	if count, err = task.Store.PlannerModelErrorStreak(t.Context()); err != nil || count != 0 {
		t.Fatal("success did not reset persistent streak", count, err)
	}
}

type interruptedWorkerProvider struct {
	started chan struct{}
	once    atomic.Bool
}

func (p *interruptedWorkerProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if !p.once.Swap(true) {
		close(p.started)
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}
func (p *interruptedWorkerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("use complete")
}

func TestPlannerRuntimeShutdownRequeuesInterruptedIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("shutdown recovery", "audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	id, err := task.Store.AddIntent(map[string]any{"summary": "read one entry"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	provider := &interruptedWorkerProvider{started: make(chan struct{})}
	worker := agent.NewWorker(provider, "fixture", m.dir, nil, 200000, 4)
	worker.SetNonStreaming(func() bool { return true })
	e := NewEngine(m)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(agent.AbortShutdown)
	done := make(chan struct{})
	go func() { defer close(done); e.runWorkerStep(ctx, task, "work#fixture", worker) }()
	select {
	case <-provider.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never began")
	}
	cancel(agent.AbortShutdown)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop")
	}
	n, err := task.Store.GetNode(id)
	if err != nil || n.State != "open" {
		t.Fatal("shutdown marked recoverable intent blocked", n, err)
	}
	var raw json.RawMessage
	if err = m.pg.QueryRow(`SELECT metadata FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind='result' ORDER BY id DESC LIMIT 1`, task.Store.ID(), id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("shutdown lost activity")
	}
}
