package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestGoalDecompositionRecoveryPrecedesPlanningAndWorkerDispatch(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var available atomic.Bool
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		calls.Add(1)
		if !available.Load() {
			http.Error(w, "fixture model unavailable", 400)
			return
		}
		var input struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		submitted := false
		for _, message := range input.Messages {
			submitted = submitted || message.Role == "tool"
		}
		message := map[string]any{"role": "assistant", "content": "目标提交完成"}
		stop := "stop"
		if !submitted {
			message = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "fixture-goals", "type": "function", "function": map[string]any{"name": "set_goals", "arguments": `{"goals":[{"text":"完整接口与权限清单"},{"text":"有源码证据的漏洞及覆盖缺口"}]}`}}}}
			stop = "tool_calls"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": stop}}})
	}))
	defer model.Close()
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("decomposition-%d", time.Now().UnixNano()), Format: "openai", BaseURL: model.URL, Model: "fixture", APIKey: "fixture", Retry: db.RetryOverride{Connect: db.RetryRule{Attempts: -1}, Empty: db.RetryRule{Attempts: -1}, Stream: db.RetryRule{Attempts: -1}}})
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("goal recovery fixture", "完整审计并交付接口清单与漏洞证据", db.TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.DeleteTask(task.ID, DeleteTaskOptions{}); m.pg.DeleteProfile(profileID) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := New(ctx, m, t.TempDir(), m.dir, t.TempDir())
	defer s.engine.StopTask(task.ID)
	s.seed(task, "source fixture")
	intent, err := task.Store.AddIntent(map[string]any{"action": "must wait"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	ready, err := s.ensureTaskGoals(ctx, task)
	if err != nil || ready {
		t.Fatal("failed decomposition allowed planning", ready, err)
	}
	status, err := m.pg.GoalDecompositionStatus(ctx, id)
	if err != nil || status.State != "retry_wait" || status.FallbackGoalID == 0 {
		t.Fatal(status, err)
	}
	if got := s.engine.claimNext(task, "fixture"); got != nil {
		t.Fatal("seed worker bypassed decomposition", got.ID)
	}
	count := calls.Load()
	if ready, err = s.ensureTaskGoals(ctx, task); err != nil || ready || calls.Load() != count {
		t.Fatal("backoff was bypassed by a notification", ready, err, calls.Load())
	}
	// Simulate a restart after an interrupted attempt. The durable running receipt
	// is resumed; existing raw/modeling goals are not mistaken for a new result.
	if _, err = m.pg.Exec(`UPDATE tasks SET goal_decomposition=(goal_decomposition-'next_retry_at')||'{"state":"running"}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	available.Store(true)
	if ready, err = s.ensureTaskGoals(ctx, task); err != nil || !ready {
		t.Fatal("recovered model did not redo decomposition", ready, err)
	}
	status, err = m.pg.GoalDecompositionStatus(ctx, id)
	if err != nil || status.State != "completed" || len(status.GoalIDs) != 2 || status.Attempts != 2 {
		t.Fatal(status, err)
	}
	count = calls.Load()
	if ready, err = s.ensureTaskGoals(ctx, task); err != nil || !ready || calls.Load() != count {
		t.Fatal("completed decomposition was rerun", ready, err)
	}
	if got := s.engine.claimNext(task, "fixture"); got == nil || got.ID != intent {
		t.Fatal("recovered decomposition did not release worker", got)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/tasks/"+task.ID+"/goals", nil)
	r.SetPathValue("id", task.ID)
	s.listGoals(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"completed"`) || !strings.Contains(w.Body.String(), "完整接口与权限清单") {
		t.Fatal("persisted status/subgoals not visible", w.Code, w.Body)
	}
}

func TestGoalDecompositionRetryBackoffIsBounded(t *testing.T) {
	for attempt, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 4: 4 * time.Minute, 5: 5 * time.Minute, 100: 5 * time.Minute} {
		if got := goalRetryBackoff(attempt); got != want {
			t.Fatal(attempt, got, want)
		}
	}
}

func TestGoalDecompositionPlannerTimerRetriesWithoutOrdinaryPlanning(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTask("retry timer", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	if _, err = m.pg.EnsureGoalDecomposition(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.debounce = time.Millisecond
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return new(agent.Planner), new(agent.Worker) })
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var attempts int
	e.prepareGoals = func(ctx context.Context, task *Task) (bool, error) {
		attempts++
		if attempts == 2 {
			cancel()
			return false, nil
		}
		status, err := m.pg.BeginGoalDecomposition(ctx, id)
		if err == nil {
			_, err = m.pg.FinishGoalDecomposition(ctx, id, status.Attempts, nil, "fixture", time.Now().Add(10*time.Millisecond))
		}
		return false, err
	}
	task.Notify()
	e.plannerLoop(ctx, task)
	if attempts != 2 {
		t.Fatal("pending decomposition waited for normal 10-minute heartbeat", attempts)
	}
	if _, ran := e.plannerRound.Load(task.ID); ran {
		t.Fatal("ordinary planning ran before decomposition completed")
	}
}
