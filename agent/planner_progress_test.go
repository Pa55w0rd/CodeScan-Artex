package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func plannerText(text string) []llm.StreamEvent {
	return []llm.StreamEvent{{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}},
		{Type: llm.SETextDelta, Text: text}, {Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 6}}}
}

func TestPlannerNoProgressCorrectsAndRequiresRealIntent(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		for _, initial := range []string{"No tool results provided.", "No response requested", "No tool calls needed. 已派出一条入口审计意图。"} {
			t.Run(fmt.Sprint(nonStreaming, "/", initial), func(t *testing.T) {
				d := testDB(t)
				defer d.Close()
				task, err := d.CreateTaskWithOptions("planner correction", "只审计插件入口", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
				if err != nil {
					t.Fatal(err)
				}
				defer d.DeleteTask(task.ID)
				store := d.Exploration(task.ExplorationID)
				if _, err := store.AddGoal(map[string]any{"text": "真实入口清单"}, "fixture"); err != nil {
					t.Fatal(err)
				}
				calls := 0
				provider := progressTestProvider{respond: func(req llm.CompletionRequest) []llm.StreamEvent {
					calls++
					if calls == 1 {
						if len(req.Tools) != 1 || req.Tools[0].Name != "add_intent" {
							t.Error("bootstrap did not isolate dispatch tool")
						}
						if !strings.Contains(req.Messages[len(req.Messages)-1].Text(), "现在执行首次派发") {
							t.Error("bootstrap instruction missing")
						}
						return plannerText(initial)
					}
					if calls == 2 {
						if !strings.Contains(req.Messages[len(req.Messages)-1].Text(), "立即纠偏一次") {
							t.Error("missing host correction")
						}
						for _, tool := range req.Tools {
							if tool.Name == "save_finding_audit" || tool.Name == "report_finding" {
								t.Error("unrelated audit schema remains in correction")
							}
						}
						return progressCall("real-intent", "add_intent", `{"summary":"仅梳理插件入口及权限依据，保存首批源码事实","priority":5}`)
					}
					return plannerText("已提交实际意图，等待执行。")
				}}
				planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 200000, 6)
				planner.SetNonStreaming(func() bool { return nonStreaming })
				var results []db.Activity
				met, _, err := planner.Plan(t.Context(), task.ID, nil, store, task.Goal, nil, func(a db.Activity) {
					if a.Kind == "result" {
						results = append(results, a)
					}
				})
				state, stateErr := store.PlannerProgress(t.Context())
				if err != nil || met || stateErr != nil || state.ActiveIntents != 1 || calls != 3 {
					t.Fatalf("met=%v err=%v state=%+v stateErr=%v calls=%d", met, err, state, stateErr, calls)
				}
				if len(results) != 1 || results[0].IsError {
					t.Fatalf("misleading intermediate terminal: %+v", results)
				}
				if results[0].InputTokens == nil || *results[0].InputTokens != 30 || results[0].OutputTokens == nil || *results[0].OutputTokens != 14 {
					t.Fatalf("usage duplicated or lost: %+v", results[0])
				}
			})
		}
	}
}

func TestPlannerNoProgressRejectsEmptyAndReadOnlyClaims(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprint("read_only=", readOnly), func(t *testing.T) {
			d := testDB(t)
			defer d.Close()
			task, err := d.CreateTaskWithOptions("planner no action", "entry audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			store := d.Exploration(task.ExplorationID)
			if _, err := store.AddGoal(map[string]any{"text": "not completed"}, "fixture"); err != nil {
				t.Fatal(err)
			}
			calls := 0
			provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
				calls++
				if readOnly && calls == 2 {
					return progressCall("read-overview", "graph_overview", `{}`)
				}
				return plannerText("已派出一条，无需工具调用。")
			}}
			planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 200000, 6)
			var result db.Activity
			met, _, err := planner.Plan(t.Context(), task.ID, nil, store, task.Goal, nil, func(a db.Activity) {
				if a.Kind == "result" {
					result = a
				}
			})
			wantCalls := 2
			if readOnly {
				wantCalls = 3
			}
			if met || !errors.Is(err, ErrPlannerNoProgress) || calls != wantCalls || !result.IsError || !strings.Contains(result.Summary, "规划未推进") {
				t.Fatalf("met=%v err=%v calls=%d result=%+v", met, err, calls, result)
			}
			if active, err := store.HasActiveIntent(); err != nil || active {
				t.Fatal("fabricated an intent", active, err)
			}
			var meta map[string]any
			if json.Unmarshal(result.Metadata, &meta) != nil || meta["planner_validation"] == nil {
				t.Fatal("missing validation metadata", string(result.Metadata))
			}
		})
	}
}

func TestPlannerNoProgressAllowsWaitingOnActiveWorker(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("legitimate wait", "entry audit", db.TaskCreateOptions{TaskMode: audit.ModeCodeAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddGoal(map[string]any{"text": "open goal"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "already queued"}, 1, nil, "fixture"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
		calls++
		return plannerText("已有意图推进，等待结果。")
	}}
	planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 200000, 6)
	met, _, err := planner.Plan(t.Context(), task.ID, nil, store, task.Goal, nil, nil)
	if err != nil || met || calls != 1 {
		t.Fatalf("legitimate wait blocked: met=%v err=%v calls=%d", met, err, calls)
	}
}

func TestPlannerNoProgressDoesNotUseOtherTaskWrites(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	first, err := d.CreateTask("first planner", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(first.ID)
	second, err := d.CreateTask("second planner", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(second.ID)
	store := d.Exploration(first.ExplorationID)
	if _, err := store.AddGoal(map[string]any{"text": "open"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	before, err := store.PlannerProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	guard := &plannerProgressGuard{store: store, before: before}
	if _, err := d.Exploration(second.ExplorationID).AddIntent(map[string]any{"summary": "belongs to second"}, 1, nil, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := guard.validate(t.Context()); !errors.Is(err, ErrPlannerNoProgress) {
		t.Fatal("other task satisfied guard", err)
	}
	id, err := store.AddIntent(map[string]any{"summary": "belongs to first"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetNodeState(id, "done"); err != nil {
		t.Fatal(err)
	}
	if err := guard.validate(t.Context()); err != nil {
		t.Fatal("fast-completing worker incorrectly treated as no dispatch", err)
	}
}
