package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type progressTestProvider struct {
	respond func(llm.CompletionRequest) []llm.StreamEvent
}

func (p progressTestProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.respond(req) {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p progressTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func progressCall(id, name, input string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}},
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: input},
		{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: 2}},
	}
}

func TestWorkerRepeatedToolErrorStopsBeforeFourthModelRequest(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		t.Run(fmt.Sprint("non_streaming=", nonStreaming), func(t *testing.T) {
			requests, executions := 0, 0
			provider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
				requests++
				return progressCall(fmt.Sprint(requests), "save_finding_audit", `{"finding_id":1}`)
			}}
			probe := actool.Build(actool.Spec{Name: "save_finding_audit", Schema: obj(map[string]any{"finding_id": intp("id")}),
				Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
					return permission.Allowed()
				},
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					executions++
					return actool.Errorf("只能访问当前任务的审计材料"), nil
				}})
			progress := newRunProgress(provider, 20*time.Minute, actool.NewTodoStore(), func() WriteCounts { return WriteCounts{Facts: 1} })
			session := agentcore.NewSession(agentcore.Options{Provider: progress, Tools: []actool.CoreTool{probe}, NonStreaming: nonStreaming, PermissionMode: permission.ModeBypass, MaxTurns: 20})
			defer session.Close()
			var result db.Activity
			_, reason, err := captureRunSessionObserved(t.Context(), session, "创建覆盖账本", func(a db.Activity) {
				if a.Kind == "result" {
					result = a
				}
			}, progress)
			var loopErr *toolLoopError
			if !errors.As(err, &loopErr) || reason != reasonRepeatedToolError || requests != 3 || executions != 3 {
				t.Fatalf("reason=%s err=%v requests=%d executions=%d", reason, err, requests, executions)
			}
			if !result.IsError || !strings.Contains(result.Detail, "事实1") || strings.Contains(result.Detail, "已正常返回") {
				t.Fatalf("misleading terminal: %+v", result)
			}
			var meta struct {
				Checkpoint runCheckpoint `json:"run_checkpoint"`
			}
			if json.Unmarshal(result.Metadata, &meta) != nil || meta.Checkpoint.ToolErrors != 3 || meta.Checkpoint.Writes.Facts != 1 {
				t.Fatalf("checkpoint missing: %s", result.Metadata)
			}
			// Early stopping must leave paired history for a safe Session.Resume.
			uses, results := 0, 0
			for _, message := range session.Messages() {
				for _, block := range message.Content {
					if block.Type == llm.BlockToolUse {
						uses++
					}
					if block.Type == llm.BlockToolResult {
						results++
					}
				}
			}
			if uses != 3 || results != 3 {
				t.Fatalf("unpaired transcript: %d uses %d results", uses, results)
			}
			if result.InputTokens == nil || *result.InputTokens != 30 || result.OutputTokens == nil || *result.OutputTokens != 6 {
				t.Fatalf("blocked fourth request must not create model usage: %+v", result)
			}
		})
	}
}

func TestRepeatedToolErrorAllowsCorrectionsAndSuccessfulRetry(t *testing.T) {
	p := newRunProgress(nil, 0, nil, nil)
	for i, input := range []string{`{"id":1,"revision":0}`, `{"revision":0,"id":1}`, `{"id":2,"revision":0}`} {
		id := fmt.Sprint(i)
		p.toolUse(id, "save", json.RawMessage(input))
		p.toolResult(id, "revision conflict", true)
	}
	if err := p.blocked(t.Context()); err != nil {
		t.Fatal("changed parameters were blocked", err)
	}
	p.toolUse("success", "save", json.RawMessage(`{"id":1,"revision":0}`))
	p.toolResult("success", "saved", false)
	p.toolUse("again", "save", json.RawMessage(`{"id":1,"revision":0}`))
	p.toolResult("again", "revision conflict", true)
	if err := p.blocked(t.Context()); err != nil {
		t.Fatal("success did not reset matching failures", err)
	}
	// Same parameters but a different diagnostic are separate failures.
	p.toolUse("different", "save", json.RawMessage(`{"id":1,"revision":0}`))
	p.toolResult("different", "missing source", true)
	if err := p.blocked(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerTimeoutSettlesWithoutTodoWriteAndSavesHonestCheckpoint(t *testing.T) {
	turn := 0
	provider := progressTestProvider{respond: func(req llm.CompletionRequest) []llm.StreamEvent {
		turn++
		if turn == 1 {
			return progressCall("slow", "slow_read", `{}`)
		}
		for _, tool := range req.Tools {
			if tool.Name == "TodoWrite" {
				t.Error("TodoWrite remains advertised during settlement")
			}
		}
		return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "部分检查已保存，剩余链路待继续。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	}}
	todos := actool.NewTodoStore()
	_, _ = todos.Tool().Call(t.Context(), json.RawMessage(`{"todos":[{"content":"继续入口鉴权链","status":"in_progress"}]}`), nil)
	progress := newRunProgress(provider, 20*time.Millisecond, todos, func() WriteCounts { return WriteCounts{Facts: 1} })
	slow := actool.Build(actool.Spec{Name: "slow_read", Schema: obj(nil),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			<-ctx.Done()
			return actool.Errorf("interrupted"), ctx.Err()
		}})
	session := agentcore.NewSession(agentcore.Options{Provider: progress, Tools: []actool.CoreTool{slow}, Todos: todos,
		PermissionMode: permission.ModeBypass, MaxDuration: 20 * time.Millisecond, Settlement: wrapupSettlement("worker", []string{"TodoWrite"})})
	defer session.Close()
	var result db.Activity
	_, reason, err := captureRunSessionObserved(t.Context(), session, "审计", func(a db.Activity) {
		if a.Kind == "result" {
			result = a
		}
	}, progress)
	if err != nil || reason != harness.ReasonTimeout || turn != 2 {
		t.Fatalf("reason=%s err=%v calls=%d", reason, err, turn)
	}
	for _, text := range []string{"部分检查已保存", "事实1", "in_progress", "不代表审计完成"} {
		if !strings.Contains(result.Detail, text) {
			t.Errorf("missing %q: %s", text, result.Detail)
		}
	}
	if strings.Contains(result.Detail, "已收尾写回事实") {
		t.Fatal("unconditional writeback claim remains")
	}
}

func TestRunCheckpointRestoresTodosAndKeepsProofBoundary(t *testing.T) {
	todos := actool.NewTodoStore()
	raw := json.RawMessage(`{"version":1,"reason":"timeout","writes":{"facts":2},"todos":[{"content":"已检查入口","status":"completed"},{"content":"尚需反证","status":"pending"},{"content":"无效状态","status":"safe"}]}`)
	text := restoreRunCheckpoint(raw, todos)
	if len(todos.List()) != 2 || !strings.Contains(text, "尚需反证") || !strings.Contains(text, "不作为证据") {
		t.Fatalf("restore=%v text=%s", todos.List(), text)
	}
	if got := restoreRunCheckpoint(json.RawMessage(`{"version":99}`), todos); got != "" {
		t.Fatal("unknown checkpoint version accepted")
	}
	legacy := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "TodoWrite", ID: "ok", Input: json.RawMessage(`{"todos":[{"content":"旧会话待办","status":"pending"}]}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "ok"}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "TodoWrite", ID: "bad", Input: json.RawMessage(`{"todos":[{"content":"失败的待办","status":"completed"}]}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "bad", IsError: true}}},
	}
	if got := restoreLegacyTodos(legacy, todos); !strings.Contains(got, "旧会话待办") || strings.Contains(got, "失败的待办") {
		t.Fatal(got)
	}
}

func TestWorkerSettlementBudgetRespectsAdminOverride(t *testing.T) {
	old := WrapupMaxTurnsOverride
	t.Cleanup(func() { WrapupMaxTurnsOverride = old })
	WrapupMaxTurnsOverride = nil
	if got := resolveWrapupTurns("worker"); got != 4 {
		t.Fatalf("default=%d", got)
	}
	WrapupMaxTurnsOverride = func(string) (int, bool) { return 7, true }
	if got := resolveWrapupTurns("worker"); got != 7 {
		t.Fatalf("admin override=%d", got)
	}
}

func TestWorkerCheckpointPersistsAndResumesWithoutDuplicateFacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("worker resume fixture", "one entry", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "inspect one entry"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	transcripts := transcript.NewStore(t.TempDir())
	const fact = `{"summary":"已检查该入口","evidence":"app.go:4","confidence":"observed"}`
	turn := 0
	firstProvider := progressTestProvider{respond: func(llm.CompletionRequest) []llm.StreamEvent {
		turn++
		switch turn {
		case 1:
			return progressCall("todo-first", "TodoWrite", `{"todos":[{"content":"检查反证","status":"pending"}]}`)
		case 2:
			return progressCall("fact-first", "record_fact", fact)
		default:
			return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "本批次已保存，反证待续。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		}
	}}
	emit := func(a db.Activity) {
		if _, err := store.AppendActivity(a); err != nil {
			t.Error(err)
		}
	}
	worker := NewWorker(firstProvider, "fixture", workspace, transcripts, 200000, 0)
	reason, wrote, err := worker.Execute(t.Context(), "fixture-worker", task.ID, nil, store, intent, nil, emit, nil, nil)
	if err != nil || reason != harness.ReasonCompleted || wrote.Facts != 1 {
		t.Fatalf("first run: %s %+v %v", reason, wrote, err)
	}
	raw, err := store.WorkerRunCheckpoint(intentID)
	if err != nil || !strings.Contains(string(raw), "检查反证") {
		t.Fatalf("not persisted: %s %v", raw, err)
	}
	turn = 0
	secondProvider := progressTestProvider{respond: func(req llm.CompletionRequest) []llm.StreamEvent {
		turn++
		if turn == 1 {
			latest := req.Messages[len(req.Messages)-1].Text()
			if !strings.Contains(latest, "上一轮持久化断点") || !strings.Contains(latest, "检查反证") {
				t.Error("resume prompt lost checkpoint", latest)
			}
			return progressCall("fact-retry", "record_fact", fact)
		}
		return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "复用原事实，仍需完成反证。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	}}
	worker = NewWorker(secondProvider, "fixture", workspace, transcripts, 200000, 0)
	reason, wrote, err = worker.Execute(t.Context(), "fixture-worker", task.ID, nil, store, intent, nil, emit, nil, nil)
	if err != nil || reason != harness.ReasonCompleted || wrote.Facts != 0 {
		t.Fatalf("resume duplicated fact: %s %+v %v", reason, wrote, err)
	}
	var facts int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='confirmed'`, task.ExplorationID).Scan(&facts); err != nil || facts != 1 {
		t.Fatalf("facts=%d err=%v", facts, err)
	}
}
