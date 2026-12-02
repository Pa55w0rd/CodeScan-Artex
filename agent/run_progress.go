package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const reasonRepeatedToolError harness.TerminalReason = "repeated_tool_error"

// A host checkpoint records receipts and working notes, never an audit verdict.
// It lives on the existing result activity, scoped to this task and intent.
type runCheckpoint struct {
	Version         int            `json:"version"`
	Reason          string         `json:"reason"`
	BudgetSeconds   int64          `json:"budget_seconds"`
	SettlementTurns int            `json:"settlement_max_turns"`
	ElapsedMS       int64          `json:"elapsed_ms"`
	Writes          WriteCounts    `json:"writes"`
	WritesKnown     bool           `json:"writes_known"`
	Todos           []actool.Todo  `json:"todos,omitempty"`
	TodosTruncated  bool           `json:"todos_truncated,omitempty"`
	ToolErrors      int            `json:"tool_errors"`
	LastTool        string         `json:"last_tool,omitempty"`
	RepeatedError   *toolLoopError `json:"repeated_error,omitempty"`
}

type toolLoopError struct {
	Tool    string `json:"tool"`
	Count   int    `json:"count"`
	Message string `json:"message"`
	Class   string `json:"class,omitempty"`
}

func (e *toolLoopError) Error() string {
	if e.Class == "total" {
		return fmt.Sprintf("本轮累计 %d 次工具错误，已停止继续消耗模型预算；最后错误来自 %s：%s。请修正契约或拆小批次后继续。", e.Count, e.Tool, e.Message)
	}
	if e.Class == "tool_error" {
		return fmt.Sprintf("工具 %s 返回同类错误 %d 次，已停止重复请求：%s。改变参数但未修正错误不算进展，请核对当前开放工具及参数契约。", e.Tool, e.Count, e.Message)
	}
	return fmt.Sprintf("工具 %s 以相同参数返回相同错误 %d 次，已停止重复请求：%s。请读取断点，修正工具/编号/参数或拆小意图后继续，不要原样重派。", e.Tool, e.Count, e.Message)
}

type runToolCall struct{ name, key string }

type runProgress struct {
	mu          sync.Mutex
	provider    llm.Provider
	started     time.Time
	budget      time.Duration
	settleTurns int
	todos       *actool.TodoStore
	writes      func() WriteCounts
	calls       map[string]runToolCall
	failures    map[string]int
	errors      int
	lastTool    string
	stop        *toolLoopError
	maxErrors   int
	byToolError bool
}

func newRunProgress(provider llm.Provider, budget time.Duration, todos *actool.TodoStore, writes func() WriteCounts) *runProgress {
	return &runProgress{provider: provider, started: time.Now(), budget: budget, todos: todos, writes: writes,
		calls: map[string]runToolCall{}, failures: map[string]int{}}
}

func (p *runProgress) toolUse(id, name string, input json.RawMessage) {
	// Preserve number precision and normalize insignificant object key order.
	var value any
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		if normalized, err := json.Marshal(value); err == nil {
			input = normalized
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls[id] = runToolCall{name: name, key: fmt.Sprintf("%s:%x", name, sha256.Sum256(input))}
	p.lastTool = name
}

func (p *runProgress) toolResult(id, output string, failed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	call, ok := p.calls[id]
	delete(p.calls, id)
	if !ok {
		return
	}
	if !failed {
		// A successful retry is progress; do not count failures across that success.
		base := call.key
		if p.byToolError {
			base = call.name
		}
		for key := range p.failures {
			if strings.HasPrefix(key, base+":") {
				delete(p.failures, key)
			}
		}
		return
	}
	p.errors++
	base := call.key
	class := ""
	if p.byToolError {
		base, class = call.name, "tool_error"
	}
	key := fmt.Sprintf("%s:%x", base, sha256.Sum256([]byte(output)))
	p.failures[key]++
	if p.failures[key] >= 3 && p.stop == nil {
		p.stop = &toolLoopError{Tool: call.name, Count: p.failures[key], Message: firstLine(output, 300), Class: class}
	}
	if p.maxErrors > 0 && p.errors >= p.maxErrors && p.stop == nil {
		p.stop = &toolLoopError{Tool: call.name, Count: p.errors, Message: firstLine(output, 300), Class: "total"}
	}
}

func (p *runProgress) blocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop != nil {
		return p.stop
	}
	return nil
}

// Stop before the next model request, after the SDK has recorded the paired tool
// results. Do not interrupt the event iterator mid-result or forge model usage.
func (p *runProgress) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.blocked(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for ev, err := range p.provider.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *runProgress) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.blocked(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return p.provider.Complete(ctx, req)
}

func (p *runProgress) checkpoint(reason harness.TerminalReason) runCheckpoint {
	p.mu.Lock()
	c := runCheckpoint{Version: 1, Reason: string(reason), BudgetSeconds: int64(p.budget / time.Second),
		SettlementTurns: p.settleTurns, ElapsedMS: time.Since(p.started).Milliseconds(), ToolErrors: p.errors, LastTool: p.lastTool, RepeatedError: p.stop}
	p.mu.Unlock()
	if p.writes != nil {
		c.Writes = p.writes()
		c.WritesKnown = true
	}
	if p.todos != nil {
		c.Todos = p.todos.List()
		c.TodosTruncated = len(c.Todos) > 20
		c.Todos = c.Todos[:min(20, len(c.Todos))]
		for i := range c.Todos {
			c.Todos[i].Content = firstLine(c.Todos[i].Content, 800)
		}
	}
	return c
}

func checkpointText(c runCheckpoint) string {
	var b strings.Builder
	if c.WritesKnown {
		fmt.Fprintf(&b, "- **实际写入计数**: %s（工具成功持久化的节点，不代表覆盖检查通过）\n", c.Writes)
	} else {
		b.WriteString("- **实际写入计数**: 宿主未记录此计数，请查工具回执；不能据此判定没有写入。\n")
	}
	if c.BudgetSeconds > 0 {
		fmt.Fprintf(&b, "- **主探索预算**: %s；总耗时包含模型请求尾部及收尾", roundDur(time.Duration(c.BudgetSeconds)*time.Second))
		if c.SettlementTurns > 0 {
			fmt.Fprintf(&b, "，本轮收尾最多 %d 轮", c.SettlementTurns)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "- **工具错误次数**: %d\n", c.ToolErrors)
	if c.RepeatedError != nil {
		fmt.Fprintf(&b, "- **重复失败保护**: %s\n", c.RepeatedError.Error())
	}
	if len(c.Todos) > 0 {
		b.WriteString("- **待办断点**（模型自报进度，不作为证据或完成判据）:\n")
		for _, todo := range c.Todos {
			fmt.Fprintf(&b, "  - [%s] %s\n", todo.Status, firstLine(todo.Content, 160))
		}
		if c.TodosTruncated {
			b.WriteString("  - 待办仅保留前 20 项，其余请查原始执行记录；不能视为全部完成。\n")
		}
	}
	return b.String()
}

func restoreRunCheckpoint(raw json.RawMessage, todos *actool.TodoStore) string {
	var c runCheckpoint
	if json.Unmarshal(raw, &c) != nil || c.Version != 1 {
		return ""
	}
	c.TodosTruncated = c.TodosTruncated || len(c.Todos) > 20
	c.Todos = c.Todos[:min(20, len(c.Todos))]
	valid := c.Todos[:0]
	for _, todo := range c.Todos {
		if todo.Status == actool.TodoPending || todo.Status == actool.TodoInProgress || todo.Status == actool.TodoCompleted {
			todo.Content = firstLine(todo.Content, 800)
			valid = append(valid, todo)
		}
	}
	c.Todos = valid
	if todos != nil {
		input, _ := json.Marshal(map[string]any{"todos": c.Todos})
		_, _ = todos.Tool().Call(context.Background(), input, nil)
	}
	return "\n\n【上一轮持久化断点】\n" + checkpointText(c) +
		"先核对当前源码和材料版本，从尚未完成的小批次继续；复用已保存的事实/文件。待办自报 completed 不代表审计完成。重复失败时必须换正确工具或修正参数，不要重复保存相同事实。"
}

// Upgrade legacy transcripts only when no host checkpoint is available. A todo
// is restored only from a paired, successful tool_result, not an attempted call.
func restoreLegacyTodos(messages []llm.Message, todos *actool.TodoStore) string {
	inputs := map[string]json.RawMessage{}
	var latest json.RawMessage
	for _, message := range messages {
		for _, block := range message.Content {
			if block.Type == llm.BlockToolUse && block.Name == "TodoWrite" {
				inputs[block.ID] = block.Input
			}
			if block.Type == llm.BlockToolResult && !block.IsError {
				if input, ok := inputs[block.ToolUseID]; ok {
					latest = input
				}
			}
		}
	}
	var list struct {
		Todos []actool.Todo `json:"todos"`
	}
	if json.Unmarshal(latest, &list) != nil || len(list.Todos) == 0 {
		return ""
	}
	raw, _ := json.Marshal(runCheckpoint{Version: 1, Reason: "legacy", Todos: list.Todos})
	return restoreRunCheckpoint(raw, todos)
}
