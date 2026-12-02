package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

var ErrPlannerNoProgress = errors.New("planner_no_progress")

// The SDK offers one Stop-hook correction without an intervening tool turn.
// Validate the final persisted state as well: assistant prose and read-only
// calls cannot satisfy the requirement to dispatch work from an idle frontier.
type plannerProgressGuard struct {
	foundation       string
	foundationBefore int
	provider         llm.Provider
	store            *db.ExplorationStore
	before           db.PlannerProgress
	corrected        atomic.Bool
	advanced         atomic.Bool
	emit             func(db.Activity)
}

func (g *plannerProgressGuard) validate(ctx context.Context) error {
	if g.foundation != "" {
		after, err := g.store.FoundationRevision(ctx, g.foundation)
		if err != nil {
			return err
		}
		if after > g.foundationBefore {
			return nil
		}
		return fmt.Errorf("%w：%s 未保存新的阶段材料；文字、只读调用及其他角色写入均不算阶段完成", ErrPlannerNoProgress, g.foundation)
	}
	after, err := g.store.PlannerProgress(ctx)
	if err != nil {
		return fmt.Errorf("读取规划落地状态失败：%w", err)
	}
	if after.OpenGoals == 0 || after.AdvancedSince(g.before) {
		return nil
	}
	return fmt.Errorf("%w：仍有 %d 个未完成目标，没有待执行/运行中的意图，也没有新增意图、漏洞材料或目标判定；不能以模型文字声称已派发", ErrPlannerNoProgress, after.OpenGoals)
}

func (g *plannerProgressGuard) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (g *plannerProgressGuard) PostToolUse(ctx context.Context, _ string, _, _ []byte, failed bool) {
	if !failed && g.validate(ctx) == nil {
		g.advanced.Store(true)
	}
}

func (g *plannerProgressGuard) bootstrap() bool {
	if g.foundation != "" {
		return false
	}
	return g.before.LatestIntent == 0 && g.before.LatestFinding == 0 && g.before.LatestFact == 0 && g.before.AuditRevision == 0 && g.before.LatestAudit == 0
}

func (g *plannerProgressGuard) Stop(ctx context.Context, _ []llm.Message) (bool, []string, string) {
	if ctx.Err() != nil {
		return false, nil, ""
	}
	if err := g.validate(ctx); err != nil {
		if !errors.Is(err, ErrPlannerNoProgress) {
			return true, nil, err.Error()
		}
		if g.corrected.Swap(true) {
			return true, nil, err.Error()
		}
		if g.foundation != "" {
			if g.emit != nil {
				g.emit(db.Activity{Kind: "text", Summary: "前置分析纠偏：本轮未保存阶段材料，立即重试一次", Detail: err.Error()})
			}
			return false, []string{"宿主未收到本轮阶段材料保存回执。先get_code_map/get_audit_context读取真实revision，使用你当前具备的save_code_map或save_threat_model保存已读取的增量；允许保存未完成草稿并登记未知，不编造依据、不调用add_intent/prove_goal。遇到阻塞说明所需源码或工具。只有实际保存回执算进展。"}, ""
		}
		if g.emit != nil {
			g.emit(db.Activity{Kind: "text", Summary: "规划纠偏：模型未提交实际动作，立即核对并重试一次",
				Detail: "宿主核对：目标尚未完成、没有待执行意图。上一段文字不是派发回执；本轮立即进行一次纠偏，不等待规划心跳。"})
		}
		return false, []string{"【宿主规划结果校验未通过：立即纠偏一次】当前仍有未完成目标，没有待执行或运行中的意图，也没有实际落地的进展。当前态势已在本轮输入中提供，不需要等待先前工具结果。需要细节时先真实调用 graph_overview 或 node_detail；根据任务原始范围真实调用 add_intent 提交一个可验收的小批次，或通过受检查的目标/材料工具推进。不要只说已派发、No tool calls needed、No response requested 或 No tool results provided。不得编造回执、源码或证据；无法推进时说明具体阻塞。"}, ""
	}
	return false, nil, ""
}

// Correction presents a smaller menu, while keeping the same session, real
// history, credentials and permission checks. No fabricated tool results and no
// provider switch are involved.
func (g *plannerProgressGuard) request(req llm.CompletionRequest) llm.CompletionRequest {
	if g.foundation != "" {
		return req
	}
	if g.advanced.Load() {
		return req
	}
	if g.bootstrap() {
		// A new audit has no prior evidence to judge. Expose the dispatch tool
		// first; once a real action is persisted, restore the complete menu.
		tools := make([]llm.ToolSchema, 0, 1)
		for _, tool := range req.Tools {
			if tool.Name == "add_intent" {
				tools = append(tools, tool)
			}
		}
		req.Tools = tools
		return req
	}
	if !g.corrected.Load() {
		return req
	}
	allowed := map[string]bool{"add_intent": true, "graph_overview": true, "node_detail": true, "list_goals": true,
		"get_audit_context": true, "get_audit_coverage": true, "save_audit_coverage": true, "get_audit_gate": true,
		"get_worker_output": true, "get_worker_trace": true, "prove_goal": true, "goal_met": true}
	tools := make([]llm.ToolSchema, 0, len(req.Tools))
	for _, tool := range req.Tools {
		if allowed[tool.Name] {
			tools = append(tools, tool)
		}
	}
	req.Tools = tools
	return req
}

func (g *plannerProgressGuard) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return g.provider.Stream(ctx, g.request(req))
}

func (g *plannerProgressGuard) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return g.provider.Complete(ctx, g.request(req))
}

func (g *plannerProgressGuard) result(ctx context.Context, r db.Activity) (db.Activity, error) {
	if r.Kind != "result" || r.IsError || ctx.Err() != nil {
		return r, nil
	}
	if g.foundation != "" {
		var meta struct {
			Checkpoint runCheckpoint `json:"run_checkpoint"`
		}
		_ = json.Unmarshal(r.Metadata, &meta)
		if meta.Checkpoint.Reason == string(harness.ReasonTimeout) || meta.Checkpoint.Reason == string(harness.ReasonMaxTurns) {
			return r, nil
		}
	}
	if err := g.validate(ctx); err != nil {
		original := r.Detail
		r.IsError = true
		r.Summary = "规划未推进：纠偏后仍无实际落地进展"
		if g.foundation != "" {
			r.Summary = "前置分析未推进：纠偏后仍无材料保存回执"
		}
		r.Detail = r.Summary + "\n\n" + err.Error() + "\n\n模型本轮输出（未作为成功回执）：\n" + original
		metadata := map[string]any{}
		_ = json.Unmarshal(r.Metadata, &metadata)
		metadata["planner_validation"] = map[string]any{"passed": false, "corrected": g.corrected.Load(), "code": "planner_no_progress"}
		r.Metadata, _ = json.Marshal(metadata)
		return r, err
	}
	return r, nil
}
