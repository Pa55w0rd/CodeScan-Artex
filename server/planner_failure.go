package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func (e *Engine) stopUnavailablePlanner(ctx context.Context, t *Task, roles ...string) {
	streak, err := t.Store.PlannerModelErrorStreak(ctx, roles...)
	if err != nil {
		log.Printf("[planner] task %s 读取模型故障计数失败: %v", t.ID, err)
		return
	}
	if streak < 3 || ctx.Err() != nil {
		return
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, "failed")
	if err != nil || !won {
		return
	}
	metadata, _ := json.Marshal(map[string]any{"runtime_failure": map[string]any{"code": "planner_model_unavailable", "consecutive_runs": streak, "resumable": true}})
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
		Summary: "模型服务连续3轮调用失败，已停止任务，避免持续空转；服务恢复后可重新启动并沿用现有材料",
		Detail:  fmt.Sprintf("连续 %d 轮规划因模型/API 故障结束（每轮已包含调用层重试）。这不表示源码审计结论失败；目标、意图、事实和证据均保留。请核对逐次请求记录中的底层错误，修复服务或由操作员选择可用模型后继续。", streak), Metadata: metadata})
	e.cancelExec(t.ID, agent.AbortPlannerModelUnavailable)
}
