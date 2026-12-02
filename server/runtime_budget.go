package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func (s *Server) getRuntimeBudget(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	b, err := s.m.pg.RuntimeBudget(r.Context(), id)
	if err != nil {
		auditError(w, err)
		return
	}
	writeJSON(w, 200, b)
}

func (s *Server) getAuditBatches(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if offset < 0 || offset > 100000 || limit < 0 || limit > 100 {
		writeErr(w, 400, "分页范围无效")
		return
	}
	if limit == 0 {
		limit = 20
	}
	rows, err := s.m.pg.AuditBatches(r.Context(), id, limit+1, offset)
	if err != nil {
		auditError(w, err)
		return
	}
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	writeJSON(w, 200, map[string]any{"batches": rows, "has_more": more, "next_offset": offset + len(rows), "semantic_coverage": false})
}

func (s *Server) setRuntimeBudget(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	var input struct {
		Expected *int   `json:"expected_revision"`
		Calls    *int64 `json:"max_calls"`
		Tokens   *int64 `json:"max_tokens"`
	}
	if !decodeAudit(w, r, &input) {
		return
	}
	if input.Expected == nil || input.Calls == nil || input.Tokens == nil {
		writeErr(w, 400, "需要 expected_revision、max_calls 和 max_tokens；0 表示不设该项上限")
		return
	}
	if s.engine != nil && s.engine.ActiveLLMCalls(fmt.Sprint(id)) > 0 {
		writeErr(w, 409, "请先暂停任务并等待在途调用结束")
		return
	}
	if err := s.m.pg.SetRuntimeBudget(r.Context(), id, *input.Expected, *input.Calls, *input.Tokens); err != nil {
		auditError(w, err)
		return
	}
	s.getRuntimeBudget(w, r)
}

func (e *Engine) stopBudgetExhausted(ctx context.Context, t *Task) {
	if ctx.Err() != nil {
		return
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, "failed")
	if err != nil || !won {
		return
	}
	metadata, _ := json.Marshal(map[string]any{"runtime_failure": map[string]any{"code": "task_budget_exhausted", "resumable": true}})
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: "任务累计模型预算已用尽，已停止继续请求；调整预算后可恢复", Detail: db.ErrTaskBudgetExceeded.Error(), Metadata: metadata})
	e.cancelExec(t.ID, agent.AbortTaskBudgetExceeded)
}
