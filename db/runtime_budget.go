package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
)

var ErrTaskBudgetExceeded = errors.New("task_budget_exhausted：任务累计预算已用尽，请调整预算后继续；现有证据保留")

type RuntimeBudget struct {
	Revision       int   `json:"revision"`
	MaxCalls       int64 `json:"max_calls"`
	MaxTokens      int64 `json:"max_tokens"`
	UsedCalls      int64 `json:"used_calls"`
	ChargedTokens  int64 `json:"charged_tokens"`
	UncertainCalls int64 `json:"uncertain_calls"`
}

func (d *DB) RuntimeBudget(ctx context.Context, taskID int64) (RuntimeBudget, error) {
	var b RuntimeBudget
	err := d.QueryRowContext(ctx, `SELECT b.revision,b.max_calls,b.max_tokens,
b.initial_calls+COUNT(c.id),b.initial_tokens+COALESCE(SUM(c.charged_tokens),0),
COUNT(c.id) FILTER (WHERE NOT c.usage_known)
FROM task_runtime_budgets b LEFT JOIN task_budget_calls c ON c.task_id=b.task_id
WHERE b.task_id=$1 GROUP BY b.task_id`, taskID).Scan(&b.Revision, &b.MaxCalls, &b.MaxTokens, &b.UsedCalls, &b.ChargedTokens, &b.UncertainCalls)
	if errors.Is(err, sql.ErrNoRows) {
		err = d.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(input_tokens::bigint+output_tokens),0) FROM llm_usage WHERE task_id=$1`, strconv.FormatInt(taskID, 10)).Scan(&b.UsedCalls, &b.ChargedTokens)
	}
	return b, err
}

// Only a quiescent task may change its policy. The task-row lock serializes
// with control/admission and prevents a policy being inserted mid-startup.
func (d *DB) SetRuntimeBudget(ctx context.Context, taskID int64, expected int, calls, tokens int64) error {
	if calls < 0 || tokens < 0 || calls > 1_000_000_000 || tokens > 1_000_000_000_000 {
		return fmt.Errorf("预算必须为非负整数且在允许范围内")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return err
	}
	var status string
	var paused, archived bool
	if err = tx.QueryRowContext(ctx, `SELECT status,paused,archived_at IS NOT NULL FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&status, &paused, &archived); err != nil {
		return err
	}
	if archived || (status == "running" && !paused) {
		return fmt.Errorf("请先暂停任务并等待在途调用结束，再修改累计预算")
	}
	var revision int
	err = tx.QueryRowContext(ctx, `SELECT revision FROM task_runtime_budgets WHERE task_id=$1 FOR UPDATE`, taskID).Scan(&revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if revision != expected {
		return ErrAuditConflict
	}
	if revision == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO task_runtime_budgets(task_id,max_calls,max_tokens,initial_calls,initial_tokens)
SELECT $1,$2,$3,COUNT(*),COALESCE(SUM(input_tokens::bigint+output_tokens),0) FROM llm_usage WHERE task_id=$4`, taskID, calls, tokens, strconv.FormatInt(taskID, 10))
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE task_runtime_budgets SET revision=revision+1,max_calls=$2,max_tokens=$3 WHERE task_id=$1`, taskID, calls, tokens)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ReserveTaskCall is atomic across lanes/processes. A reservation is never
// refunded after a crash: the upstream may already have processed the request.
// No policy row means legacy admission (the existing usage ledger still runs).
func (d *DB) ReserveTaskCall(ctx context.Context, taskID int64, tokenReservation int64) (string, error) {
	var configured bool
	if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_runtime_budgets WHERE task_id=$1)`, taskID).Scan(&configured); err != nil {
		return "", err
	}
	if !configured {
		return "", nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return "", err
	}
	var b RuntimeBudget
	err = tx.QueryRowContext(ctx, `SELECT max_calls,max_tokens,initial_calls,initial_tokens FROM task_runtime_budgets WHERE task_id=$1 FOR UPDATE`, taskID).Scan(&b.MaxCalls, &b.MaxTokens, &b.UsedCalls, &b.ChargedTokens)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var calls, tokens int64
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(charged_tokens),0) FROM task_budget_calls WHERE task_id=$1`, taskID).Scan(&calls, &tokens); err != nil {
		return "", err
	}
	tokenReservation = max(0, tokenReservation)
	if (b.MaxCalls > 0 && b.UsedCalls+calls >= b.MaxCalls) || (b.MaxTokens > 0 && tokenReservation > b.MaxTokens-b.ChargedTokens-tokens) {
		return "", ErrTaskBudgetExceeded
	}
	id := uuid.NewString()
	if _, err = tx.ExecContext(ctx, `INSERT INTO task_budget_calls(id,task_id,charged_tokens) VALUES($1,$2,$3)`, id, taskID, tokenReservation); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return id, nil
}

func (d *DB) SettleTaskCall(ctx context.Context, id string, reportedTokens int64) error {
	if id == "" {
		return nil
	}
	// A zero/absent usage payload cannot prove that a failed/cancelled upstream
	// call was free. Keep its reservation and expose usage_known=false.
	_, err := d.ExecContext(ctx, `UPDATE task_budget_calls SET settled=true,usage_known=$2>0,
charged_tokens=CASE WHEN $2>0 THEN $2 ELSE charged_tokens END WHERE id=$1 AND NOT settled`, id, max(0, reportedTokens))
	return err
}
