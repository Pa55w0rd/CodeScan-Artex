package db

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/google/uuid"
)

type AuditBatch struct {
	ID             string          `json:"id"`
	TaskID         int64           `json:"task_id"`
	IntentID       int64           `json:"intent_id"`
	BindingHash    string          `json:"binding_hash"`
	SourceHash     string          `json:"source_hash"`
	ConfigHash     string          `json:"config_hash"`
	Attempt        int             `json:"attempt"`
	State          string          `json:"state"`
	TerminalReason string          `json:"terminal_reason"`
	Writes         json.RawMessage `json:"writes"`
	StartedAt      time.Time       `json:"started_at"`
	CompletedAt    *time.Time      `json:"completed_at,omitempty"`
}

// The engine's intent CAS guarantees one live execution per intent. An unfinished
// attempt encountered after the next claim is a retained interrupted receipt.
func (s *ExplorationStore) BeginAuditBatch(ctx context.Context, taskID, intentID int64, sourceHash, configHash string, payload json.RawMessage) (*AuditBatch, bool, error) {
	if len(sourceHash) != 64 || len(configHash) != 64 {
		return nil, false, fmt.Errorf("审计批次需要宿主源码与配置摘要")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return nil, false, err
	}
	var found int64
	if err = tx.QueryRowContext(ctx, `SELECT n.id FROM tasks t JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
WHERE t.id=$1 AND n.id=$2 AND n.kind='intent' AND t.exploration_id=$3 AND t.archived_at IS NULL AND t.deleted_at IS NULL FOR UPDATE OF n`, taskID, intentID, s.expID).Scan(&found); err != nil {
		return nil, false, err
	}
	modelHash := ""
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT content_hash FROM audit_records WHERE task_id=$1 AND kind='threat_model' ORDER BY revision DESC LIMIT 1),'')`, taskID).Scan(&modelHash); err != nil {
		return nil, false, err
	}
	b := &AuditBatch{ID: uuid.NewString(), TaskID: taskID, IntentID: intentID, SourceHash: sourceHash, ConfigHash: configHash, State: "running", Attempt: 1, Writes: json.RawMessage(`{}`)}
	b.BindingHash = audit.Digest(struct {
		Version, Source, Config, Model string
		Intent                         json.RawMessage
	}{"audit-batch/v1", sourceHash, configHash, modelHash, payload})
	var previous string
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT binding_hash FROM audit_run_batches WHERE task_id=$1 AND intent_id=$2 ORDER BY started_at DESC,id DESC LIMIT 1),'')`, taskID, intentID).Scan(&previous); err != nil {
		return nil, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE audit_run_batches SET state='interrupted',terminal_reason='interrupted_before_next_claim',completed_at=now() WHERE task_id=$1 AND intent_id=$2 AND state='running'`, taskID, intentID); err != nil {
		return nil, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(attempt),0)+1 FROM audit_run_batches WHERE task_id=$1 AND intent_id=$2 AND binding_hash=$3`, taskID, intentID, b.BindingHash).Scan(&b.Attempt); err != nil {
		return nil, false, err
	}
	if err = tx.QueryRowContext(ctx, `INSERT INTO audit_run_batches(id,task_id,intent_id,binding_hash,source_hash,config_hash,attempt,state)
VALUES($1,$2,$3,$4,$5,$6,$7,'running') RETURNING started_at`, b.ID, taskID, intentID, b.BindingHash, sourceHash, configHash, b.Attempt).Scan(&b.StartedAt); err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	return b, previous == b.BindingHash, nil
}

func (s *ExplorationStore) FinishAuditBatch(ctx context.Context, id, state, reason string, writes any) error {
	encoded, err := json.Marshal(writes)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var taskID int64
	if err = tx.QueryRowContext(ctx, `SELECT task_id FROM audit_run_batches WHERE id=$1 AND intent_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$2)`, id, s.expID).Scan(&taskID); err != nil {
		return err
	}
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE audit_run_batches SET state=$2,terminal_reason=$3,writes=$4,completed_at=now()
WHERE id=$1 AND state='running' AND intent_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$5)`, id, state, reason, string(encoded), s.expID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return fmt.Errorf("审计批次已结束或归属无效")
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) AuditBatches(ctx context.Context, taskID int64, limit, offset int) ([]AuditBatch, error) {
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, 101)
	offset = max(0, offset)
	rows, err := d.QueryContext(ctx, `SELECT id,task_id,intent_id,binding_hash,source_hash,config_hash,attempt,state,terminal_reason,writes,started_at,completed_at
FROM audit_run_batches WHERE task_id=$1 ORDER BY started_at DESC,id DESC LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditBatch{}
	for rows.Next() {
		var b AuditBatch
		if err = rows.Scan(&b.ID, &b.TaskID, &b.IntentID, &b.BindingHash, &b.SourceHash, &b.ConfigHash, &b.Attempt, &b.State, &b.TerminalReason, &b.Writes, &b.StartedAt, &b.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
