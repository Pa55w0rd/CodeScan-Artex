package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/audit"
)

var ErrAuditConflict = errors.New("审计材料版本已变化，请重新读取后提交")

// AuditHistory returns the complete append-only chain in one authoritative
// subject. The task id and finding id must never both be set.
func (d *DB) AuditHistory(ctx context.Context, taskID, findingID int64) ([]audit.Record, error) {
	return auditHistory(ctx, d, taskID, findingID)
}

func AuditHistoryTx(ctx context.Context, tx *sql.Tx, taskID, findingID int64) ([]audit.Record, error) {
	return auditHistory(ctx, tx, taskID, findingID)
}

// Retain what an independent reviewer actually evaluated, including snapshots.
func AuditReviewsTx(ctx context.Context, tx *sql.Tx, findingID int64) ([]json.RawMessage, error) {
	rows, err := tx.QueryContext(ctx, `SELECT to_jsonb(r) FROM finding_retests r WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

func auditHistory(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, taskID, findingID int64) ([]audit.Record, error) {
	if (taskID > 0) == (findingID > 0) {
		return nil, errors.New("审计材料归属无效")
	}
	rows, err := q.QueryContext(ctx, `SELECT kind, COALESCE(task_id,finding_id), revision, document, content_hash, previous_hash, event_hash, actor, created_at
FROM audit_records WHERE ($1>0 AND task_id=$1) OR ($2>0 AND finding_id=$2) ORDER BY revision`, taskID, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []audit.Record{}
	for rows.Next() {
		var r audit.Record
		if err := rows.Scan(&r.Kind, &r.SubjectID, &r.Revision, &r.Document, &r.ContentHash, &r.PreviousHash, &r.EventHash, &r.Actor, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, audit.VerifyRecords(out)
}

// SaveAuditRecordTx serializes against the owning task/finding, verifies the
// current tail and performs compare-and-swap before appending. Actor comes from
// the host or authenticated operator, not from a model-provided JSON field.
func SaveAuditRecordTx(ctx context.Context, tx *sql.Tx, taskID, findingID int64, kind string, expected int, document any, actor string) (*audit.Record, error) {
	taskKind := kind == "threat_model" || kind == "coverage_ledger" || kind == "code_map"
	if (taskID > 0) == (findingID > 0) || (!taskKind && kind != "finding_case" && kind != "poc_execution") || taskKind != (taskID > 0) {
		return nil, errors.New("审计材料归属或类型无效")
	}
	// Same lock order as ordinary evidence: task first, then finding. Archive
	// queueing locks this task row, so snapshots cannot lose a late audit write.
	ownerTask := taskID
	if findingID > 0 {
		var owner sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&owner); err != nil {
			return nil, err
		}
		ownerTask = owner.Int64
	}
	if err := LockTaskEvidenceTx(tx, ownerTask); err != nil {
		return nil, err
	}
	if taskID > 0 && (kind == "threat_model" || kind == "coverage_ledger") {
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT content_hash FROM audit_records WHERE task_id=$1 AND kind='code_map' ORDER BY revision DESC LIMIT 1),'')`, taskID).Scan(&current); err != nil {
			return nil, err
		}
		if current != "" {
			b, err := json.Marshal(document)
			if err != nil {
				return nil, err
			}
			var binding struct {
				Hash string `json:"code_map_sha256"`
			}
			if err := json.Unmarshal(b, &binding); err != nil {
				return nil, err
			}
			if binding.Hash != current {
				return nil, fmt.Errorf("材料未绑定当前代码地图，请读取 get_code_map 后提交 code_map_sha256")
			}
		}
	}
	// Task mode is a host-owned policy. A submitted case cannot opt a legacy task
	// out of its model binding, nor force standalone audits to manufacture a model.
	if kind == "finding_case" {
		var mode string
		if ownerTask > 0 {
			if err := tx.QueryRowContext(ctx, `SELECT task_mode FROM tasks WHERE id=$1`, ownerTask).Scan(&mode); err != nil {
				return nil, err
			}
		}
		b, err := json.Marshal(document)
		if err != nil {
			return nil, err
		}
		var c audit.Case
		if err = json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		c.TaskMode = ""
		if mode == audit.ModeCodeAudit {
			c.TaskMode = mode
		}
		if original, ok := document.(*audit.Case); ok {
			original.TaskMode = c.TaskMode
		}
		document = &c
	}
	var id int64
	query, subject := `SELECT id FROM findings WHERE id=$1 FOR UPDATE`, findingID
	if taskID > 0 {
		query, subject = `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID
	}
	if err := tx.QueryRowContext(ctx, query, subject).Scan(&id); err != nil {
		return nil, err
	}
	var tail audit.Record
	err := tx.QueryRowContext(ctx, `SELECT kind, COALESCE(task_id,finding_id), revision, document, content_hash, previous_hash, event_hash, actor, created_at
FROM audit_records WHERE ($1>0 AND task_id=$1) OR ($2>0 AND finding_id=$2) ORDER BY revision DESC LIMIT 1`, taskID, findingID).Scan(&tail.Kind, &tail.SubjectID, &tail.Revision, &tail.Document, &tail.ContentHash, &tail.PreviousHash, &tail.EventHash, &tail.Actor, &tail.CreatedAt)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if err == nil && (tail.ContentHash != audit.Digest(tail.Document) || tail.EventHash != tail.Hash()) {
		return nil, errors.New("已有溯源记录摘要不一致")
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	if len(raw) > 4<<20 {
		return nil, errors.New("审计材料超过 4 MiB 上限")
	}
	// A byte-identical retry does not create a new revision or another execution.
	if tail.Revision > 0 && tail.Kind == kind && tail.ContentHash == audit.Digest(rawJSON(raw)) && tail.Actor == actor && (expected == tail.Revision || expected == tail.Revision-1) {
		return &tail, nil
	}
	if tail.Revision != expected {
		return nil, ErrAuditConflict
	}
	r := &audit.Record{Kind: kind, SubjectID: subject, Revision: tail.Revision + 1, Document: raw, ContentHash: audit.Digest(rawJSON(raw)), PreviousHash: tail.EventHash, Actor: actor, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	r.EventHash = r.Hash()
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_records(task_id,finding_id,kind,revision,document,content_hash,previous_hash,event_hash,actor,created_at)
VALUES(NULLIF($1,0),NULLIF($2,0),$3,$4,$5,$6,$7,$8,$9,$10)`, taskID, findingID, kind, r.Revision, string(raw), r.ContentHash, r.PreviousHash, r.EventHash, actor, r.CreatedAt)
	if err == nil && kind == "finding_case" {
		_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload,'{audit_case}',$2::jsonb,true) WHERE id=(SELECT node_id FROM findings WHERE id=$1)`, findingID, string(raw))
	}
	// Reuse the existing report/evidence CAS: revised source/PoC material or a
	// new observation invalidates a report written against the previous evidence.
	if err == nil && findingID > 0 {
		_, err = tx.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	}
	if err == nil && kind == "threat_model" {
		_, err = syncModelingGoalTx(ctx, tx, taskID)
	}
	return r, err
}

func rawJSON(b []byte) json.RawMessage { return json.RawMessage(b) }

func restoreAuditReviewsTx(tx *sql.Tx, raw json.RawMessage, taskID int64) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	for _, r := range rows {
		fid, ok := jsonInt64(r["finding_id"])
		if !ok {
			return errors.New("复核记录缺少漏洞归属")
		}
		var owned bool
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, fid, taskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return errors.New("归档复核不属于当前任务")
		}
		if cid, ok := jsonInt64(r["conversation_id"]); ok {
			var exists bool
			if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM conversations WHERE id=$1)`, cid).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				r["conversation_id"] = nil
			}
		}
	}
	raw, err = json.Marshal(rows)
	if err != nil {
		return err
	}
	return insertArchiveRows(tx, "finding_retests", raw)
}

func (d *DB) SaveAuditRecord(ctx context.Context, taskID, findingID int64, kind string, expected int, document any, actor string) (r *audit.Record, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var e error
		r, e = SaveAuditRecordTx(ctx, tx, taskID, findingID, kind, expected, document, actor)
		return e
	})
	return
}

func (s *ExplorationStore) AuditHistory(ctx context.Context, taskID, findingID int64) ([]audit.Record, error) {
	if err := s.auditOwnership(ctx, taskID, findingID); err != nil {
		return nil, err
	}
	return s.db.AuditHistory(ctx, taskID, findingID)
}

func (s *ExplorationStore) auditOwnership(ctx context.Context, taskID, findingID int64) error {
	var expID int64
	q, id := `SELECT exploration_id FROM tasks WHERE id=$1`, taskID
	if findingID > 0 {
		q, id = `SELECT n.exploration_id FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, findingID
	}
	if err := s.db.QueryRowContext(ctx, q, id).Scan(&expID); err != nil {
		return err
	}
	if expID != s.expID {
		return fmt.Errorf("只能访问当前任务的审计材料")
	}
	return nil
}

func (s *ExplorationStore) SaveAuditRecord(ctx context.Context, taskID, findingID int64, kind string, expected int, document any, actor string) (*audit.Record, error) {
	if err := s.auditOwnership(ctx, taskID, findingID); err != nil {
		return nil, err
	}
	return s.db.SaveAuditRecord(ctx, taskID, findingID, kind, expected, document, actor)
}
