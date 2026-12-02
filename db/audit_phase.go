package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/audit"
)

type modelingReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// The latest MODEL is used, even when a coverage ledger is the task chain tail.
// Dispatch reads this bounded record instead of rescanning the source per poll.
func modelingStatus(ctx context.Context, q modelingReader, taskID int64) (audit.ModelingStatus, int64, error) {
	var source string
	var mode string
	var expID int64
	var document []byte
	var hash sql.NullString
	var codeMapHash string
	err := q.QueryRowContext(ctx, `SELECT COALESCE(t.source_path,''), t.exploration_id, r.document, r.content_hash,t.task_mode,COALESCE((SELECT content_hash FROM audit_records WHERE task_id=t.id AND kind='code_map' ORDER BY revision DESC LIMIT 1),'')
FROM tasks t LEFT JOIN LATERAL (SELECT document,content_hash FROM audit_records WHERE task_id=t.id AND kind='threat_model' ORDER BY revision DESC LIMIT 1) r ON true WHERE t.id=$1`, taskID).Scan(&source, &expID, &document, &hash, &mode, &codeMapHash)
	if err != nil {
		return audit.ModelingStatus{}, 0, err
	}
	var model *audit.ThreatModel
	if len(document) > 0 {
		if audit.Digest(json.RawMessage(document)) != hash.String {
			return audit.ModelingStatus{}, 0, fmt.Errorf("威胁模型摘要不匹配")
		}
		model = &audit.ThreatModel{}
		if err = json.Unmarshal(document, model); err != nil {
			return audit.ModelingStatus{}, 0, err
		}
	}
	status := audit.AssessModeling(model, mode != audit.ModeCodeAudit && (mode == audit.ModeThreatModel || mode == audit.ModeFullAudit || strings.TrimSpace(source) != ""), "")
	status.TaskMode = mode
	if status.Required && model != nil && codeMapHash != "" && model.CodeMapHash != codeMapHash {
		status.State = "stale"
		status.Gaps = append(status.Gaps, "威胁模型未绑定当前代码地图")
	}
	return status, expID, nil
}

func (d *DB) ThreatModelingStatus(ctx context.Context, taskID int64) (audit.ModelingStatus, error) {
	s, _, err := modelingStatus(ctx, d, taskID)
	return s, err
}

func (s *ExplorationStore) ThreatModelingStatus(ctx context.Context, taskID int64, sourceRoot ...string) (audit.ModelingStatus, error) {
	if err := s.auditOwnership(ctx, taskID, 0); err != nil {
		return audit.ModelingStatus{}, err
	}
	status, err := s.db.ThreatModelingStatus(ctx, taskID)
	if err == nil && len(sourceRoot) > 0 {
		status = audit.RecheckModelingSource(ctx, sourceRoot[0], status)
	}
	return status, err
}

// EnsureThreatModeling is idempotent under the owning task lock. The protected
// phase is a visible goal in the SAME audit task, not a second billable task.
func (d *DB) EnsureThreatModeling(ctx context.Context, taskID int64, sourceRoot ...string) (status audit.ModelingStatus, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, taskID); err != nil {
			return err
		}
		var e error
		status, e = syncModelingGoalTx(ctx, tx, taskID, sourceRoot...)
		return e
	})
	return
}

func syncModelingGoalTx(ctx context.Context, tx *sql.Tx, taskID int64, sourceRoot ...string) (audit.ModelingStatus, error) {
	status, expID, err := modelingStatus(ctx, tx, taskID)
	if err != nil {
		return status, err
	}
	if !status.Required {
		// A source-backed standalone audit still needs a real delivery goal when
		// free text is empty, or deleting all goals could take the goalless shortcut.
		if status.TaskMode == audit.ModeCodeAudit {
			_, err = tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
SELECT $2,'goal','{"audit_phase":"code_audit_delivery","text":"独立代码审计交付：核对真实入口与权限，完成源码审计、证据链、反证、逐漏洞PoC、覆盖台账和报告；没有漏洞时如实交付检查范围与剩余缺口"}'::jsonb,'open','system'
FROM tasks t WHERE t.id=$1 AND COALESCE(t.source_path,'')<>''
AND NOT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$2 AND kind='goal')`, taskID, expID)
		}
		return status, err
	}
	if len(sourceRoot) > 0 {
		status = audit.RecheckModelingSource(ctx, sourceRoot[0], status)
	}
	state := "open"
	if status.State == "ready" {
		state = "met"
	}
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND origin='system' AND payload->>'audit_phase'=$2 ORDER BY id LIMIT 1`, expID, audit.ModelingPhase).Scan(&id)
	if err == sql.ErrNoRows {
		label := "威胁建模前置阶段：系统上下文、真实入口与权限、数据流、信任边界、安全控制、STRIDE 和未知项核验计划"
		if status.TaskMode == audit.ModeThreatModel {
			label = "独立威胁建模交付：系统上下文、真实入口与权限、数据流、信任边界、安全控制、STRIDE 和未知项核验计划"
		}
		err = tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin) VALUES($1,'goal',jsonb_build_object('audit_phase',$2::text,'text',$4::text),$3,'system') RETURNING id`, expID, audit.ModelingPhase, state, label).Scan(&id)
	} else if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET state=$2,completed_at=CASE WHEN $2='met' THEN COALESCE(completed_at,now()) ELSE NULL END,content_version=content_version+1 WHERE id=$1 AND state<>$2`, id, state)
	}
	if err != nil {
		return status, err
	}
	if status.TaskMode == audit.ModeThreatModel {
		return status, nil
	}
	// A model by itself must never be mistaken for completion of the full audit,
	// including source-backed tasks created with an empty free-text goal.
	_, err = tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
SELECT $1,'goal','{"text":"按入口和信任边界完成源码审计，核验威胁假设，交付可追溯证据、可复现 PoC、覆盖缺口及报告"}'::jsonb,'open','system'
WHERE NOT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND id<>$2)`, expID, id)
	return status, err
}
