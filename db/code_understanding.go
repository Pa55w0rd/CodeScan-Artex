package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/audit"
)

func (d *DB) CodeUnderstandingStatus(ctx context.Context, taskID int64, root string) (audit.CodeMapStatus, error) {
	var source string
	var raw []byte
	var hash sql.NullString
	var revision int
	err := d.QueryRowContext(ctx, `SELECT COALESCE(t.source_path,''),r.document,r.content_hash,
COALESCE((SELECT max(revision) FROM audit_records WHERE task_id=t.id),0)
FROM tasks t LEFT JOIN LATERAL (SELECT document,content_hash FROM audit_records WHERE task_id=t.id AND kind='code_map' ORDER BY revision DESC LIMIT 1) r ON true WHERE t.id=$1`, taskID).Scan(&source, &raw, &hash, &revision)
	if err != nil {
		return audit.CodeMapStatus{}, err
	}
	var m *audit.CodeMap
	if len(raw) > 0 {
		if audit.Digest(json.RawMessage(raw)) != hash.String {
			return audit.CodeMapStatus{}, fmt.Errorf("代码地图摘要不匹配")
		}
		m = &audit.CodeMap{}
		if err := json.Unmarshal(raw, m); err != nil {
			return audit.CodeMapStatus{}, err
		}
		m.Evidence = audit.VerifySources(root, m.Evidence)
	}
	var manifest *audit.SourceManifest
	if source != "" {
		manifest, err = audit.SnapshotSource(ctx, root)
		if err != nil {
			return audit.CodeMapStatus{}, err
		}
	}
	s := audit.AssessCodeMap(m, manifest, source != "")
	s.Revision = revision
	// The record hash identifies the stored document; re-verification must not
	// silently change that binding when evidence has gone stale.
	if hash.Valid {
		s.MapHash = hash.String
	}
	return s, nil
}

func (s *ExplorationStore) CodeUnderstandingStatus(ctx context.Context, taskID int64, root string) (audit.CodeMapStatus, error) {
	if err := s.auditOwnership(ctx, taskID, 0); err != nil {
		return audit.CodeMapStatus{}, err
	}
	return s.db.CodeUnderstandingStatus(ctx, taskID, root)
}

func (d *DB) EnsureCodeUnderstanding(ctx context.Context, taskID int64, root string) (audit.CodeMapStatus, error) {
	status, err := d.CodeUnderstandingStatus(ctx, taskID, root)
	if err != nil || !status.Required {
		return status, err
	}
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, taskID); err != nil {
			return err
		}
		state := "open"
		if status.State == "ready" {
			state = "met"
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
SELECT exploration_id,'goal','{"audit_phase":"code_understanding","text":"代码理解前置阶段：建立版本化代码地图，复核全部适用入口、路由挂载、权限、模块、依赖和未知边"}'::jsonb,$2,'system'
FROM tasks WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=tasks.exploration_id AND kind='goal' AND origin='system' AND payload->>'audit_phase'='code_understanding')`, taskID, state)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET state=$2,completed_at=CASE WHEN $2='met' THEN COALESCE(completed_at,now()) ELSE NULL END,content_version=content_version+1 WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1) AND kind='goal' AND origin='system' AND payload->>'audit_phase'='code_understanding' AND state<>$2`, taskID, state)
		return err
	})
	return status, err
}
