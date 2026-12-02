package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/audit"
)

// LoadAuditDelivery uses one repeatable-read snapshot for records, findings and
// report versions. It never changes findings' triage or independent verdicts.
func (d *DB) LoadAuditDelivery(ctx context.Context, taskID int64) (audit.DeliveryInput, error) {
	in := audit.DeliveryInput{Findings: []audit.DeliveryFinding{}}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return in, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, `SELECT task_mode,task_mode IN ('threat_modeling','full_audit') OR (COALESCE(source_path,'')<>'' AND task_mode<>'code_audit') FROM tasks WHERE id=$1`, taskID).Scan(&in.TaskMode, &in.RequireModeling); err != nil {
		return in, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(source_path,'')<>'' OR EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id=tasks.exploration_id AND kind='goal' AND origin='system' AND payload->>'audit_phase'='code_understanding') FROM tasks WHERE id=$1`, taskID).Scan(&in.RequireCodeMap); err != nil {
		return in, err
	}
	in.TaskRecords, err = AuditHistoryTx(ctx, tx, taskID, 0)
	if err != nil {
		return in, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1) AND kind='intent' AND state IN ('open','running')`, taskID).Scan(&in.ActiveIntents); err != nil {
		return in, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,COALESCE(node_id,0), COALESCE(report,''), evidence_version, report_evidence_version FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return in, err
	}
	for rows.Next() {
		var f audit.DeliveryFinding
		var report string
		var evidenceVersion, reportVersion int64
		if err = rows.Scan(&f.ID, &f.NodeID, &report, &evidenceVersion, &reportVersion); err != nil {
			rows.Close()
			return in, err
		}
		f.ReportFresh = strings.TrimSpace(report) != "" && evidenceVersion == reportVersion
		f.ReportExists = strings.TrimSpace(report) != ""
		f.EvidenceVersion, f.ReportEvidenceVersion = evidenceVersion, reportVersion
		in.Findings = append(in.Findings, f)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return in, err
	}
	for i := range in.Findings {
		rs, err := AuditHistoryTx(ctx, tx, 0, in.Findings[i].ID)
		if err != nil {
			return in, err
		}
		if r := audit.Summarize(rs).Case; r != nil {
			var c audit.Case
			if err = json.Unmarshal(r.Document, &c); err != nil {
				return in, err
			}
			in.Findings[i].Case = &c
		}
	}
	return in, tx.Commit()
}

func (s *ExplorationStore) AuditDelivery(ctx context.Context, taskID int64, sourceRoot string) (*audit.DeliveryGate, error) {
	if err := s.auditOwnership(ctx, taskID, 0); err != nil {
		return nil, err
	}
	in, err := s.db.LoadAuditDelivery(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return audit.InspectDelivery(ctx, sourceRoot, in)
}
