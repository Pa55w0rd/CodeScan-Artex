package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// PlannerProgress is task-local persisted state, not a model's claimed output.
type PlannerProgress struct {
	OpenGoals     int   `json:"open_goals"`
	ActiveIntents int   `json:"active_intents"`
	LatestIntent  int64 `json:"latest_intent_id"`
	LatestFinding int64 `json:"latest_finding_node_id"`
	LatestFact    int64 `json:"latest_fact_id"`
	AuditRevision int   `json:"audit_revision"`
	LatestAudit   int64 `json:"latest_audit_record_id"`
}

func (s *ExplorationStore) PlannerProgress(ctx context.Context) (PlannerProgress, error) {
	var p PlannerProgress
	err := s.db.QueryRowContext(ctx, `SELECT
count(*) FILTER (WHERE kind='goal' AND state='open'),
count(*) FILTER (WHERE kind='intent' AND state IN ('open','running')),
coalesce(max(id) FILTER (WHERE kind='intent' AND state<>'deleted'),0),
coalesce(max(id) FILTER (WHERE kind='finding'),0),
coalesce(max(id) FILTER (WHERE kind='fact' AND state<>'origin'),0),
coalesce((SELECT max(a.revision) FROM audit_records a JOIN tasks t ON t.id=a.task_id WHERE t.exploration_id=$1),0),
coalesce((SELECT max(a.id) FROM audit_records a LEFT JOIN findings f ON f.id=a.finding_id JOIN tasks t ON t.id=coalesce(a.task_id,f.task_id) WHERE t.exploration_id=$1),0)
FROM exploration_nodes WHERE exploration_id=$1`, s.expID).
		Scan(&p.OpenGoals, &p.ActiveIntents, &p.LatestIntent, &p.LatestFinding, &p.LatestFact, &p.AuditRevision, &p.LatestAudit)
	return p, err
}

func (p PlannerProgress) AdvancedSince(before PlannerProgress) bool {
	return p.OpenGoals < before.OpenGoals || p.ActiveIntents > 0 || p.LatestIntent > before.LatestIntent ||
		p.LatestFinding > before.LatestFinding || p.LatestAudit > before.LatestAudit || p.AuditRevision > before.AuditRevision
}

// Count consecutive failed planner model runs, including pre-checkpoint records.
// Persisted activity survives restarts; a successful run or another failure type
// breaks the streak. User interruptions never count as provider failures.
func (s *ExplorationStore) PlannerModelErrorStreak(ctx context.Context, roles ...string) (int, error) {
	role := "planner"
	if len(roles) > 0 {
		role = roles[0]
	}
	rows, err := s.db.QueryContext(ctx, `SELECT is_error,metadata,coalesce(detail,'') FROM activity WHERE exploration_id=$1 AND worker=$2 AND kind='result' ORDER BY id DESC LIMIT 3`, s.expID, role)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var failed bool
		var raw []byte
		var detail string
		if err := rows.Scan(&failed, &raw, &detail); err != nil {
			return 0, err
		}
		var meta struct {
			Checkpoint struct {
				Reason string `json:"reason"`
			} `json:"run_checkpoint"`
		}
		_ = json.Unmarshal(raw, &meta)
		modelError := meta.Checkpoint.Reason == "model_error"
		if meta.Checkpoint.Reason == "" {
			modelError = strings.Contains(detail, "**终态**: `model_error`")
		}
		if !failed || !modelError {
			break
		}
		count++
	}
	return count, rows.Err()
}

func (s *ExplorationStore) FoundationRevision(ctx context.Context, role string) (int, error) {
	kind := "code_map"
	if role == "threatmodeler" {
		kind = "threat_model"
	}
	var revision int
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(max(a.revision),0) FROM audit_records a JOIN tasks t ON t.id=a.task_id WHERE t.exploration_id=$1 AND a.kind=$2`, s.expID, kind).Scan(&revision)
	return revision, err
}

func (s *ExplorationStore) FoundationCheckpoint(ctx context.Context, role string) (json.RawMessage, error) {
	var raw json.RawMessage
	err := s.db.QueryRowContext(ctx, `SELECT metadata->'run_checkpoint' FROM activity WHERE exploration_id=$1 AND worker=$2 AND kind='result' AND metadata ? 'run_checkpoint' ORDER BY id DESC LIMIT 1`, s.expID, role).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return raw, err
}

// FailedFoundationSubmission pairs the last attempted save with its real tool
// receipt. A later successful map supersedes it. It is recovery input, never a
// saved audit record or a reason to bypass validation/CAS.
func (s *ExplorationStore) FailedFoundationSubmission(ctx context.Context) (int64, json.RawMessage, string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.detail,COALESCE(r.detail,r.summary,'上轮保存未产生完整回执'),COALESCE((SELECT max(ar.revision) FROM audit_records ar JOIN tasks t ON t.id=ar.task_id WHERE t.exploration_id=$1 AND ar.kind='code_map'),0)
 FROM activity a
 LEFT JOIN LATERAL (SELECT detail,summary,is_error FROM activity r WHERE r.exploration_id=$1 AND r.worker='codeanalyst' AND r.kind='tool_result' AND r.tool_use_id=a.tool_use_id AND r.id>a.id
 AND r.id<COALESCE((SELECT min(n.id) FROM activity n WHERE n.exploration_id=$1 AND n.worker='codeanalyst' AND n.kind='tool_use' AND n.tool_use_id=a.tool_use_id AND n.id>a.id),9223372036854775807)
 ORDER BY r.id LIMIT 1) r ON true
 WHERE a.exploration_id=$1 AND a.worker='codeanalyst' AND a.kind='tool_use' AND a.tool='save_code_map'
 AND COALESCE(r.is_error,true) AND octet_length(a.detail)<=4194304
 
 ORDER BY a.id DESC LIMIT 8`, s.expID)
	if err != nil {
		return 0, nil, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw, detail string
		var mapRevision int
		if err = rows.Scan(&id, &raw, &detail, &mapRevision); err != nil {
			return 0, nil, "", err
		}
		var args struct {
			Expected  *int            `json:"expected_revision"`
			Patch     json.RawMessage `json:"map_patch"`
			PatchPath string          `json:"map_patch_path"`
			Path      string          `json:"map_path"`
		}
		if json.Unmarshal([]byte(raw), &args) != nil {
			continue
		}
		if args.Expected != nil && mapRevision > *args.Expected {
			continue
		}
		patch := strings.TrimSpace(string(args.Patch))
		if !(len(patch) > 0 && patch[0] == '{') && strings.TrimSpace(args.PatchPath) == "" && strings.TrimSpace(args.Path) == "" {
			continue
		}
		return id, json.RawMessage(raw), detail, nil
	}
	return 0, nil, "", rows.Err()
}
