package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// GoalDecomposition is a host receipt, independent of the presence of goal nodes.
// It is stored on the task so archive/restore and process restarts preserve it.
type GoalDecomposition struct {
	State          string    `json:"state"`
	Attempts       int       `json:"attempts"`
	FallbackGoalID int64     `json:"fallback_goal_id,omitempty"`
	GoalIDs        []int64   `json:"goal_ids,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	NextRetryAt    time.Time `json:"next_retry_at,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

func (s GoalDecomposition) Ready() bool {
	// An empty receipt is a legacy task, not permission to invent a completed
	// decomposition. The Server initializes it before admitting execution.
	return s.State == "" || s.State == "completed" || s.State == "not_required"
}

func (d *DB) GoalDecompositionStatus(ctx context.Context, taskID int64) (s GoalDecomposition, err error) {
	var raw []byte
	err = d.QueryRowContext(ctx, `SELECT goal_decomposition FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&raw)
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	return
}

func (s *ExplorationStore) GoalDecompositionStatus(ctx context.Context, taskID int64) (GoalDecomposition, error) {
	if err := s.auditOwnership(ctx, taskID, 0); err != nil {
		return GoalDecomposition{}, err
	}
	return s.db.GoalDecompositionStatus(ctx, taskID)
}

func writeGoalDecomposition(ctx context.Context, tx *sql.Tx, taskID int64, s GoalDecomposition) error {
	s.UpdatedAt = time.Now().UTC()
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE tasks SET goal_decomposition=$2 WHERE id=$1`, taskID, string(raw))
	return err
}

// EnsureGoalDecomposition initializes new tasks and repairs only provable legacy
// fallbacks. Prepared human goals and old successful decompositions are retained.
// Reads from UI use GoalDecompositionStatus and never initialize execution.
func (d *DB) EnsureGoalDecomposition(ctx context.Context, taskID int64) (s GoalDecomposition, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if e := LockTaskEvidenceTx(tx, taskID); e != nil {
			return e
		}
		var raw []byte
		var goal string
		var mode string
		var expID int64
		if e := tx.QueryRowContext(ctx, `SELECT goal_decomposition,goal,exploration_id,task_mode FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&raw, &goal, &expID, &mode); e != nil {
			return e
		}
		if e := json.Unmarshal(raw, &s); e != nil {
			return e
		}
		if s.State != "" {
			return nil
		}
		goal = strings.TrimSpace(goal)
		if goal == "" || mode == "threat_modeling" {
			s.State = "not_required"
		} else {
			var count, submitted int
			var fallback int64
			if e := tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE origin='goals'),COALESCE(min(id) FILTER (WHERE origin='system' AND payload->>'text'=$2),0)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND NOT(payload ? 'audit_phase')`, expID, goal).Scan(&count, &submitted, &fallback); e != nil {
				return e
			}
			var legacyFallback bool
			if fallback > 0 {
				if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM server_logs WHERE text=$1)`, fmt.Sprintf("[goals] task %d: LLM 目标拆解无产出，回退为「原始目标作为单目标」", taskID)).Scan(&legacyFallback); e != nil {
					return e
				}
			}
			switch {
			case submitted > 0:
				s.State = "completed"
			case count == 0 || legacyFallback:
				s.State = "pending"
				s.FallbackGoalID = fallback
				if legacyFallback {
					s.LastError = "历史目标拆解失败，原始要求已保留，等待补做"
				}
			default:
				s.State = "not_required" // explicitly prepared goals; do not resplit
			}
		}
		return writeGoalDecomposition(ctx, tx, taskID, s)
	})
	return
}

func (d *DB) BeginGoalDecomposition(ctx context.Context, taskID int64) (s GoalDecomposition, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if e := LockTaskEvidenceTx(tx, taskID); e != nil {
			return e
		}
		var raw []byte
		if e := tx.QueryRowContext(ctx, `SELECT goal_decomposition FROM tasks WHERE id=$1`, taskID).Scan(&raw); e != nil {
			return e
		}
		if e := json.Unmarshal(raw, &s); e != nil {
			return e
		}
		if s.Ready() {
			return fmt.Errorf("目标拆解已就绪，无需重复执行")
		}
		s.State, s.LastError, s.NextRetryAt = "running", "", time.Time{}
		s.Attempts++
		return writeGoalDecomposition(ctx, tx, taskID, s)
	})
	return
}

type DecomposedGoal struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// FinishGoalDecomposition commits a complete attempt exactly once. The raw goal
// remains an umbrella requirement; existing goals, IDs, edges and work survive.
// A stale or cancelled attempt cannot overwrite a newer host receipt.
func (d *DB) FinishGoalDecomposition(ctx context.Context, taskID int64, attempt int, goals []DecomposedGoal, failure string, retryAt time.Time) (s GoalDecomposition, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if e := LockTaskEvidenceTx(tx, taskID); e != nil {
			return e
		}
		var raw []byte
		var goal string
		var expID int64
		if e := tx.QueryRowContext(ctx, `SELECT goal_decomposition,goal,exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&raw, &goal, &expID); e != nil {
			return e
		}
		if e := json.Unmarshal(raw, &s); e != nil {
			return e
		}
		if s.Attempts != attempt || s.State != "running" {
			return fmt.Errorf("目标拆解回执已变化，拒绝过期结果")
		}
		if failure != "" || len(goals) == 0 {
			if failure == "" {
				failure = "模型未提交有效目标"
			}
			s.State, s.LastError, s.NextRetryAt = "retry_wait", failure, retryAt.UTC()
			if s.FallbackGoalID == 0 && strings.TrimSpace(goal) != "" {
				if e := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin) VALUES($1,'goal',jsonb_build_object('text',$2::text),'open','system') RETURNING id`, expID, strings.TrimSpace(goal)).Scan(&s.FallbackGoalID); e != nil {
					return e
				}
			}
			if s.FallbackGoalID > 0 {
				if _, e := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=payload||'{"decomposition_fallback":true}'::jsonb WHERE id=$1 AND exploration_id=$2 AND kind='goal' AND origin='system'`, s.FallbackGoalID, expID); e != nil {
					return e
				}
			}
		} else {
			seen := map[string]bool{}
			s.GoalIDs = nil
			for _, g := range goals {
				text := strings.TrimSpace(g.Text)
				if text == "" || seen[text] {
					continue
				}
				seen[text] = true
				var id int64
				e := tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND payload->>'text'=$2 AND NOT(payload ? 'audit_phase') ORDER BY id LIMIT 1`, expID, text).Scan(&id)
				if e == sql.ErrNoRows {
					g.Text, g.VulnClass = text, strings.TrimSpace(g.VulnClass)
					payload, _ := json.Marshal(g)
					e = tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin) VALUES($1,'goal',$2,'open','goals') RETURNING id`, expID, string(payload)).Scan(&id)
				}
				if e != nil {
					return e
				}
				s.GoalIDs = append(s.GoalIDs, id)
				if s.FallbackGoalID > 0 && s.FallbackGoalID != id {
					if _, e = tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,'spawns',$3) ON CONFLICT DO NOTHING`, expID, s.FallbackGoalID, id); e != nil {
						return e
					}
				}
			}
			if len(s.GoalIDs) == 0 {
				return fmt.Errorf("目标拆解结果为空")
			}
			s.State, s.LastError, s.NextRetryAt = "completed", "", time.Time{}
		}
		// Keep the original root lineage for both fallback and decomposed goals.
		ids := append(append([]int64{}, s.GoalIDs...), s.FallbackGoalID)
		for _, id := range ids {
			if id <= 0 {
				continue
			}
			if _, e := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
SELECT $1,id,'spawns',$2 FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1 ON CONFLICT DO NOTHING`, expID, id); e != nil {
				return e
			}
		}
		return writeGoalDecomposition(ctx, tx, taskID, s)
	})
	return
}
