package db

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestGoalDecompositionRetryPreservesProgressAndRejectsStaleReceipt(t *testing.T) {
	d, task, _, _ := auditDBFixture(t)
	status, err := d.EnsureGoalDecomposition(t.Context(), task.ID)
	if err != nil || status.State != "pending" {
		t.Fatal(status, err)
	}
	first, err := d.BeginGoalDecomposition(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	status, err = d.FinishGoalDecomposition(t.Context(), task.ID, first.Attempts, nil, "fixture model_error", time.Now().Add(time.Minute))
	if err != nil || status.State != "retry_wait" || status.FallbackGoalID == 0 || status.Ready() {
		t.Fatal("failure falsely ready", status, err)
	}
	fallback := status.FallbackGoalID
	store := d.Exploration(task.ExplorationID)
	human, err := store.AddGoal(map[string]any{"text": "人工补充要求"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetNodeState(human, "met"); err != nil {
		t.Fatal(err)
	}
	second, err := d.BeginGoalDecomposition(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.FinishGoalDecomposition(t.Context(), task.ID, first.Attempts, []DecomposedGoal{{Text: "过期目标"}}, "", time.Time{}); err == nil {
		t.Fatal("stale attempt committed")
	}
	status, err = d.FinishGoalDecomposition(t.Context(), task.ID, second.Attempts, nil, "still unavailable", time.Now().Add(time.Minute))
	if err != nil || status.FallbackGoalID != fallback {
		t.Fatal("retry duplicated raw fallback", status, err)
	}
	third, err := d.BeginGoalDecomposition(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	status, err = d.FinishGoalDecomposition(t.Context(), task.ID, third.Attempts, []DecomposedGoal{{Text: "接口与权限清单"}, {Text: "接口与权限清单"}, {Text: "人工补充要求"}}, "", time.Time{})
	if err != nil || !status.Ready() || len(status.GoalIDs) != 2 {
		t.Fatal("valid goals not atomically committed/deduplicated", status, err)
	}
	if _, err = d.FinishGoalDecomposition(t.Context(), task.ID, third.Attempts, []DecomposedGoal{{Text: "重复提交"}}, "", time.Time{}); err == nil {
		t.Fatal("completed attempt submitted twice")
	}
	goals, err := store.ListByKind(KindGoal, 100)
	if err != nil || len(goals) != 3 {
		t.Fatal("existing goals lost or duplicate goals created", len(goals), err)
	}
	node, _ := store.GetNode(human)
	if node.State != "met" {
		t.Fatal("human progress overwritten")
	}
	if s, e := d.EnsureGoalDecomposition(t.Context(), task.ID); e != nil || s.State != "completed" || s.Attempts != 3 {
		t.Fatal("restart lost receipt", s, e)
	}
	// Constraint extraction may precede a failed model reply; replay is idempotent.
	c1, _ := store.AddConstraint("deny", "不修改源码", "goals")
	c2, _ := store.AddConstraint("deny", "不修改源码", "goals")
	if c1 <= 0 || c1 != c2 {
		t.Fatal("retry duplicated extracted constraints", c1, c2)
	}
}

func TestGoalDecompositionRecognizesOnlyProvenLegacyFallback(t *testing.T) {
	for _, proven := range []bool{false, true} {
		t.Run(fmt.Sprint(proven), func(t *testing.T) {
			d, task, _, _ := auditDBFixture(t)
			id, err := d.Exploration(task.ExplorationID).AddGoal(map[string]any{"text": task.Goal}, "system")
			if err != nil {
				t.Fatal(err)
			}
			if proven {
				_, err = d.Exec(`INSERT INTO server_logs(level,tag,text) VALUES('info','goals',$1)`, fmt.Sprintf("[goals] task %d: LLM 目标拆解无产出，回退为「原始目标作为单目标」", task.ID))
				if err != nil {
					t.Fatal(err)
				}
			}
			s, err := d.EnsureGoalDecomposition(t.Context(), task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if proven && (s.State != "pending" || s.FallbackGoalID != id) {
				t.Fatal("failed bootstrap was skipped again", s)
			}
			if !proven && s.State != "not_required" {
				t.Fatal("prepared goal was resplit without evidence", s)
			}
		})
	}
}

func TestGoalDecompositionArchiveRestoresReceiptAndLegacyDefault(t *testing.T) {
	d, task, _, _ := auditDBFixture(t)
	status := GoalDecomposition{State: "retry_wait", Attempts: 2, LastError: "fixture", NextRetryAt: time.Now().UTC().Truncate(time.Second)}
	raw, _ := json.Marshal(status)
	if _, err := d.Exec(`UPDATE tasks SET goal_decomposition=$2 WHERE id=$1`, task.ID, string(raw)); err != nil {
		t.Fatal(err)
	}
	var taskJSON []byte
	if err := d.QueryRow(`SELECT row_to_json(t) FROM tasks t WHERE id=$1`, task.ID).Scan(&taskJSON); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	_ = json.Unmarshal(taskJSON, &row)
	for _, legacy := range []bool{false, true} {
		if legacy {
			delete(row, "goal_decomposition")
		}
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = restoreTaskStub(tx, row, task.ID, 0); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		got, err := d.GoalDecompositionStatus(t.Context(), task.ID)
		if err != nil || (!legacy && (got.State != "retry_wait" || got.Attempts != 2)) || (legacy && got.State != "") {
			t.Fatal("archive receipt/default lost", legacy, got, err)
		}
	}
}
