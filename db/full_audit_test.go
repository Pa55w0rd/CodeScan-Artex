package db

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
)

func TestFullAuditMigrationPreservesOldModesAndIsIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("legacy migration fixture", "original goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Reconstruct the previous deployed constraint inside a rollback-only
	// transaction, then exercise the real startup schema twice.
	_, err = tx.Exec(`ALTER TABLE tasks DROP CONSTRAINT tasks_task_mode_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_task_mode_check CHECK(task_mode IN ('legacy_audit','code_audit','threat_modeling'))`)
	if err != nil {
		t.Fatal(err)
	}
	apply := func() {
		t.Helper()
		if err := applySchemaWithRetry(t.Context(), tx, func(time.Duration) {}); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	var mode, goal string
	if err = tx.QueryRow(`SELECT task_mode,goal FROM tasks WHERE id=$1`, task.ID).Scan(&mode, &goal); err != nil || mode != audit.ModeLegacy || goal != "original goal" {
		t.Fatal("migration rewrote old task", mode, goal, err)
	}
	var before, after int64
	if err = tx.QueryRow(`SELECT oid FROM pg_constraint WHERE conrelid='tasks'::regclass AND conname='tasks_task_mode_check'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`UPDATE tasks SET task_mode='full_audit' WHERE id=$1`, task.ID); err != nil {
		t.Fatal("new mode rejected after upgrade", err)
	}
	apply()
	var definition string
	if err = tx.QueryRow(`SELECT oid,pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='tasks'::regclass AND conname='tasks_task_mode_check'`).Scan(&after, &definition); err != nil || before != after || !strings.Contains(definition, "full_audit") {
		t.Fatal("schema rerun rebuilt or lost mode constraint", before, after, definition, err)
	}
}

func TestFullAuditRequiresModelEvenWithoutSourceMetadata(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("full audit guard", "", TaskCreateOptions{TaskMode: audit.ModeFullAudit})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	status, err := d.EnsureThreatModeling(t.Context(), task.ID)
	if err != nil || !status.Required || status.State != "pending" {
		t.Fatal("full audit silently downgraded", status, err)
	}
	input, err := d.LoadAuditDelivery(t.Context(), task.ID)
	if err != nil || !input.RequireModeling || input.TaskMode != audit.ModeFullAudit {
		t.Fatal(input, err)
	}
	var modelGoals, auditGoals int
	if err = d.QueryRow(`SELECT count(*) FILTER(WHERE payload->>'audit_phase'='threat_modeling'),count(*) FILTER(WHERE NOT(payload ? 'audit_phase')) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID).Scan(&modelGoals, &auditGoals); err != nil || modelGoals != 1 || auditGoals != 1 {
		t.Fatal("full audit has no follow-up audit goal", modelGoals, auditGoals, err)
	}
}
