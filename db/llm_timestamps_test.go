package db

import (
	"fmt"
	"testing"
	"time"
)

func TestLLMTimestampMigrationsPreserveUnknownLegacyTimes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, item := range []struct{ table, migration string }{{"llm_usage", llmUsageMigrate}, {"llm_records", llmRecordsMigrate}} {
		if _, err = tx.Exec(`ALTER TABLE ` + item.table + ` DROP COLUMN started_at, DROP COLUMN completed_at`); err != nil {
			t.Fatal(err)
		}
		var id int64
		if err = tx.QueryRow(`INSERT INTO ` + item.table + `(model,ts,latency_ms) VALUES('legacy','2025-01-01T00:00:00Z',123) RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err = tx.Exec(item.migration); err != nil {
				t.Fatal("migration not idempotent", item.table, err)
			}
		}
		var unknown bool
		if err = tx.QueryRow(`SELECT started_at IS NULL AND completed_at IS NULL AND ts='2025-01-01T00:00:00Z' AND latency_ms=123 FROM `+item.table+` WHERE id=$1`, id).Scan(&unknown); err != nil || !unknown {
			t.Fatal("legacy timestamp fabricated or overwritten", item.table, unknown, err)
		}
	}
}

func TestLLMRequestTimelineScopesPaginatesAndKeepsTokenTotals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("timeline-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id IN ($1,$2)`, id, id+"-other")
	start := time.Now().UTC().Truncate(time.Microsecond)
	end := start.Add(time.Second)
	for _, usage := range []LLMUsage{{TaskID: id, Model: "fixture", InputTokens: 7, Status: "ok"}, {TaskID: id, Model: "fixture", InputTokens: 11, Status: "error", StartedAt: &start, CompletedAt: &end, LatencyMs: 1000}, {TaskID: id + "-other", Model: "private", InputTokens: 99}} {
		if err = d.InsertLLMUsage(&usage); err != nil {
			t.Fatal(err)
		}
	}
	first, err := d.LLMCallsForTask(id, 0, 1)
	if err != nil || first.Total != 2 || len(first.Calls) != 1 || first.Calls[0].StartedAt == nil || first.Calls[0].Model != "fixture" {
		t.Fatal("wrong timeline page or cross-task data", first, err)
	}
	second, err := d.LLMCallsForTask(id, 1, 1)
	if err != nil || len(second.Calls) != 1 || second.Calls[0].StartedAt != nil || second.Calls[0].RecordedAt.IsZero() || first.Calls[0].ID <= second.Calls[0].ID {
		t.Fatal("legacy timing hidden or pagination unstable", second, err)
	}
	bounded, err := d.LLMCallsForTask(id, -5, 9999)
	if err != nil || bounded.Page != 0 || bounded.Size != 100 || len(bounded.Calls) != 2 {
		t.Fatal("unbounded pagination", bounded, err)
	}
	stats, err := d.TokenByModel(id)
	if err != nil || len(stats) != 1 || stats[0].Calls != 2 || stats[0].InputTokens != 18 {
		t.Fatal("timing changed token accounting", stats, err)
	}
}
