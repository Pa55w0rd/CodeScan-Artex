package db

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func testLLMCallMetrics() LLMCallMetrics {
	first := time.Date(2026, 10, 30, 4, 0, 2, 0, time.UTC)
	ttft, decode, prefill, speed := 2000.0, 4000.0, 4000.0, 10.0
	return LLMCallMetrics{TimingMode: "streaming", FirstTokenAt: &first, TTFTMs: &ttft, DecodeMs: &decode, PrefillTokensPerSecond: &prefill, DecodeTokensPerSecond: &speed}
}

func TestLLMPerformanceMigrationPreservesLegacyUnknowns(t *testing.T) {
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
		if _, err = tx.Exec(`ALTER TABLE ` + item.table + ` DROP COLUMN timing_mode, DROP COLUMN first_token_at, DROP COLUMN ttft_ms, DROP COLUMN decode_ms, DROP COLUMN prefill_tokens_per_second, DROP COLUMN decode_tokens_per_second`); err != nil {
			t.Fatal(err)
		}
		var id int64
		if err = tx.QueryRow(`INSERT INTO ` + item.table + `(model,ts,latency_ms,input_tokens,output_tokens) VALUES('legacy','2025-01-01T00:00:00Z',321,100,20) RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err = tx.Exec(item.migration); err != nil {
				t.Fatal("migration not idempotent", err)
			}
		}
		var kept bool
		if err = tx.QueryRow(`SELECT timing_mode IS NULL AND first_token_at IS NULL AND ttft_ms IS NULL AND decode_ms IS NULL AND prefill_tokens_per_second IS NULL AND decode_tokens_per_second IS NULL AND ts='2025-01-01T00:00:00Z' AND latency_ms=321 AND input_tokens=100 AND output_tokens=20 FROM `+item.table+` WHERE id=$1`, id).Scan(&kept); err != nil || !kept {
			t.Fatal("legacy metrics fabricated or old data overwritten", item.table, err)
		}
	}
}

func TestLLMPerformanceRoundTripsUsageAndBodyRecords(t *testing.T) {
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
	id := fmt.Sprintf("performance-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, id)
	defer d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, id)
	metrics := testLLMCallMetrics()
	if err = d.InsertLLMUsage(&LLMUsage{TaskID: id, LLMCallMetrics: metrics, LatencyMs: 6000, InputTokens: 10000, OutputTokens: 41, CacheRead: 2000, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err = d.InsertLLMRecord(&LLMRecord{TaskID: id, LLMCallMetrics: metrics, LatencyMs: 6000, Status: "ok", RawResponse: "fixture"}); err != nil {
		t.Fatal(err)
	}
	calls, err := d.LLMCallsForTask(id, 0, 20)
	if err != nil || len(calls.Calls) != 1 {
		t.Fatal(calls, err)
	}
	rows, _, err := d.ListLLMRecords("", "", id, 0, 20)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	detail, err := d.GetLLMRecord(rows[0].ID)
	if err != nil || detail.RawResponse != "fixture" {
		t.Fatal(detail, err)
	}
	want, _ := json.Marshal(metrics)
	for _, got := range []LLMCallMetrics{calls.Calls[0].LLMCallMetrics, rows[0].LLMCallMetrics, detail.LLMCallMetrics} {
		if got.FirstTokenAt == nil || !got.FirstTokenAt.Equal(*metrics.FirstTokenAt) {
			t.Fatal("first output timestamp changed", got)
		}
		// PostgreSQL may return the same instant in the session's local zone.
		firstUTC := got.FirstTokenAt.UTC()
		got.FirstTokenAt = &firstUTC
		body, _ := json.Marshal(got)
		if string(body) != string(want) {
			t.Fatal("timing fields lost or changed", string(body), string(want))
		}
	}
	stats, err := d.TokenByModel(id)
	if err != nil || len(stats) != 1 || stats[0].Calls != 1 || stats[0].InputTokens != 10000 || stats[0].OutputTokens != 41 || stats[0].CacheReadTokens != 2000 {
		t.Fatal("performance recording changed token totals", stats, err)
	}
}
