package db

import "time"

// LLMCallMetrics contains nullable, per-call client timings. Missing values are
// intentional for legacy/non-streaming calls and for unknown token usage.
// Throughputs are estimates, not server-side prefill/decode measurements.
type LLMCallMetrics struct {
	TimingMode             string     `json:"timing_mode,omitempty"`
	FirstTokenAt           *time.Time `json:"first_token_at,omitempty"`
	TTFTMs                 *float64   `json:"ttft_ms,omitempty"`
	DecodeMs               *float64   `json:"decode_ms,omitempty"`
	PrefillTokensPerSecond *float64   `json:"prefill_tokens_per_second,omitempty"`
	DecodeTokensPerSecond  *float64   `json:"decode_tokens_per_second,omitempty"`
}

// LLMUsageCall is a body-free timeline entry. RecordedAt retains the historical
// insertion timestamp; nil start/end timestamps identify legacy rows honestly.
type LLMUsageCall struct {
	ID         int64     `json:"id"`
	RecordedAt time.Time `json:"recorded_at"`
	LLMUsage
}

type LLMUsagePage struct {
	Calls []LLMUsageCall `json:"calls"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"size"`
}

func (d *DB) LLMCallsForTask(taskID string, page, size int) (LLMUsagePage, error) {
	page = min(max(page, 0), 1_000_000)
	if size <= 0 {
		size = 20
	}
	size = min(size, 100)
	out := LLMUsagePage{Calls: []LLMUsageCall{}, Page: page, Size: size}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, taskID).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := d.Query(`SELECT id,ts,started_at,completed_at,COALESCE(task_id,''),COALESCE(exploration_id,0),COALESCE(worker,''),COALESCE(model,''),COALESCE(profile_name,''),COALESCE(latency_ms,0),input_tokens,output_tokens,cache_read,cache_write,COALESCE(status,''),COALESCE(timing_mode,''),first_token_at,ttft_ms,decode_ms,prefill_tokens_per_second,decode_tokens_per_second
FROM llm_usage WHERE task_id=$1 ORDER BY id DESC LIMIT $2 OFFSET $3`, taskID, size, int64(page)*int64(size))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c LLMUsageCall
		if err := rows.Scan(&c.ID, &c.RecordedAt, &c.StartedAt, &c.CompletedAt, &c.TaskID, &c.ExplorationID, &c.Worker, &c.Model, &c.ProfileName, &c.LatencyMs, &c.InputTokens, &c.OutputTokens, &c.CacheRead, &c.CacheWrite, &c.Status, &c.TimingMode, &c.FirstTokenAt, &c.TTFTMs, &c.DecodeMs, &c.PrefillTokensPerSecond, &c.DecodeTokensPerSecond); err != nil {
			return out, err
		}
		out.Calls = append(out.Calls, c)
	}
	return out, rows.Err()
}
