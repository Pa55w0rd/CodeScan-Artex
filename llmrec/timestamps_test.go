package llmrec

import (
	"context"
	"errors"
	"iter"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

type timedProvider struct{ fail bool }

func (p timedProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	time.Sleep(15 * time.Millisecond)
	if p.fail {
		return llm.Message{}, "", llm.Usage{}, errors.New("fixture failure")
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("fixture")}}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func (p timedProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		time.Sleep(15 * time.Millisecond)
		if p.fail {
			yield(llm.StreamEvent{}, errors.New("fixture failure"))
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 7}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 3}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestRecorderTimestampsCoverStreamingAtomicAndFailedCalls(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err = pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if err = pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stream", "complete"} {
		for _, fail := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "_ok", true: "_error"}[fail], func(t *testing.T) {
				taskID := "timestamp-" + uuid.NewString()
				defer pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
				defer pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
				recorder := Wrap(timedProvider{fail: fail}, pg, "fixture", "fixture", "", "", func() bool { return true })
				ctx := WithTaskID(t.Context(), taskID)
				before := time.Now()
				if mode == "stream" {
					stream := recorder.Stream(ctx, llm.CompletionRequest{})
					time.Sleep(20 * time.Millisecond)
					before = time.Now() // a lazy stream starts when consumed
					for range stream {
					}
				} else {
					_, _, _, _ = recorder.Complete(ctx, llm.CompletionRequest{})
				}
				after := time.Now()
				page, err := pg.LLMCallsForTask(taskID, 0, 20)
				if err != nil || len(page.Calls) != 1 {
					t.Fatal("missing usage timestamp", page, err)
				}
				call := page.Calls[0]
				if call.StartedAt == nil || call.CompletedAt == nil || call.StartedAt.Before(before.Add(-time.Microsecond)) || call.CompletedAt.Before(*call.StartedAt) || call.CompletedAt.After(after.Add(time.Microsecond)) || call.LatencyMs < 15 {
					t.Fatal("invalid timing bounds", call)
				}
				wantStatus := "ok"
				if fail {
					wantStatus = "error"
				}
				if call.Status != wantStatus {
					t.Fatal("failure timing lost", call.Status)
				}
				wantMode := map[string]string{"stream": "streaming", "complete": "non_streaming"}[mode]
				if call.TimingMode != wantMode || call.FirstTokenAt != nil || call.TTFTMs != nil || call.PrefillTokensPerSecond != nil || call.DecodeTokensPerSecond != nil {
					t.Fatal("calls without visible output fabricated phase metrics", call)
				}
				records, total, err := pg.ListLLMRecords("", "", taskID, 0, 20)
				if err != nil || total != 1 || records[0].StartedAt == nil || records[0].CompletedAt == nil {
					t.Fatal("body recording timing lost", records, total, err)
				}
				record, err := pg.GetLLMRecord(records[0].ID)
				if err != nil || record.LatencyMs != call.LatencyMs || !record.StartedAt.Equal(*call.StartedAt) || !record.CompletedAt.Equal(*call.CompletedAt) {
					t.Fatal("body and usage timestamps disagree", record, call, err)
				}
			})
		}
	}
}
