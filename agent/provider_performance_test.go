package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

func TestPerformanceHTTPStreamKeepsMetricsWithoutBodyRecording(t *testing.T) {
	pg := testDB(t)
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Stream bool }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10000,"completion_tokens":41,"prompt_tokens_details":{"cached_tokens":2000}}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n: heartbeat\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"reason\"}}]}\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\n")
		io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10000,\"completion_tokens\":41,\"prompt_tokens_details\":{\"cached_tokens\":2000}}}\n\ndata: [DONE]\n\n")
		w.(http.Flusher).Flush()
	}))
	defer srv.Close()
	inner, err := (Config{Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "fixture", Model: "fixture"}).NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	for _, streaming := range []bool{false, true} {
		for _, bodies := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream_%t_bodies_%t", streaming, bodies), func(t *testing.T) {
				id := "http-performance-" + uuid.NewString()
				defer pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, id)
				defer pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, id)
				recorder := llmrec.Wrap(inner, pg, "fixture", "fixture", "", "", func() bool { return bodies })
				ctx := llmrec.WithTaskID(t.Context(), id)
				if streaming {
					for _, err := range recorder.Stream(ctx, llm.CompletionRequest{MaxTokens: 64}) {
						if err != nil {
							t.Fatal(err)
						}
					}
				} else if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{MaxTokens: 64}); err != nil {
					t.Fatal(err)
				}
				page, err := pg.LLMCallsForTask(id, 0, 20)
				if err != nil || len(page.Calls) != 1 {
					t.Fatal(page, err)
				}
				call := page.Calls[0]
				if call.Status != "ok" || call.InputTokens != 10000 || call.OutputTokens != 41 || call.CacheRead != 2000 {
					t.Fatal("usage or result changed", call)
				}
				if streaming {
					if call.TimingMode != "streaming" || call.TTFTMs == nil || *call.TTFTMs < 25 || call.DecodeMs == nil || *call.DecodeMs < 25 || call.FirstTokenAt == nil || call.FirstTokenAt.Before(*call.StartedAt) || call.PrefillTokensPerSecond == nil || call.DecodeTokensPerSecond == nil {
						t.Fatal("metadata/heartbeat recorded as first token or metrics missing", call)
					}
					if *call.PrefillTokensPerSecond != 8000*1000 / *call.TTFTMs || *call.DecodeTokensPerSecond != 40*1000 / *call.DecodeMs {
						t.Fatal("throughput formula differs from documented client estimate", call)
					}
				} else if call.TimingMode != "non_streaming" || call.TTFTMs != nil || call.FirstTokenAt != nil || call.PrefillTokensPerSecond != nil || call.DecodeTokensPerSecond != nil {
					t.Fatal("non-streaming timing fabricated", call)
				}
				records, total, err := pg.ListLLMRecords("", "", id, 0, 20)
				if err != nil || total != map[bool]int{false: 0, true: 1}[bodies] {
					t.Fatal("body toggle affected metrics", total, err)
				}
				if bodies {
					record, err := pg.GetLLMRecord(records[0].ID)
					if err != nil {
						t.Fatal(err)
					}
					want, _ := json.Marshal(call.LLMCallMetrics)
					got, _ := json.Marshal(record.LLMCallMetrics)
					if string(want) != string(got) {
						t.Fatal("body and metering phase timings disagree", string(got), string(want))
					}
				}
			})
		}
	}
}
