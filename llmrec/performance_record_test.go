package llmrec

import (
	"context"
	"errors"
	"iter"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

type interruptedOutputProvider struct {
	completeProvider
	fail bool
}

func (p interruptedOutputProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100}},
			{Type: llm.SEThinkingDelta, Text: "reasoning"},
			{Type: llm.SETextDelta, Text: "answer"},
			{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 8}},
		} {
			if !yield(ev, nil) {
				return
			}
		}
		if p.fail {
			yield(llm.StreamEvent{}, errors.New("fixture stream interrupted"))
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestPerformanceFailedAndStoppedStreamsKeepTTFTWithoutFalseRates(t *testing.T) {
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
	for _, mode := range []string{"provider_error", "consumer_stop", "terminal_stop"} {
		t.Run(mode, func(t *testing.T) {
			id := "interrupted-performance-" + uuid.NewString()
			defer pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, id)
			recorder := Wrap(interruptedOutputProvider{fail: mode == "provider_error"}, pg, "fixture", "fixture", "", "", func() bool { return false })
			for ev, err := range recorder.Stream(WithTaskID(t.Context(), id), llm.CompletionRequest{}) {
				if err != nil {
					break
				}
				if mode == "consumer_stop" && ev.Type == llm.SETextDelta || mode == "terminal_stop" && ev.Type == llm.SEMessageStop {
					break
				}
			}
			page, err := pg.LLMCallsForTask(id, 0, 20)
			if err != nil || len(page.Calls) != 1 {
				t.Fatal(page, err)
			}
			call := page.Calls[0]
			if call.TTFTMs == nil || call.FirstTokenAt == nil || call.DecodeMs == nil || call.TimingMode != "streaming" {
				t.Fatal("lost first-output timing on stopped stream", call)
			}
			if mode == "terminal_stop" {
				if call.Status != "ok" || call.InputTokens != 100 || call.OutputTokens != 8 {
					t.Fatal("terminal frame stop misclassified as interrupted", call)
				}
			} else if call.Status != "error" || call.PrefillTokensPerSecond != nil || call.DecodeTokensPerSecond != nil {
				t.Fatal("failed/truncated usage produced a throughput value", call)
			}
		})
	}
}
