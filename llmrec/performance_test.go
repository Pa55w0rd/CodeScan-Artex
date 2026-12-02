package llmrec

import (
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestPerformanceMetricsUseTokenUsageAndExcludeCachedInput(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	timing := streamTiming{}
	timing.observe(start.Add(2 * time.Second))
	timing.observe(start.Add(3 * time.Second))
	got := timing.metrics(start, start.Add(6*time.Second), llm.Usage{InputTokens: 10000, CacheReadTokens: 2000, CacheWriteTokens: 1000, OutputTokens: 41}, true)
	if got.TimingMode != "streaming" || got.FirstTokenAt == nil || !got.FirstTokenAt.Equal(start.Add(2*time.Second)) || got.TTFTMs == nil || *got.TTFTMs != 2000 || got.DecodeMs == nil || *got.DecodeMs != 4000 {
		t.Fatal("client phase timings incorrect", got)
	}
	if got.PrefillTokensPerSecond == nil || *got.PrefillTokensPerSecond != 4000 || got.DecodeTokensPerSecond == nil || *got.DecodeTokensPerSecond != 10 {
		t.Fatal("rates counted cached reads or stream events as tokens", got)
	}
	for _, test := range []struct {
		name    string
		timing  streamTiming
		usage   llm.Usage
		success bool
		first   bool
		prefill bool
		decode  bool
	}{
		{"no_output", streamTiming{}, llm.Usage{InputTokens: 20, OutputTokens: 4}, true, false, false, false},
		{"failed_partial", timing, llm.Usage{InputTokens: 20, OutputTokens: 4}, false, true, false, false},
		{"usage_missing", timing, llm.Usage{}, true, true, false, false},
		{"one_output_token", timing, llm.Usage{InputTokens: 20, OutputTokens: 1}, true, true, true, false},
		{"one_output_chunk", streamTiming{first: timing.first, outputEvents: 1}, llm.Usage{InputTokens: 20, OutputTokens: 40}, true, true, true, false},
		{"invalid_cache_count", timing, llm.Usage{InputTokens: 20, CacheReadTokens: 21, OutputTokens: 4}, true, true, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := test.timing.metrics(start, start.Add(6*time.Second), test.usage, test.success)
			if (m.TTFTMs != nil) != test.first || (m.PrefillTokensPerSecond != nil) != test.prefill || (m.DecodeTokensPerSecond != nil) != test.decode {
				t.Fatal("fabricated unavailable metrics", m)
			}
		})
	}
	// Immediate output and zero decode intervals must not divide by zero.
	zero := streamTiming{first: start, outputEvents: 2}.metrics(start, start, llm.Usage{InputTokens: 20, OutputTokens: 4}, true)
	if zero.TTFTMs == nil || *zero.TTFTMs != 0 || zero.PrefillTokensPerSecond != nil || zero.DecodeTokensPerSecond != nil {
		t.Fatal("invalid zero-duration metrics", zero)
	}
}

func TestPerformanceTTFTIgnoresMetadataAndIncludesReasoningAndTools(t *testing.T) {
	for _, ev := range []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 9}}, {Type: llm.SEMessageStop}, {Type: llm.SEThinkingSignature, Text: "sig"}, {Type: llm.SETextDelta}, {Type: llm.SEThinkingDelta}, {Type: llm.SEToolUseStart, ToolID: "id"}} {
		if isOutputEvent(ev) {
			t.Fatal("metadata counted as output", ev.Type)
		}
	}
	for _, ev := range []llm.StreamEvent{{Type: llm.SETextDelta, Text: " "}, {Type: llm.SEThinkingDelta, Text: "reason"}, {Type: llm.SEToolUseStart, ToolName: "Read"}, {Type: llm.SEToolInputJSON, Text: "{}"}} {
		if !isOutputEvent(ev) {
			t.Fatal("meaningful output ignored", ev.Type)
		}
	}
}
