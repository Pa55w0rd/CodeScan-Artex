package llmrec

import (
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// streamTiming observes content, reasoning and tool-call output, never a role,
// usage-only frame, signature, empty delta or keepalive. An SSE event can contain
// multiple tokens: these are client arrival measurements, not engine timings.
type streamTiming struct {
	first        time.Time
	outputEvents int
}

func isOutputEvent(ev llm.StreamEvent) bool {
	switch ev.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return ev.Text != ""
	case llm.SEToolUseStart:
		return ev.ToolName != ""
	default:
		return false
	}
}

func (s *streamTiming) observe(at time.Time) {
	if s.first.IsZero() {
		s.first = at
	}
	s.outputEvents++
}

func (s streamTiming) metrics(start, end time.Time, usage llm.Usage, successful bool) db.LLMCallMetrics {
	m := db.LLMCallMetrics{TimingMode: "streaming"}
	if s.first.IsZero() || s.first.Before(start) || end.Before(s.first) {
		return m
	}
	m.FirstTokenAt = &s.first
	ttft := float64(s.first.Sub(start)) / float64(time.Millisecond)
	decode := float64(end.Sub(s.first)) / float64(time.Millisecond)
	m.TTFTMs, m.DecodeMs = &ttft, &decode
	// A failed/truncated response may only have partial usage; do not turn that
	// into a throughput number. Missing usage remains unknown, never zero speed.
	if !successful {
		return m
	}
	if ttft > 0 && usage.InputTokens > 0 && usage.CacheReadTokens >= 0 && usage.CacheReadTokens <= usage.InputTokens {
		// Norma normalizes InputTokens to include the cached subset for every
		// provider. Cached reads did not need prefill; cache writes still did.
		rate := float64(usage.InputTokens-usage.CacheReadTokens) * 1000 / ttft
		m.PrefillTokensPerSecond = &rate
	}
	if decode > 0 && usage.OutputTokens > 1 && s.outputEvents > 1 {
		// Reciprocal of client TPOT: exclude the first output token. The interval
		// includes network, buffering, consumer delay and the stream's final tail.
		// A single delivered chunk gives no observable decode cadence.
		rate := float64(usage.OutputTokens-1) * 1000 / decode
		m.DecodeTokensPerSecond = &rate
	}
	return m
}
