package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// Preserve malformed model-save arguments before Norma's accumulator and
// eager executor silently replace them with {}. No raw source is logged.
// Usage/text events interleaved by compatible gateways are deferred until the
// tool's JSON is complete, so they cannot prematurely finalize the tool call.
type auditInputProvider struct{ llm.Provider }

func invalidInputMarker(raw string, total int, reason string) string {
	h := sha256.Sum256([]byte(raw))
	b, _ := json.Marshal(map[string]any{invalidAuditJSONKey: map[string]any{"reason": reason, "bytes": total, "captured_sha256": hex.EncodeToString(h[:])}})
	return string(b)
}

func (p *auditInputProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, usage, err := p.Provider.Complete(ctx, req)
	if err != nil {
		return msg, stop, usage, err
	}
	for i := range msg.Content {
		block := &msg.Content[i]
		if block.Type != llm.BlockToolUse || !guardedInputTool(block.Name) {
			continue
		}
		raw := string(block.Input)
		var reason string
		switch {
		case len(raw) > maxModelInput:
			reason = "参数超过 4 MiB"
		case strings.TrimSpace(raw) == "":
			reason = "未收到参数 JSON；可能是未输出参数或网关未传递"
		case !json.Valid(block.Input):
			reason = "参数 JSON 不完整或语法错误，可能被输出上限截断"
		}
		if reason != "" {
			captured := raw
			if len(captured) > maxModelInput {
				captured = captured[:maxModelInput]
			}
			block.Input = json.RawMessage(invalidInputMarker(captured, len(raw), reason))
		}
	}
	return msg, stop, usage, nil
}

func (p *auditInputProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		pending := false
		var input strings.Builder
		var deferred []llm.StreamEvent
		total := 0
		flush := func(reason string) bool {
			if !pending {
				return true
			}
			pending = false
			raw := input.String()
			if reason == "" {
				switch {
				case total > maxModelInput:
					reason = "参数超过 4 MiB"
				case strings.TrimSpace(raw) == "":
					reason = "未收到参数 JSON 片段；可能是未输出参数或网关未传递"
				case !json.Valid([]byte(raw)):
					reason = "参数 JSON 不完整或语法错误，可能被输出上限截断"
				}
			}
			if reason != "" {
				raw = invalidInputMarker(raw, total, reason)
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: raw}, nil) {
				return false
			}
			for _, ev := range deferred {
				if !yield(ev, nil) {
					return false
				}
			}
			input.Reset()
			deferred = nil
			total = 0
			return true
		}
		for ev, err := range p.Provider.Stream(ctx, req) {
			if err != nil {
				if !flush("模型流中断，未执行保存") {
					return
				}
				yield(ev, err)
				return
			}
			if pending {
				if ev.Type == llm.SEToolInputJSON {
					total += len(ev.Text)
					if total <= maxModelInput {
						input.WriteString(ev.Text)
					}
					continue
				}
				if ev.Type != llm.SEToolUseStart && ev.Type != llm.SEMessageStop && !(ev.Type == llm.SEMessageDelta && ev.StopReason != "") {
					deferred = append(deferred, ev)
					continue
				}
				if !flush("") {
					return
				}
			}
			if ev.Type == llm.SEToolUseStart && guardedInputTool(ev.ToolName) {
				pending = true
			}
			if !yield(ev, nil) {
				return
			}
		}
		flush("")
	}
}

func guardedInputTool(name string) bool {
	switch name {
	case "save_code_map", "save_threat_model", "save_audit_coverage", "save_finding_audit", "Write", "Edit", "MultiEdit", "report_finding":
		return true
	default:
		return false
	}
}
