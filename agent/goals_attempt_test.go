package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestGoalDecompositionStagesOnlyThisSuccessfulAttempt(t *testing.T) {
	for _, mode := range []string{"success", "no_submission", "failure_after_submission"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer r.Body.Close()
				var request struct {
					MaxTokens int `json:"max_tokens"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.MaxTokens != 4096 {
					t.Errorf("goal request budget=%d err=%v", request.MaxTokens, err)
				}
				n := calls.Add(1)
				if n > 1 && mode == "failure_after_submission" {
					http.Error(w, "fixture failure", 400)
					return
				}
				message := map[string]any{"role": "assistant", "content": "已完成目标提交"}
				stop := "stop"
				if n == 1 && mode != "no_submission" {
					args, _ := json.Marshal(map[string]any{"goals": []GoalSpec{{Text: "接口与权限清单"}, {Text: "漏洞证据与覆盖缺口"}}})
					message = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "goals-fixture", "type": "function", "function": map[string]any{"name": "set_goals", "arguments": string(args)}}}}
					stop = "tool_calls"
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"id": fmt.Sprint(n), "object": "chat.completion", "choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": stop}}})
			}))
			defer srv.Close()
			provider, err := (Config{Format: llm.FormatOpenAI, BaseURL: srv.URL, Model: "fixture", APIKey: "fixture", Retry: RetryConfig{ConnectAttempts: -1, EmptyAttempts: -1}}).NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			result := DecomposeGoalsAttempt(t.Context(), provider, t.TempDir(), "审计源码", "", nil, nil, 0, true, 0, nil)
			if mode == "success" {
				if result.Err != nil || len(result.Goals) != 2 {
					t.Fatalf("submitted goals lost: %+v", result)
				}
			} else if len(result.Goals) != 0 {
				t.Fatalf("failed/non-submitting attempt produced goals: %+v", result)
			}
			if mode == "failure_after_submission" && result.Err == nil {
				t.Fatal("provider failure was hidden")
			}
		})
	}
}
