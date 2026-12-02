package llmrec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type budgetProbe struct{ calls int }

type partialBudgetProbe struct{ budgetProbe }

func (p *partialBudgetProbe) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil) {
			return
		}
		yield(llm.StreamEvent{}, io.ErrUnexpectedEOF)
	}
}

func TestRuntimeBudgetPartialUsageDoesNotRefundOutput(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("需要独立测试数据库")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("中断用量保守预占", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID))
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 10, 0); err != nil {
		t.Fatal(err)
	}
	r := Wrap(&partialBudgetProbe{}, d, "fixture", "", "", "", func() bool { return false })
	ctx := WithTaskID(t.Context(), fmt.Sprint(task.ID))
	for range r.Stream(ctx, llm.CompletionRequest{MaxTokens: 100}) {
	}
	b, err := d.RuntimeBudget(t.Context(), task.ID)
	if err != nil || b.UncertainCalls != 1 || b.ChargedTokens < 100 {
		t.Fatal("部分输入用量错误地退回了未知输出额度", b, err)
	}
}

func (p *budgetProbe) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 3}, nil
}
func (p *budgetProbe) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 3}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestRuntimeBudgetRecorderStopsBeforeUpstreamAndSettles(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("需要独立测试数据库")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			task, err := d.CreateTask("调用前预算保护", "audit", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID))
			if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 1, 0); err != nil {
				t.Fatal(err)
			}
			p := &budgetProbe{}
			r := Wrap(p, d, "fixture", "", "", "", func() bool { return false })
			ctx := WithTaskID(t.Context(), fmt.Sprint(task.ID))
			call := func() error {
				if stream {
					for _, err := range r.Stream(ctx, llm.CompletionRequest{MaxTokens: 100}) {
						if err != nil {
							return err
						}
					}
					return nil
				}
				_, _, _, err := r.Complete(ctx, llm.CompletionRequest{MaxTokens: 100})
				return err
			}
			if err = call(); err != nil {
				t.Fatal(err)
			}
			if err = call(); !errors.Is(err, db.ErrTaskBudgetExceeded) {
				t.Fatal("未在上游调用前拦截", err)
			}
			if p.calls != 1 {
				t.Fatal("实际请求突破上限", p.calls)
			}
			b, err := d.RuntimeBudget(t.Context(), task.ID)
			if err != nil || b.UsedCalls != 1 || b.ChargedTokens != 13 || b.UncertainCalls != 0 {
				t.Fatal(b, err)
			}
			var rows int
			if err = d.QueryRow(`SELECT COUNT(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&rows); err != nil || rows != 1 {
				t.Fatal("将拦截计为上游调用或丢失真实调用", rows, err)
			}
		})
	}
}
