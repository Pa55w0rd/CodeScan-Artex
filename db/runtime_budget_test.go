package db

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRuntimeBudgetConcurrentAdmissionAndRestart(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("累计预算并发验证", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID))
	if err = d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), InputTokens: 100, OutputTokens: 20}); err != nil {
		t.Fatal(err)
	}
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 3, 0); err != nil {
		t.Fatal(err)
	}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.ReserveTaskCall(t.Context(), task.ID, 300)
			if err == nil {
				admitted.Add(1)
			} else if !errors.Is(err, ErrTaskBudgetExceeded) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 2 {
		t.Fatalf("并行请求突破硬上限：%d", admitted.Load())
	}
	second, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err = second.ReserveTaskCall(t.Context(), task.ID, 300); !errors.Is(err, ErrTaskBudgetExceeded) {
		t.Fatalf("重连清零了累计预算：%v", err)
	}
	if err = second.SetRuntimeBudget(t.Context(), task.ID, 1, 4, 0); err != nil {
		t.Fatal(err)
	}
	if err = second.SetRuntimeBudget(t.Context(), task.ID, 1, 999, 0); !errors.Is(err, ErrAuditConflict) {
		t.Fatal("过期预算版本未拒绝", err)
	}
	b, err := second.RuntimeBudget(t.Context(), task.ID)
	if err != nil || b.UsedCalls != 3 || b.ChargedTokens != 720 || b.UncertainCalls != 2 {
		t.Fatalf("累计计量不正确：%+v %v", b, err)
	}
	if _, err = second.ReserveTaskCall(t.Context(), task.ID, 1); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeBudgetUnknownUsageKeepsReservation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("未知用量保守计量", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 0, 0, 500); err != nil {
		t.Fatal(err)
	}
	id, err := d.ReserveTaskCall(t.Context(), task.ID, 300)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SettleTaskCall(t.Context(), id, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReserveTaskCall(t.Context(), task.ID, 201); !errors.Is(err, ErrTaskBudgetExceeded) {
		t.Fatal("未知调用预算被退款", err)
	}
	id, err = d.ReserveTaskCall(t.Context(), task.ID, 200)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SettleTaskCall(t.Context(), id, 80); err != nil {
		t.Fatal(err)
	}
	if err = d.SettleTaskCall(t.Context(), id, 1); err != nil {
		t.Fatal(err)
	}
	b, err := d.RuntimeBudget(t.Context(), task.ID)
	if err != nil || b.UsedCalls != 2 || b.ChargedTokens != 380 || b.UncertainCalls != 1 {
		t.Fatalf("结算不幂等：%+v %v", b, err)
	}
	if err = d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err = d.SetRuntimeBudget(t.Context(), task.ID, 1, 0, 999); err == nil {
		t.Fatal("运行中修改预算未拒绝")
	}
}
