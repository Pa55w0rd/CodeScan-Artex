package db

import (
	"encoding/json"
	"sync"
	"testing"
)

func TestIntentFactRetriesAreAtomicAndScoped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("checkpoint dedup fixture", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "one entry"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"summary": "checked entry", "evidence": "app.go:4", "confidence": "observed"}
	const n = 8
	ids := make([]int64, n)
	created := make([]bool, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ids[i], created[i], errs[i] = store.AddIntentFact(intent, payload, "worker", nil)
		}(i)
	}
	wg.Wait()
	newCount := 0
	for i := range n {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if ids[i] != ids[0] || ids[i] == 0 {
			t.Fatal("duplicate facts", ids)
		}
		if created[i] {
			newCount++
		}
	}
	if newCount != 1 {
		t.Fatalf("persist count=%d", newCount)
	}
	payload["evidence"] = "app.go:9"
	if id, made, err := store.AddIntentFact(intent, payload, "worker", nil); err != nil || !made || id == ids[0] {
		t.Fatalf("new evidence lost: %d %v %v", id, made, err)
	}
	second, err := store.AddIntent(map[string]any{"summary": "another entry"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, made, err := store.AddIntentFact(second, payload, "worker", nil); err != nil || !made {
		t.Fatalf("different intent merged: %v %v", made, err)
	}
	otherTask, err := d.CreateTask("isolated checkpoint fixture", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(otherTask.ID)
	if _, _, err := d.Exploration(otherTask.ExplorationID).AddIntentFact(intent, payload, "worker", nil); err == nil {
		t.Fatal("cross-task fact write allowed")
	}
	checkpoint := json.RawMessage(`{"run_checkpoint":{"version":1,"reason":"timeout","todos":[{"content":"remaining entry","status":"pending"}]}}`)
	if _, err := store.AppendActivity(Activity{NodeID: &intent, Kind: "result", Metadata: checkpoint}); err != nil {
		t.Fatal(err)
	}
	got, err := store.WorkerRunCheckpoint(intent)
	if err != nil || !json.Valid(got) {
		t.Fatalf("checkpoint=%s err=%v", got, err)
	}
	foreign, err := d.Exploration(otherTask.ExplorationID).WorkerRunCheckpoint(intent)
	if err != nil || len(foreign) != 0 {
		t.Fatalf("cross-task checkpoint leaked: %s %v", foreign, err)
	}
}
