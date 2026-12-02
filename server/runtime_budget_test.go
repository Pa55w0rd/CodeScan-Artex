package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRuntimeBudgetAPIRejectsStaleAndActiveChanges(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	defer s.m.pg.DeleteFinding(f.FindingID)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding.TaskID == nil {
		t.Fatal(finding, err)
	}
	id := *finding.TaskID
	base := fmt.Sprintf("/api/tasks/%d/audit", id)
	if w := request("GET", base+"/budget", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := request("PUT", base+"/budget", `{"max_calls":10,"max_tokens":0}`); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	w := request("PUT", base+"/budget", `{"expected_revision":0,"max_calls":10,"max_tokens":0}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var b db.RuntimeBudget
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Revision != 1 || b.MaxCalls != 10 {
		t.Fatal(b, err)
	}
	if w = request("PUT", base+"/budget", `{"expected_revision":0,"max_calls":20,"max_tokens":0}`); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	s.engine.BeginLLMCall(fmt.Sprint(id))
	w = request("PUT", base+"/budget", `{"expected_revision":1,"max_calls":20,"max_tokens":0}`)
	s.engine.EndLLMCall(fmt.Sprint(id))
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	if w = request("GET", base+"/batches?limit=0", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w = request("GET", base+"/batches?offset=-1", ""); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	unauth := httptest.NewRecorder()
	s.Handler().ServeHTTP(unauth, httptest.NewRequest("GET", base+"/budget", nil))
	if unauth.Code != 401 {
		t.Fatal("预算信息无鉴权暴露", unauth.Code)
	}
}
