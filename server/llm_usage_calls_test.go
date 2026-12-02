package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestLLMRequestTimelineAPIRequiresTaskReadAccess(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(*finding.TaskID)
	profile := fmt.Sprintf("timestamps-%d", time.Now().UnixNano())
	defer s.m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
	start := time.Now().UTC().Truncate(time.Microsecond)
	end := start.Add(time.Second)
	first := start.Add(200 * time.Millisecond)
	ttft, decode, prefill, speed := 200.0, 800.0, 4000.0, 10.0
	metrics := db.LLMCallMetrics{TimingMode: "streaming", FirstTokenAt: &first, TTFTMs: &ttft, DecodeMs: &decode, PrefillTokensPerSecond: &prefill, DecodeTokensPerSecond: &speed}
	if err = s.m.pg.InsertLLMUsage(&db.LLMUsage{LLMCallMetrics: metrics, TaskID: id, Model: "fixture", ProfileName: profile, Worker: "planner", Status: "ok", StartedAt: &start, CompletedAt: &end, LatencyMs: 1000}); err != nil {
		t.Fatal(err)
	}
	url := "/api/tasks/" + id + "/llm-calls?size=1"
	response := request("GET", url, "")
	var got db.LLMUsagePage
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.Total != 1 || len(got.Calls) != 1 || got.Calls[0].StartedAt == nil || !got.Calls[0].StartedAt.Equal(start) {
		t.Fatal("timeline not served", response.Code, response.Body)
	}
	call := got.Calls[0]
	if call.FirstTokenAt == nil || !call.FirstTokenAt.Equal(first) || call.TTFTMs == nil || *call.TTFTMs != ttft || call.DecodeMs == nil || *call.DecodeMs != decode || call.PrefillTokensPerSecond == nil || *call.PrefillTokensPerSecond != prefill || call.DecodeTokensPerSecond == nil || *call.DecodeTokensPerSecond != speed || call.TimingMode != "streaming" {
		t.Fatal("timeline API lost performance metrics", call)
	}
	for _, field := range []string{"request_body", "response_body", "api_key", "raw_request"} {
		if strings.Contains(response.Body.String(), field) {
			t.Fatal("body-free endpoint exposed sensitive content", field)
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", url, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatal("anonymous timeline access allowed", w.Code)
	}
	// Exercise the shared task guard with an unrelated non-administrator.
	r := httptest.NewRequest("GET", url, nil)
	r.SetPathValue("id", id)
	r = r.WithContext(context.WithValue(r.Context(), authCtxKey{}, &db.User{ID: 999999999, Enabled: true}))
	w = httptest.NewRecorder()
	s.guardTaskAccess(http.HandlerFunc(s.taskLLMCalls)).ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatal("unrelated account can read task timeline", w.Code)
	}
}
