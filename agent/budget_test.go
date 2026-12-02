package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestLongRunReplyAndCompactionBudgets(t *testing.T) {
	for _, c := range []struct {
		role                     string
		configured, window, want int
	}{{"goals", 0, 200000, 4096}, {"planner", 32768, 200000, 8192}, {"worker", 2048, 200000, 2048}, {"mainagent", 0, 16000, 4000}, {"chat", 0, 0, 8192}} {
		if got := ReplyBudget(c.role, c.configured, c.window); got != c.want {
			t.Fatalf("%+v: %d", c, got)
		}
	}
	for _, window := range []int{32000, 200000, 1000000} {
		cfg := compactionConfig(window)
		if cfg.ContextWindow > window || cfg.MaxOutputTokens > 4096 || cfg.MaxOutputTokens <= 0 {
			t.Fatalf("bad compaction budget: %+v", cfg)
		}
		if window >= 128000 && cfg.ContextWindow != window*85/100 {
			t.Fatal("large window has no headroom", cfg)
		}
	}
}

func TestAuditReadProjectionPagesWithoutChangingFullDocument(t *testing.T) {
	doc := map[string]any{"scope": "test", "entry_points": []any{map[string]any{"id": "e1"}, map[string]any{"id": "e2"}, map[string]any{"id": "e3"}}, "evidence": []any{map[string]any{"id": "s1", "snippet": strings.Repeat("x", 9000)}}}
	before, _ := json.Marshal(doc)
	page, err := pageAuditJSON(doc, auditPageInput{Section: "entry_points", Offset: 1, Limit: 1})
	if err != nil || page["partial"] != true {
		t.Fatal(page, err)
	}
	pages := page["pages"].(map[string]any)["entry_points"].(map[string]any)
	if pages["next_offset"] != 2 || pages["total"] != 3 {
		t.Fatal(pages)
	}
	full, err := pageAuditJSON(doc, auditPageInput{Full: true})
	if err != nil || full["partial"] != false {
		t.Fatal(full, err)
	}
	after, _ := json.Marshal(doc)
	if string(before) != string(after) {
		t.Fatal("projection rewrote evidence")
	}
	page, err = pageAuditJSON(doc, auditPageInput{Section: "evidence"})
	if err != nil || !strings.Contains(string(mustPageJSON(t, page)), "omitted") {
		t.Fatal("large item silently expanded", page, err)
	}
	if _, err = pageAuditJSON(doc, auditPageInput{Section: "not_a_field"}); err == nil {
		t.Fatal("unknown section accepted")
	}
	if _, err = pageAuditJSON(doc, auditPageInput{Offset: -1}); err == nil {
		t.Fatal("negative offset accepted")
	}
}
func mustPageJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestLargeModelPromptAndProjectionStayBounded(t *testing.T) {
	status := audit.ModelingStatus{State: "draft", Gaps: make([]string, 10000)}
	for i := range status.Gaps {
		status.Gaps[i] = "入口尚未评审"
	}
	b := modelingPromptState(status)
	if len(b) > 8192 || len(status.Gaps) != 10000 {
		t.Fatal("planning prompt expanded or rewrote full gaps", len(b))
	}
	items := make([]any, 50)
	for i := range items {
		items[i] = map[string]any{"id": i, "reason": strings.Repeat("x", 7000)}
	}
	page, err := pageAuditJSON(map[string]any{"entry_points": items}, auditPageInput{Limit: 50})
	if err != nil || page["partial"] != true {
		t.Fatal(page, err)
	}
	if got := len(mustPageJSON(t, page)); got > 80<<10 {
		t.Fatal("default read projection grew beyond budget", got)
	}
}

func TestAuditReadProjectionPreservesQualityMetadata(t *testing.T) {
	quality := audit.Quality{State: "poc_generated", Fingerprint: "fixture-root-cause", Gaps: make([]string, 100)}
	result := boundedAuditQuality(quality)
	if result["state"] != quality.State || result["fingerprint"] != quality.Fingerprint || len(result["gaps"].([]string)) != 40 || result["gap_count"] != 100 {
		t.Fatal("quality metadata or total lost", result)
	}
}

func TestEndpointActivityCoversStreamingBodyAndReleasesOnce(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "fixture") }))
	defer s.Close()
	client := &http.Client{Transport: quotaAwareTransport{base: http.DefaultTransport}}
	res, err := client.Get(s.URL + "/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if n := EndpointActiveCalls(s.URL); n != 1 {
		t.Fatalf("headers ended streaming count: %d", n)
	}
	if _, err = io.ReadAll(res.Body); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	_ = res.Body.Close()
	if n := EndpointActiveCalls(s.URL); n != 0 {
		t.Fatalf("request count leaked or double decremented: %d", n)
	}
}
