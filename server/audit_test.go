package server

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestAuditEndToEndAPIAndEvidenceBundle(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	tid := *row.TaskID
	if err = copyDirTree("../examples/audit-demo/source", s.sourceRoot(tid)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c audit.Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	modelBody, _ := json.Marshal(map[string]any{"expected_revision": 0, "model": c.ThreatModel})
	w := request("PUT", fmt.Sprintf("/api/tasks/%d/threat-model", tid), string(modelBody))
	if w.Code != 200 {
		t.Fatalf("model: %d %s", w.Code, w.Body)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/audit", f.FindingID)
	body, _ := json.Marshal(map[string]any{"expected_revision": 0, "audit_case": c})
	w = request("PUT", base, string(body))
	if w.Code != 200 {
		t.Fatalf("case: %d %s", w.Code, w.Body)
	}
	var summary audit.Summary
	if err = json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Quality.State != "poc_generated" {
		t.Fatal(summary.Quality)
	}
	if err = json.Unmarshal(summary.Case.Document, &c); err != nil {
		t.Fatal(err)
	}
	review, _, _, err := s.m.pg.CreateFindingRetest(t.Context(), f.FindingID, "independent review snapshot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteConversation(*review.ConversationID) })
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") == "hello.txt" {
			fmt.Fprint(w, "public")
		} else {
			fmt.Fprint(w, "ARTEX_LOCAL_CANARY_c87a416e9b2f")
		}
	}))
	defer local.Close()
	execution, err := audit.RunHTTP(t.Context(), &c, local.URL)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("local-execution-key", 3)
	t.Setenv("ARTEX_AUDIT_EXECUTION_KEY", key)
	if err = audit.SignExecution(execution, key); err != nil {
		t.Fatal(err)
	}
	importBody, _ := json.Marshal(map[string]any{"expected_revision": 1, "execution": execution})
	w = request("POST", base+"/executions", string(importBody))
	if w.Code != 200 {
		t.Fatalf("execution: %d %s", w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Quality.State != "oracle_matched" || summary.Revision != 2 {
		t.Fatal(summary.Quality)
	}
	current, _ := s.m.pg.GetFinding(f.FindingID)
	if current.Status == "confirmed" {
		t.Fatal("local oracle bypassed independent vulnerability review")
	}
	execution.Signature = "forged"
	bad, _ := json.Marshal(map[string]any{"expected_revision": 2, "execution": execution})
	if w = request("POST", base+"/executions", string(bad)); w.Code != 422 {
		t.Fatalf("forgery accepted: %d %s", w.Code, w.Body)
	}
	c.PoC.Expected += " changed"
	body, _ = json.Marshal(map[string]any{"expected_revision": 2, "audit_case": c})
	if w = request("PUT", base, string(body)); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Quality.State != "poc_generated" {
		t.Fatal("old execution confirmed a new case")
	}
	if w = request("PUT", base, string(body)); w.Code != 200 {
		t.Fatal("identical request should be idempotent", w.Code)
	}
	c.Impact += " stale write"
	body, _ = json.Marshal(map[string]any{"expected_revision": 1, "audit_case": c})
	if w = request("PUT", base, string(body)); w.Code != 409 {
		t.Fatal("stale writer was not rejected", w.Code)
	}
	if err = audit.SignExecution(execution, key); err != nil {
		t.Fatal(err)
	}
	staleRun, _ := json.Marshal(map[string]any{"expected_revision": 3, "execution": execution})
	if w = request("POST", base+"/executions", string(staleRun)); w.Code != 422 {
		t.Fatal("old signed execution accepted for new case", w.Code)
	}
	var currentCase audit.Case
	if err = json.Unmarshal(summary.Case.Document, &currentCase); err != nil {
		t.Fatal(err)
	}
	nextRun, err := audit.RunHTTP(t.Context(), &currentCase, local.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err = audit.SignExecution(nextRun, key); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(s.sourceRoot(tid), "app.py")
	original, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(sourcePath, append(append([]byte{}, original...), []byte("\n# changed source\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	changedSource, _ := json.Marshal(map[string]any{"expected_revision": 3, "execution": nextRun})
	if w = request("POST", base+"/executions", string(changedSource)); w.Code != 409 {
		t.Fatal("changed source accepted for signed execution", w.Code, w.Body)
	}
	if err = os.WriteFile(sourcePath, original, 0600); err != nil {
		t.Fatal(err)
	}
	w = request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-zip", f.FindingID), "")
	if w.Code != 200 {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	path := filepath.Join(t.TempDir(), "evidence.zip")
	if err = os.WriteFile(path, w.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err = audit.VerifyBundle(path); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	foundReview := false
	for _, entry := range z.File {
		if entry.Name == fmt.Sprintf("audit/%d/reviews.json", f.FindingID) {
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			var reviews []json.RawMessage
			err = json.NewDecoder(r).Decode(&reviews)
			r.Close()
			if err != nil || len(reviews) != 1 || !strings.Contains(string(reviews[0]), "audit_records") {
				t.Fatal("review snapshot missing from evidence bundle")
			}
			foundReview = true
		}
	}
	if !foundReview {
		t.Fatal("reviews.json missing")
	}
	if w = request("GET", base+"?context_task=999999999", ""); w.Code != 404 {
		t.Fatal("unrelated task context accepted")
	}
}
