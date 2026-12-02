package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestFullAuditAPICreatesFromUploadAndReleasesAuditAfterModeling(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(f.FindingID) })
	token := testAdminToken(t, s)
	request := func(method, path, contentType string, body *bytes.Buffer) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, body)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := request("POST", "/api/tasks", "application/json", bytes.NewBufferString(`{"task_mode":"full_audit","goal":"g"}`))
	if w.Code != 400 {
		t.Fatal("full audit accepted missing source", w.Code, w.Body)
	}
	var zipBody bytes.Buffer
	zw := zip.NewWriter(&zipBody)
	entry, err := zw.Create("app.py")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../examples/audit-demo/source/app.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write(source); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	var uploadBody bytes.Buffer
	mw := multipart.NewWriter(&uploadBody)
	part, err := mw.CreateFormFile("file", "full-audit-fixture.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = part.Write(zipBody.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err = mw.Close(); err != nil {
		t.Fatal(err)
	}
	w = request("POST", "/api/tasks/upload", mw.FormDataContentType(), &uploadBody)
	if w.Code != 201 {
		t.Fatal("source upload failed", w.Code, w.Body)
	}
	var upload struct {
		ID string `json:"upload_id"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &upload); err != nil || upload.ID == "" {
		t.Fatal(upload, err)
	}
	body, _ := json.Marshal(map[string]any{"task_mode": "full_audit", "upload_id": upload.ID, "goal": "先建模与权限复核，再完整审计代码", "auto_start": false})
	w = request("POST", "/api/tasks", "application/json", bytes.NewBuffer(body))
	if w.Code != 200 && w.Code != 201 {
		t.Fatal("full audit creation failed", w.Code, w.Body)
	}
	var created TaskDTO
	if err = json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	if created.TaskMode != audit.ModeFullAudit || created.Status != "created" || created.SourcePath == "" {
		t.Fatal("full audit mode/source lost", created)
	}
	task := s.m.ResolveTask(created.ID)
	id := mustTaskID(t, created.ID)
	root := s.sourceRoot(id)
	if _, err = task.Store.AddGoal(map[string]any{"text": "源码审计与证据覆盖交付"}, "human"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.EnsureGoalDecomposition(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if status, err := s.m.pg.EnsureThreatModeling(t.Context(), id, root); err != nil || !status.Required || status.State != "pending" {
		t.Fatal(status, err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "audit after model"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.engine.claimNext(task, "fixture"); got != nil {
		t.Fatal("audit ran before modeling", got)
	}
	b, err := os.ReadFile("../examples/audit-demo/threat-model.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var model audit.ThreatModel
	if err = json.Unmarshal(b, &model); err != nil {
		t.Fatal(err)
	}
	codeRecord := seedReadyCodeMapFixture(t, s, id, root, &model)
	model.CodeMapHash = codeRecord.ContentHash
	body, _ = json.Marshal(map[string]any{"expected_revision": codeRecord.Revision, "model": model})
	w = request("PUT", "/api/tasks/"+created.ID+"/threat-model", "application/json", bytes.NewBuffer(body))
	if w.Code != 200 {
		t.Fatal("model save failed", w.Code, w.Body)
	}
	var summary audit.Summary
	if err = json.Unmarshal(w.Body.Bytes(), &summary); err != nil || summary.Modeling == nil || summary.Modeling.TaskMode != audit.ModeFullAudit || summary.Modeling.State != "ready" {
		t.Fatal("full model response invalid", summary.Modeling, err)
	}
	if got := s.engine.claimNext(task, "fixture"); got == nil || got.ID != intent {
		t.Fatal("model readiness failed to release audit", got)
	}
	gate, err := task.Store.AuditDelivery(t.Context(), id, root)
	if err != nil || gate.Ready {
		t.Fatal("model readiness completed full audit", gate, err)
	}
	if _, err = task.Store.CompareAndSetIntentState(intent, "running", "open"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "new.py"), []byte("new source"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.engine.requireModeling(t.Context(), task); err == nil || !strings.Contains(err.Error(), "前置阶段") {
		t.Fatal("changed source reused old full model", err)
	}
	if got := s.engine.claimNext(task, "fixture"); got != nil {
		t.Fatal("stale model dispatched audit", got)
	}
}
