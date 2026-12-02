package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func (s *Server) registerAudit(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/code-map", s.getTaskCodeMap)
	base := "/api/exploration/findings/{id}/audit"
	mux.HandleFunc("GET "+base, s.getFindingAudit)
	mux.HandleFunc("PUT "+base, s.saveFindingAudit)
	mux.HandleFunc("POST "+base+"/executions", s.importPoCExecution)
	mux.HandleFunc("GET /api/tasks/{id}/threat-model", s.getTaskThreatModel)
	mux.HandleFunc("PUT /api/tasks/{id}/threat-model", s.saveTaskThreatModel)
	mux.HandleFunc("GET /api/tasks/{id}/audit/coverage", s.getTaskAuditCoverage)
	mux.HandleFunc("PUT /api/tasks/{id}/audit/coverage", s.saveTaskAuditCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/audit/gate", s.getTaskAuditGate)
	mux.HandleFunc("GET /api/tasks/{id}/audit/budget", s.getRuntimeBudget)
	mux.HandleFunc("PUT /api/tasks/{id}/audit/budget", s.setRuntimeBudget)
	mux.HandleFunc("GET /api/tasks/{id}/audit/batches", s.getAuditBatches)
}

func decodeAudit(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeErr(w, 400, "审计材料格式无效："+err.Error())
		return false
	}
	if err := d.Decode(new(any)); err != io.EOF {
		writeErr(w, 400, "只允许一个 JSON 对象")
		return false
	}
	return true
}

func auditError(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrAuditConflict) || errors.Is(err, db.ErrTaskArchiveState) {
		writeErr(w, 409, err.Error())
		return
	}
	writeErr(w, 422, err.Error())
}

func operator(r *http.Request) string {
	if u := currentUser(r); u != nil {
		return fmt.Sprintf("user:%d", u.ID)
	}
	return "operator"
}

func (s *Server) sourceRoot(taskID int64) string {
	return filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "source")
}

func (s *Server) getFindingAudit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), 0, id)
	if err != nil {
		auditError(w, err)
		return
	}
	writeJSON(w, 200, audit.Summarize(rs))
}

func (s *Server) saveFindingAudit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Expected int        `json:"expected_revision"`
		Case     audit.Case `json:"audit_case"`
	}
	if !decodeAudit(w, r, &body) {
		return
	}
	if err := body.Case.Validate(); err != nil {
		auditError(w, err)
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		auditError(w, err)
		return
	}
	if f == nil || f.TaskID == nil {
		writeErr(w, 409, "来源任务不存在，无法核验源码")
		return
	}
	models, err := s.m.pg.AuditHistory(r.Context(), *f.TaskID, 0)
	if err != nil {
		auditError(w, err)
		return
	}
	var model *audit.ThreatModel
	if current := audit.Summarize(models).Model; current != nil {
		model = &audit.ThreatModel{}
		if err = json.Unmarshal(current.Document, model); err != nil {
			auditError(w, err)
			return
		}
	}
	if err = audit.BindThreats(&body.Case, model); err != nil {
		auditError(w, err)
		return
	}
	body.Case.Evidence = audit.VerifySources(s.sourceRoot(*f.TaskID), body.Case.Evidence)
	_, err = s.m.pg.SaveAuditRecord(r.Context(), 0, id, "finding_case", body.Expected, &body.Case, operator(r))
	if err != nil {
		auditError(w, err)
		return
	}
	s.getFindingAudit(w, r)
}

func (s *Server) importPoCExecution(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	key := os.Getenv("ARTEX_AUDIT_EXECUTION_KEY")
	if len(key) < 32 {
		writeErr(w, 503, "未配置本地执行记录签名密钥 ARTEX_AUDIT_EXECUTION_KEY（至少32字节）")
		return
	}
	var body struct {
		Expected  int             `json:"expected_revision"`
		Execution audit.Execution `json:"execution"`
	}
	if !decodeAudit(w, r, &body) {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), 0, id)
	if err != nil {
		auditError(w, err)
		return
	}
	summary := audit.Summarize(rs)
	if summary.Case == nil {
		writeErr(w, 409, "请先保存当前漏洞的结构化证据与 PoC")
		return
	}
	var c audit.Case
	if err = json.Unmarshal(summary.Case.Document, &c); err != nil {
		auditError(w, err)
		return
	}
	if err = audit.VerifyExecution(body.Execution, &c, key); err != nil {
		auditError(w, err)
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		auditError(w, err)
		return
	}
	if f == nil || f.TaskID == nil {
		writeErr(w, 409, "来源任务不存在，不能验证当前源码版本")
		return
	}
	c.Evidence = audit.VerifySources(s.sourceRoot(*f.TaskID), c.Evidence)
	if c.ThreatModel != nil {
		c.ThreatModel.Evidence = audit.VerifySources(s.sourceRoot(*f.TaskID), c.ThreatModel.Evidence)
	}
	if audit.Digest(&c) != summary.Case.ContentHash {
		writeErr(w, 409, "源码已变化或不可读取，请重新生成审计材料与执行记录")
		return
	}
	if c.Assess().State != "poc_generated" {
		writeErr(w, 422, "审计材料仍有质量缺口")
		return
	}
	_, err = s.m.pg.SaveAuditRecord(r.Context(), 0, id, "poc_execution", body.Expected, body.Execution, operator(r))
	if err != nil {
		auditError(w, err)
		return
	}
	s.getFindingAudit(w, r)
}

func (s *Server) taskAuditID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 || s.m.ResolveTask(r.PathValue("id")) == nil {
		writeErr(w, 404, "未找到任务")
		return 0, false
	}
	return id, true
}

func (s *Server) getTaskThreatModel(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), id, 0)
	if err != nil {
		auditError(w, err)
		return
	}
	result := audit.Summarize(rs)
	status, err := s.m.pg.ThreatModelingStatus(r.Context(), id)
	if err != nil {
		auditError(w, err)
		return
	}
	if result.Model != nil {
		var model audit.ThreatModel
		if err = json.Unmarshal(result.Model.Document, &model); err != nil {
			auditError(w, err)
			return
		}
		model.Evidence = audit.VerifySources(s.sourceRoot(id), model.Evidence)
		currentHash := ""
		if status.Required {
			manifest, snapshotErr := audit.SnapshotSource(r.Context(), s.sourceRoot(id))
			if snapshotErr != nil {
				status.State = "stale"
				status.Gaps = append(status.Gaps, snapshotErr.Error())
			} else {
				currentHash = manifest.SHA256
			}
		}
		if currentHash != "" || status.State != "stale" {
			mode := status.TaskMode
			status = audit.AssessModeling(&model, status.Required, currentHash)
			status.TaskMode = mode
		}
		status.ModelHash = result.Model.ContentHash
		if status.Required && result.CodeMap != nil && model.CodeMapHash != result.CodeMap.ContentHash {
			status.State = "stale"
			status.Gaps = append(status.Gaps, "威胁模型未绑定当前代码地图")
		}
	}
	result.Quality = audit.Quality{State: status.State, Gaps: status.Gaps}
	result.Modeling = &status
	writeJSON(w, 200, result)
}

func (s *Server) saveTaskThreatModel(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	var body struct {
		Expected int               `json:"expected_revision"`
		Model    audit.ThreatModel `json:"model"`
	}
	if !decodeAudit(w, r, &body) {
		return
	}
	if err := audit.PrepareThreatModel(r.Context(), s.sourceRoot(id), &body.Model); err != nil {
		auditError(w, err)
		return
	}
	_, err := s.m.pg.SaveAuditRecord(r.Context(), id, 0, "threat_model", body.Expected, &body.Model, operator(r))
	if err != nil {
		auditError(w, err)
		return
	}
	if task, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
		task.Notify()
	}
	s.getTaskThreatModel(w, r)
}

// Existing databases retain edited descriptions, visibility and bindings. Only
// the new optional case property is added to report_finding's schema.
func (s *Server) seedAuditCaseTool() {
	raw, err := json.Marshal(agent.AuditCaseSchema())
	if err != nil {
		return
	}
	_, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,audit_case}',$1::jsonb,true),updated_at=now() WHERE key='report_finding' AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'audit_case')`, string(raw))
	if err != nil { /* startup can retry without overwriting operator settings */
		return
	}
}
