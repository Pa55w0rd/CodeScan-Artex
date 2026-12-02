package server

import (
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/audit"
)

func (s *Server) getTaskAuditCoverage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), id, 0)
	if err != nil {
		auditError(w, err)
		return
	}
	manifest, err := audit.SnapshotSource(r.Context(), s.sourceRoot(id))
	if err != nil {
		auditError(w, err)
		return
	}
	summary := audit.Summarize(rs)
	var ledger *audit.CoverageLedger
	if summary.Coverage != nil {
		ledger = &audit.CoverageLedger{}
		if err = json.Unmarshal(summary.Coverage.Document, ledger); err != nil {
			auditError(w, err)
			return
		}
		ledger.Evidence = audit.VerifySources(s.sourceRoot(id), ledger.Evidence)
	}
	modelHash := ""
	if summary.Model != nil {
		modelHash = summary.Model.ContentHash
	}
	writeJSON(w, 200, map[string]any{"revision": summary.Revision, "source_manifest": manifest, "threat_model_sha256": modelHash, "ledger": ledger, "assessment": audit.AssessCoverage(ledger, manifest)})
}

func (s *Server) saveTaskAuditCoverage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	var body struct {
		Expected int                  `json:"expected_revision"`
		Ledger   audit.CoverageLedger `json:"ledger"`
	}
	if !decodeAudit(w, r, &body) {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), id, 0)
	if err != nil {
		auditError(w, err)
		return
	}
	mode, err := s.m.pg.TaskMode(r.Context(), id)
	if err != nil {
		auditError(w, err)
		return
	}
	if err := audit.BindCoverage(&body.Ledger, audit.Summarize(rs).Model, mode); err != nil {
		auditError(w, err)
		return
	}
	if err := audit.PrepareCoverage(r.Context(), s.sourceRoot(id), &body.Ledger); err != nil {
		auditError(w, err)
		return
	}
	if _, err := s.m.pg.SaveAuditRecord(r.Context(), id, 0, "coverage_ledger", body.Expected, &body.Ledger, operator(r)); err != nil {
		auditError(w, err)
		return
	}
	s.getTaskAuditCoverage(w, r)
}

func (s *Server) getTaskAuditGate(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	in, err := s.m.pg.LoadAuditDelivery(r.Context(), id)
	if err != nil {
		auditError(w, err)
		return
	}
	gate, err := audit.InspectDelivery(r.Context(), s.sourceRoot(id), in)
	if err != nil {
		auditError(w, err)
		return
	}
	writeJSON(w, 200, gate)
}
