package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
)

func foundationRole(code audit.CodeMapStatus, model audit.ModelingStatus) string {
	if code.Required && code.State != "ready" {
		return "codeanalyst"
	}
	if model.Required && model.State != "ready" {
		return "threatmodeler"
	}
	return "planner"
}

func (s *Server) getTaskCodeMap(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskAuditID(w, r)
	if !ok {
		return
	}
	rs, err := s.m.pg.AuditHistory(r.Context(), id, 0)
	if err != nil {
		auditError(w, err)
		return
	}
	status, err := s.m.pg.CodeUnderstandingStatus(r.Context(), id, s.sourceRoot(id))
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
	var m *audit.CodeMap
	checks := []audit.CoverageUnit{}
	if summary.CodeMap != nil {
		m = &audit.CodeMap{}
		if err = json.Unmarshal(summary.CodeMap.Document, m); err != nil {
			auditError(w, err)
			return
		}
		checks = audit.RequiredMapChecks(m)
	}
	// UI pages request one section at a time. Hashes/revisions always refer to
	// complete host material, never to the projection displayed on screen.
	section := r.URL.Query().Get("section")
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	offset = max(offset, 0)
	rows := []any{}
	b, _ := json.Marshal(m)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	if section == "" {
		section = "entry_points"
	}
	if section == "gaps" {
		for i, gap := range status.Gaps {
			rows = append(rows, map[string]any{"id": i, "detail": gap})
		}
	} else if section == "files" {
		for _, x := range manifest.Files {
			rows = append(rows, x)
		}
	} else if section == "required_checks" {
		for _, x := range checks {
			rows = append(rows, x)
		}
	} else if raw, exists := fields[section]; exists {
		_ = json.Unmarshal(raw, &rows)
	}
	start := min(offset, len(rows))
	end := min(start+20, len(rows))
	gapCount := len(status.Gaps)
	status.Gaps = status.Gaps[:min(gapCount, 40)]
	writeJSON(w, 200, map[string]any{"revision": summary.Revision, "status": status, "gap_count": gapCount, "source_manifest_sha256": manifest.SHA256, "section": section, "items": rows[start:end], "total": len(rows), "next_offset": end, "has_more": end < len(rows), "required_checks_total": len(checks), "purpose": func() string {
		if m != nil {
			return m.Purpose
		}
		return ""
	}(), "analysis_capabilities": func() string {
		if m != nil {
			return m.Capabilities
		}
		return ""
	}()})
}

// Existing installations have first-insert-only tool seeds. Add the two new
// bindings once, retaining disabled flags and user edits on later restarts.
func (s *Server) seedFoundationAgentTools() {
	const flag = "foundation_agent_tools_v2"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		for _, role := range seed.Agents {
			if role != "codeanalyst" && role != "threatmodeler" {
				continue
			}
			if _, err := s.m.pg.Exec(`UPDATE tools SET agents=agents || jsonb_build_array($2::text) WHERE key=$1 AND system AND NOT agents ? $2`, seed.Key, role); err != nil {
				return
			}
		}
		if seed.Key == "save_code_map" || seed.Key == "save_threat_model" || seed.Key == "save_audit_coverage" {
			row, err := s.m.pg.GetTool(seed.Key)
			if err != nil || row == nil {
				return
			}
			var schema map[string]any
			if err = json.Unmarshal(row.Schema, &schema); err != nil {
				return
			}
			mergeMissingSchema(schema, seed.Schema)
			raw, _ := json.Marshal(schema)
			if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb WHERE key=$1 AND system`, seed.Key, string(raw)); err != nil {
				return
			}
		}
	}
	if a, err := s.m.pg.GetAgentByKey("codeanalyst"); err == nil && a != nil {
		if current, err := s.m.pg.CurrentPrompt(a.ID); err == nil {
			if next, ok := agent.FoundationPromptUpgrade("codeanalyst", current); ok {
				if _, err = s.m.pg.SavePrompt(a.ID, next, "代码理解：先保存小批草稿与恢复失败提交", "system"); err != nil {
					return
				}
			}
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func mergeMissingSchema(existing, defaults map[string]any) {
	for key, value := range defaults {
		old, present := existing[key]
		if !present {
			existing[key] = value
			continue
		}
		oldMap, oldOK := old.(map[string]any)
		newMap, newOK := value.(map[string]any)
		if oldOK && newOK {
			mergeMissingSchema(oldMap, newMap)
		}
	}
}
