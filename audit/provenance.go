package audit

import (
	"encoding/json"
	"fmt"
)

// Record is append-only within one task or finding. An event hash detects
// inconsistent history; it is not an external signature or a trusted timestamp.
type Record struct {
	Kind         string          `json:"kind"`
	SubjectID    int64           `json:"subject_id,string"`
	Revision     int             `json:"revision"`
	Document     json.RawMessage `json:"document"`
	ContentHash  string          `json:"content_sha256"`
	PreviousHash string          `json:"previous_hash"`
	EventHash    string          `json:"event_hash"`
	Actor        string          `json:"actor"`
	CreatedAt    string          `json:"created_at"`
}

func (r Record) Hash() string {
	r.EventHash = ""
	return Digest(r)
}

func VerifyRecords(records []Record) error {
	previous := ""
	var subject int64
	var family string
	for i, r := range records {
		f := "finding"
		if r.Kind == "threat_model" || r.Kind == "coverage_ledger" || r.Kind == "code_map" {
			f = "task"
		}
		if r.Kind != "threat_model" && r.Kind != "coverage_ledger" && r.Kind != "code_map" && r.Kind != "finding_case" && r.Kind != "poc_execution" {
			return fmt.Errorf("未知审计记录类型：%s", r.Kind)
		}
		if i == 0 {
			subject, family = r.SubjectID, f
		}
		if r.SubjectID != subject || family != f || r.Revision != i+1 || r.PreviousHash != previous ||
			r.ContentHash != Digest(r.Document) || r.EventHash != r.Hash() {
			return fmt.Errorf("第 %d 条溯源记录的归属、版本或 SHA-256 不一致", i+1)
		}
		previous = r.EventHash
	}
	return nil
}

type Summary struct {
	CodeMap    *Record         `json:"code_map,omitempty"`
	Revision   int             `json:"revision"`
	Case       *Record         `json:"case"`
	Model      *Record         `json:"model"`
	Coverage   *Record         `json:"coverage"`
	Executions []Record        `json:"executions"`
	Quality    Quality         `json:"quality"`
	Modeling   *ModelingStatus `json:"modeling,omitempty"`
}

func Summarize(records []Record) Summary {
	s := Summary{Executions: []Record{}, Quality: Quality{State: "needs_validation", Gaps: []string{"尚未提交结构化证据链与 PoC"}}}
	for i := range records {
		r := &records[i]
		s.Revision = r.Revision
		switch r.Kind {
		case "code_map":
			s.CodeMap = r
		case "finding_case":
			s.Case = r
		case "threat_model":
			s.Model = r
		case "coverage_ledger":
			s.Coverage = r
		case "poc_execution":
			s.Executions = append(s.Executions, *r)
		}
	}
	if s.Model != nil && s.Case == nil {
		var m ThreatModel
		if json.Unmarshal(s.Model.Document, &m) == nil {
			s.Quality = Quality{State: "modeled", Gaps: m.Gaps()}
		}
	}
	if s.Case != nil {
		var c Case
		if json.Unmarshal(s.Case.Document, &c) == nil {
			s.Quality = c.Assess()
			if s.Quality.State == "poc_generated" {
				for _, r := range s.Executions {
					var e Execution
					if json.Unmarshal(r.Document, &e) == nil && e.CaseHash == s.Case.ContentHash {
						s.Quality.State = e.Outcome
					}
				}
			}
		}
	}
	return s
}
