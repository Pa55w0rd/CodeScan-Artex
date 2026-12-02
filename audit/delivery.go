package audit

import (
	"context"
	"encoding/json"
	"fmt"
)

type DeliveryFinding struct {
	NodeID                int64 `json:"finding_node_id,string"`
	ID                    int64 `json:"id,string"`
	Case                  *Case `json:"case,omitempty"`
	ReportFresh           bool  `json:"report_fresh"`
	ReportExists          bool  `json:"report_exists"`
	EvidenceVersion       int64 `json:"evidence_version"`
	ReportEvidenceVersion int64 `json:"report_evidence_version"`
}

type ReportCheck struct {
	FindingNodeID         int64 `json:"finding_node_id,string"`
	FindingID             int64 `json:"finding_id,string"`
	Exists                bool  `json:"report_exists"`
	EvidenceVersion       int64 `json:"evidence_version"`
	ReportEvidenceVersion int64 `json:"report_evidence_version"`
	Fresh                 bool  `json:"fresh"`
}

type DeliveryInput struct {
	RequireCodeMap  bool              `json:"require_code_map,omitempty"`
	TaskMode        string            `json:"task_mode,omitempty"`
	TaskRecords     []Record          `json:"task_records"`
	Findings        []DeliveryFinding `json:"findings"`
	ActiveIntents   int               `json:"active_intents"`
	RequireModeling bool              `json:"require_modeling"`
}

type DeliveryGate struct {
	Ready        bool               `json:"ready"`
	State        string             `json:"state"`
	SnapshotHash string             `json:"snapshot_sha256"`
	Coverage     CoverageAssessment `json:"coverage"`
	FindingCount int                `json:"finding_count"`
	Gaps         []string           `json:"gaps"`
	Limitations  []string           `json:"limitations"`
	Reports      []ReportCheck      `json:"report_checks,omitempty"`
}

// InspectDelivery checks current source and a consistent DB snapshot. Passing
// means material is ready for review, never that an exploit succeeded or every
// possible vulnerability was found. No model-supplied completion flag is read.
func InspectDelivery(ctx context.Context, root string, input DeliveryInput) (*DeliveryGate, error) {
	if err := VerifyRecords(input.TaskRecords); err != nil {
		return nil, err
	}
	m, err := SnapshotSource(ctx, root)
	if err != nil {
		return nil, err
	}
	g := &DeliveryGate{State: "incomplete", Gaps: []string{}, FindingCount: len(input.Findings),
		SnapshotHash: Digest(struct {
			Input    DeliveryInput
			Manifest *SourceManifest
		}{input, m}),
		Limitations: []string{"门禁核对材料、版本和引用，不替代独立漏洞复核", "语义单元及检查结论由审计者登记，引用匹配不能证明全文阅读或控制流可达", "排除文件单独计数，不计入已审文件；没有自动证明审计穷尽"}}
	s := Summarize(input.TaskRecords)
	var codeMap *CodeMap
	if s.CodeMap != nil {
		codeMap = &CodeMap{}
		if err := json.Unmarshal(s.CodeMap.Document, codeMap); err != nil {
			return nil, err
		}
		codeMap.Evidence = VerifySources(root, codeMap.Evidence)
	}
	if input.RequireCodeMap || codeMap != nil {
		g.Gaps = append(g.Gaps, AssessCodeMap(codeMap, m, true).Gaps...)
	}
	var model *ThreatModel
	if s.Model == nil && input.TaskMode != ModeCodeAudit {
		g.Gaps = append(g.Gaps, "缺少任务威胁模型")
	} else if s.Model != nil {
		model = &ThreatModel{}
		if err := json.Unmarshal(s.Model.Document, model); err != nil {
			return nil, err
		}
		if err := model.Validate(); err != nil {
			return nil, err
		}
		model.Evidence = VerifySources(root, model.Evidence)
		if codeMap != nil && model.CodeMapHash != s.CodeMap.ContentHash && input.TaskMode != ModeCodeAudit {
			g.Gaps = append(g.Gaps, "威胁模型未绑定当前代码地图")
		}
		if input.RequireModeling {
			status := AssessModeling(model, true, m.SHA256)
			g.Gaps = append(g.Gaps, status.Gaps...)
		} else if input.TaskMode != ModeCodeAudit {
			g.Gaps = append(g.Gaps, model.Gaps()...)
		}
	}
	if input.TaskMode == ModeThreatModel {
		if input.ActiveIntents > 0 {
			g.Gaps = append(g.Gaps, "独立威胁建模任务仍有审计意图，不能混合交付")
		}
		g.Ready = len(g.Gaps) == 0
		if g.Ready {
			g.State = "ready_for_review"
		}
		return g, nil
	}
	var ledger *CoverageLedger
	if s.Coverage != nil {
		ledger = &CoverageLedger{}
		if err := json.Unmarshal(s.Coverage.Document, ledger); err != nil {
			return nil, err
		}
		ledger.Evidence = VerifySources(root, ledger.Evidence)
		if err := BindCoverage(ledger, s.Model, input.TaskMode); err != nil {
			g.Gaps = append(g.Gaps, err.Error())
		}
		if model != nil && ledger.ModelHash != "" && ledger.Revision != model.Revision {
			g.Gaps = append(g.Gaps, "覆盖账本与威胁模型的源码版本不一致")
		}
	}
	g.Coverage = AssessCoverage(ledger, m)
	if codeMap != nil {
		g.Gaps = append(g.Gaps, CodeMapCoverageGaps(codeMap, ledger)...)
	}
	g.Gaps = append(g.Gaps, g.Coverage.Gaps...)
	if input.ActiveIntents > 0 {
		g.Gaps = append(g.Gaps, fmt.Sprintf("仍有 %d 个待执行或运行中的审计意图", input.ActiveIntents))
	}
	for _, f := range input.Findings {
		g.Reports = append(g.Reports, ReportCheck{FindingID: f.ID, FindingNodeID: f.NodeID, Exists: f.ReportExists, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion, Fresh: f.ReportFresh})
		prefix := fmt.Sprintf("漏洞 %d：", f.ID)
		if f.Case == nil {
			g.Gaps = append(g.Gaps, prefix+"缺少结构化审计材料")
			continue
		}
		// Copy through JSON: rechecking source must not rewrite the immutable input.
		b, _ := json.Marshal(f.Case)
		var c Case
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		c.TaskMode = ""
		if input.TaskMode == ModeCodeAudit {
			c.TaskMode = input.TaskMode
		}
		if err := c.Validate(); err != nil {
			g.Gaps = append(g.Gaps, prefix+err.Error())
			continue
		}
		c.Evidence = VerifySources(root, c.Evidence)
		if c.ThreatModel != nil {
			c.ThreatModel.Evidence = VerifySources(root, c.ThreatModel.Evidence)
		}
		for _, gap := range c.Assess().Gaps {
			g.Gaps = append(g.Gaps, prefix+gap)
		}
		if (input.TaskMode != ModeCodeAudit || c.ThreatModelHash != "") && (model == nil || s.Model.ContentHash != c.ThreatModelHash) {
			g.Gaps = append(g.Gaps, prefix+"威胁模型已修订，当前漏洞尚未重新绑定")
		}
		if !f.ReportFresh {
			g.Gaps = append(g.Gaps, prefix+"报告未生成或对应的证据版本已过期；update_finding_report用finding_node_id和当前evidence_version保存平台报告，写本地Markdown或推进审计链revision不能补齐此项")
		}
	}
	g.Ready = len(g.Gaps) == 0
	if g.Ready {
		g.State = "ready_for_review"
	}
	return g, nil
}
