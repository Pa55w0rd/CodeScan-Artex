package agent

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/audit"
)

func coverageReplacementLoss(before, after *audit.CoverageLedger) error {
	if before == nil || before.ManifestHash != after.ManifestHash {
		return nil
	}
	files := map[string]string{}
	for _, f := range after.Files {
		files[f.Path] = f.Status
	}
	lostFiles := 0
	for _, f := range before.Files {
		if (f.Status == "reviewed" || f.Status == "excluded") && (files[f.Path] == "" || files[f.Path] == "pending") {
			lostFiles++
		}
	}
	units := map[string]bool{}
	for _, u := range after.Units {
		units[audit.Digest([]string{u.Surface, u.Boundary, u.Subsystem, u.AttackClass, u.Lifecycle})] = true
	}
	lostUnits := 0
	for _, u := range before.Units {
		if !units[audit.Digest([]string{u.Surface, u.Boundary, u.Subsystem, u.AttackClass, u.Lifecycle})] {
			lostUnits++
		}
	}
	evidence := map[string]bool{}
	for _, e := range after.Evidence {
		evidence[e.ID] = true
	}
	lostEvidence := 0
	for _, e := range before.Evidence {
		if !evidence[e.ID] {
			lostEvidence++
		}
	}
	if lostFiles+lostUnits+lostEvidence > 0 {
		return fmt.Errorf("完整替换会撤销%d条已有文件分类、移除%d个覆盖单元和%d条证据，未执行保存。小批更新请用ledger_patch/ledger_patch_path；确需撤销旧检查时提供replace_reason说明依据", lostFiles, lostUnits, lostEvidence)
	}
	return nil
}

func findingReplacementLoss(before, after *audit.Case) error {
	if before == nil {
		return nil
	}
	ids := map[string]bool{}
	for _, e := range after.Evidence {
		ids[e.ID] = true
	}
	lost := 0
	for _, e := range before.Evidence {
		if !ids[e.ID] {
			lost++
		}
	}
	sections := []string{}
	if len(after.Trace) < len(before.Trace) {
		sections = append(sections, "trace")
	}
	if len(after.Controls) < len(before.Controls) {
		sections = append(sections, "controls")
	}
	if len(after.Preconditions) < len(before.Preconditions) {
		sections = append(sections, "preconditions")
	}
	if before.PoC != nil && after.PoC == nil {
		sections = append(sections, "poc")
	}
	if before.Reasoning != nil && after.Reasoning == nil {
		sections = append(sections, "reasoning")
	}
	if lost > 0 || len(sections) > 0 {
		return fmt.Errorf("完整替换会移除%d条旧证据或减少材料节[%s]，未执行保存。局部修改请用case_patch；确需修正或删除旧材料时提供replace_reason说明依据", lost, strings.Join(sections, ","))
	}
	return nil
}
