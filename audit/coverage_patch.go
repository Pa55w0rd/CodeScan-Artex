package audit

import (
	"encoding/json"
	"fmt"
)

// MergeCoveragePatch upserts explicit entries, retaining all omitted checks.
// PrepareCoverage must still verify the fresh source manifest and citations.
// Binding changes require a deliberate full replacement, never implicit reuse.
func MergeCoveragePatch(base *CoverageLedger, patch *CoverageLedger) (*CoverageLedger, error) {
	if patch == nil || patch.Revision == "" || patch.ManifestHash == "" {
		return nil, fmt.Errorf("增量覆盖必须提供实际 source_revision 和 source_manifest_sha256")
	}
	l := &CoverageLedger{SchemaVersion: CoverageVersion, Revision: patch.Revision, ManifestHash: patch.ManifestHash, ModelHash: patch.ModelHash, CodeMapHash: patch.CodeMapHash}
	if base != nil {
		if base.Revision != patch.Revision || base.ManifestHash != patch.ManifestHash || base.ModelHash != patch.ModelHash || base.CodeMapHash != patch.CodeMapHash {
			return nil, fmt.Errorf("增量覆盖的源码或模型绑定与当前账本不同；重新读取后明确重建，不能沿用过期检查")
		}
		raw, err := json.Marshal(base)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, l); err != nil {
			return nil, err
		}
	}
	fileIndex := map[string]int{}
	for i, entry := range l.Files {
		fileIndex[entry.Path] = i
	}
	seen := map[string]bool{}
	for _, entry := range patch.Files {
		if entry.Path == "" || seen[entry.Path] {
			return nil, fmt.Errorf("增量文件路径为空或重复：%s", entry.Path)
		}
		seen[entry.Path] = true
		if i, ok := fileIndex[entry.Path]; ok {
			l.Files[i] = entry
		} else {
			fileIndex[entry.Path] = len(l.Files)
			l.Files = append(l.Files, entry)
		}
	}
	evidenceIndex := map[string]int{}
	for i, entry := range l.Evidence {
		evidenceIndex[entry.ID] = i
	}
	seen = map[string]bool{}
	for _, entry := range patch.Evidence {
		if entry.ID == "" || seen[entry.ID] {
			return nil, fmt.Errorf("增量证据 ID 为空或重复：%s", entry.ID)
		}
		seen[entry.ID] = true
		if i, ok := evidenceIndex[entry.ID]; ok {
			l.Evidence[i] = entry
		} else {
			evidenceIndex[entry.ID] = len(l.Evidence)
			l.Evidence = append(l.Evidence, entry)
		}
	}
	unitKey := func(u CoverageUnit) string {
		return Digest([]string{u.Surface, u.Boundary, u.Subsystem, u.AttackClass, u.Lifecycle})
	}
	unitIndex := map[string]int{}
	for i, entry := range l.Units {
		unitIndex[unitKey(entry)] = i
	}
	seen = map[string]bool{}
	for _, entry := range patch.Units {
		key := unitKey(entry)
		if seen[key] {
			return nil, fmt.Errorf("增量语义覆盖单元重复")
		}
		seen[key] = true
		if i, ok := unitIndex[key]; ok {
			l.Units[i] = entry
		} else {
			unitIndex[key] = len(l.Units)
			l.Units = append(l.Units, entry)
		}
	}
	l.Manifest = nil // Always reconstructed by the host from the actual source.
	return l, nil
}
