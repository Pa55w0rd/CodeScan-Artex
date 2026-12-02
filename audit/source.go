package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const MaxSourceBytes = 2 << 20

// VerifySources confines all reads with os.Root, including symlink resolution.
// Exact line ranges avoid silently choosing one of several matching snippets.
// Missing or changed evidence remains visible, with Verified=false.
func VerifySources(rootPath string, refs []SourceEvidence) []SourceEvidence {
	out := append([]SourceEvidence{}, refs...)
	root, rootErr := os.OpenRoot(rootPath)
	if rootErr == nil {
		defer root.Close()
	}
	for i := range out {
		e := &out[i]
		e.Verified, e.Reason = false, ""
		expectedHash := e.SHA256
		e.SHA256 = ""
		if rootErr != nil {
			e.Reason = "源码目录不可用"
			continue
		}
		p := strings.ReplaceAll(e.Path, "\\", "/")
		if !filepath.IsLocal(p) || strings.Contains(p, ":") {
			e.Reason = "源码路径必须在当前任务源码目录内"
			continue
		}
		f, err := root.Open(filepath.FromSlash(p))
		if err != nil {
			e.Reason = "源码文件不可读取"
			continue
		}
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			f.Close()
			e.Reason = "源码引用不是普通文件"
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, MaxSourceBytes+1))
		f.Close()
		if err != nil || len(b) > MaxSourceBytes {
			e.Reason = "源码读取失败或超过大小上限"
			continue
		}
		h := sha256.Sum256(b)
		e.SHA256 = hex.EncodeToString(h[:])
		if expectedHash != "" && expectedHash != e.SHA256 {
			e.Reason = "源码 SHA-256 与已记录基线不一致"
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
		if e.StartLine < 1 || e.EndLine < e.StartLine || e.EndLine > len(lines) {
			e.Reason = "源码行范围无效"
			continue
		}
		actual := strings.Join(lines[e.StartLine-1:e.EndLine], "\n")
		quote := strings.TrimSuffix(strings.ReplaceAll(e.Snippet, "\r\n", "\n"), "\n")
		if strings.TrimSpace(quote) == "" || quote != actual {
			e.Reason = "片段与指定源码行不一致"
			continue
		}
		e.Path, e.Snippet, e.Verified = filepath.ToSlash(filepath.Clean(p)), actual, true
	}
	return out
}

func (m *ThreatModel) Validate() error {
	if m.SchemaVersion != Version || strings.TrimSpace(m.Scope) == "" || strings.TrimSpace(m.Revision) == "" {
		return fmt.Errorf("威胁模型版本或范围无效")
	}
	components, boundaries, flows, threats := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	add := func(ids map[string]bool, id string) error {
		if strings.TrimSpace(id) == "" || ids[id] {
			return fmt.Errorf("模型 ID 为空或重复：%q", id)
		}
		ids[id] = true
		return nil
	}
	for _, c := range m.Components {
		if err := add(components, c.ID); err != nil {
			return err
		}
		if c.Name == "" || (c.Kind != "external_entity" && c.Kind != "process" && c.Kind != "data_store") {
			return fmt.Errorf("组件名称或类型无效")
		}
	}
	if len(components) == 0 {
		return fmt.Errorf("components 数组不能为空。保存按完整模型替换，请保留已读取的组件、证据及其他既有内容；推荐用模型 JSON 文件维护后提交")
	}
	for _, b := range m.Boundaries {
		if err := add(boundaries, b.ID); err != nil {
			return err
		}
		for _, id := range b.ComponentIDs {
			if !components[id] {
				return fmt.Errorf("边界引用了未知组件：%s", id)
			}
		}
	}
	for _, f := range m.Flows {
		if err := add(flows, f.ID); err != nil {
			return err
		}
		if !components[f.From] || !components[f.To] {
			return fmt.Errorf("数据流端点不存在：%s", f.ID)
		}
		for _, id := range f.BoundaryIDs {
			if !boundaries[id] {
				return fmt.Errorf("数据流引用了未知信任边界：%s", id)
			}
		}
	}
	refs, err := evidenceIDs(m.Evidence)
	if err != nil {
		return err
	}
	for _, t := range m.Threats {
		if err := add(threats, t.ID); err != nil {
			return err
		}
		if !stride(t.STRIDE) || t.Scenario == "" {
			return fmt.Errorf("威胁 STRIDE 类别或场景无效")
		}
		for _, id := range t.FlowIDs {
			if !flows[id] {
				return fmt.Errorf("威胁引用了未知数据流：%s", id)
			}
		}
		for _, id := range t.EvidenceIDs {
			if !refs[id] {
				return fmt.Errorf("threats[%s].evidence_ids 引用了 evidence 数组中不存在的源码证据 ID %q；补齐真实证据或修正引用", t.ID, id)
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range m.Coverage {
		key := c.ComponentID + ":" + c.STRIDE
		if !components[c.ComponentID] || !stride(c.STRIDE) || seen[key] {
			return fmt.Errorf("覆盖记录引用无效或重复")
		}
		seen[key] = true
		if c.Status != "reviewed" && c.Status != "not_reviewed" && c.Status != "not_applicable" {
			return fmt.Errorf("未知覆盖状态")
		}
		if c.Reason == "" {
			return fmt.Errorf("覆盖记录必须说明依据或缺口")
		}
	}
	return m.validateModeling()
}

func (m *ThreatModel) Gaps() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, c := range m.Coverage {
		if c.Status != "not_reviewed" {
			seen[c.ComponentID+":"+c.STRIDE] = true
		}
	}
	for _, c := range m.Components {
		for _, s := range "STRIDE" {
			if !seen[c.ID+":"+string(s)] {
				out = append(out, c.ID+" 的 "+string(s)+" 类威胁尚未评审")
			}
		}
	}
	for _, e := range m.Evidence {
		if !e.Verified {
			out = append(out, "源码引用未校验："+e.ID)
		}
	}
	return out
}

func BindThreats(c *Case, m *ThreatModel) error {
	if len(c.ThreatIDs) == 0 {
		c.ThreatModelHash = ""
		c.ThreatModel = nil
		return nil
	}
	if m == nil {
		return fmt.Errorf("请先建立当前任务的威胁模型")
	}
	if c.Revision != m.Revision {
		return fmt.Errorf("漏洞与威胁模型的源码版本不一致")
	}
	if c.ThreatModelHash != "" && c.ThreatModelHash != Digest(m) {
		return fmt.Errorf("威胁模型已变化，请重新读取后提交")
	}
	ids := map[string]bool{}
	for _, t := range m.Threats {
		ids[t.ID] = true
	}
	for _, id := range c.ThreatIDs {
		if !ids[id] {
			return fmt.Errorf("当前威胁模型中没有威胁：%s", id)
		}
	}
	c.ThreatModelHash = Digest(m)
	c.ThreatModel = m
	return nil
}
