package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

const CoverageVersion = "artex-coverage/v1"

type SourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Bytes  int64  `json:"bytes"`
	Kind   string `json:"kind"` // text / binary / unsupported
	Issue  string `json:"issue,omitempty"`
}

type SourceManifest struct {
	Files  []SourceFile `json:"files"`
	SHA256 string       `json:"sha256"`
	Policy string       `json:"policy"`
}

// SnapshotSource inventories hidden configuration and build/dist files too.
// It never follows links or executes target code. Budget exhaustion is an error,
// not a successful but silently truncated inventory.
func SnapshotSource(ctx context.Context, rootPath string) (*SourceManifest, error) {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, fmt.Errorf("源码目录不可用：%w", err)
	}
	defer root.Close()
	m := &SourceManifest{Files: []SourceFile{}, Policy: "all-entries-except-dot-git; no-follow; max-20000-files-128MiB-read-2MiB-per-file/v1"}
	var total int64
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if len(m.Files) >= 20000 {
			return fmt.Errorf("源码清单超过 20000 项；请明确拆分审计范围")
		}
		f := SourceFile{Path: path, Kind: "unsupported"}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		f.Bytes = info.Size()
		if !info.Mode().IsRegular() || info.Size() > MaxSourceBytes {
			f.Issue = "非普通文件、链接或超过 2 MiB；须显式登记排除依据，不能记作已审"
			m.Files = append(m.Files, f)
			return nil
		}
		r, err := root.Open(path)
		if err != nil {
			return err
		}
		opened, statErr := r.Stat()
		if statErr != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
			r.Close()
			return fmt.Errorf("清单生成时文件身份发生变化：%s", path)
		}
		b, readErr := io.ReadAll(io.LimitReader(r, MaxSourceBytes+1))
		r.Close()
		after, afterErr := root.Lstat(path)
		if readErr != nil || len(b) > MaxSourceBytes || int64(len(b)) != f.Bytes || afterErr != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) || !after.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("源码读取失败、超限或清单生成时发生变化：%s", path)
		}
		total += int64(len(b))
		if total > 128<<20 {
			return fmt.Errorf("源码清单读取超过 128 MiB；请明确拆分审计范围")
		}
		h := sha256.Sum256(b)
		f.SHA256 = hex.EncodeToString(h[:])
		f.Kind = "text"
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			f.Kind = "binary"
		}
		m.Files = append(m.Files, f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	m.SHA256 = Digest(struct {
		Files  []SourceFile `json:"files"`
		Policy string       `json:"policy"`
	}{m.Files, m.Policy})
	return m, nil
}

type FileCoverage struct {
	Path   string `json:"path"`
	Status string `json:"status"` // pending / reviewed / excluded
	Reason string `json:"reason"`
}

type CoverageUnit struct {
	ID          string   `json:"id"`
	Surface     string   `json:"surface"`
	Boundary    string   `json:"boundary"`
	Subsystem   string   `json:"subsystem"`
	AttackClass string   `json:"attack_class"`
	Lifecycle   string   `json:"lifecycle"`
	Status      string   `json:"status"` // planned / reviewed / blocked / not_applicable
	Paths       []string `json:"paths"`
	EvidenceIDs []string `json:"evidence_ids"`
	Invariant   string   `json:"invariant"`
	Method      string   `json:"method"` // source / structure
	Result      string   `json:"result"`
	Reason      string   `json:"reason"`
}

type CoverageLedger struct {
	CodeMapHash   string           `json:"code_map_sha256,omitempty"`
	SchemaVersion string           `json:"schema_version"`
	Revision      string           `json:"source_revision"`
	ManifestHash  string           `json:"source_manifest_sha256"`
	ModelHash     string           `json:"threat_model_sha256,omitempty"`
	Manifest      *SourceManifest  `json:"source_manifest,omitempty"` // host-owned
	Files         []FileCoverage   `json:"files"`
	Units         []CoverageUnit   `json:"units"`
	Evidence      []SourceEvidence `json:"evidence"`
}

func BindCoverage(l *CoverageLedger, record *Record, mode ...string) error {
	if len(mode) > 0 && mode[0] == ModeCodeAudit && l.ModelHash == "" {
		return nil
	}
	if record == nil || record.Kind != "threat_model" {
		return fmt.Errorf("请先建立当前任务威胁模型")
	}
	if l.ModelHash != record.ContentHash {
		return fmt.Errorf("覆盖账本未绑定当前威胁模型；请重新读取 get_audit_coverage")
	}
	var m ThreatModel
	if err := json.Unmarshal(record.Document, &m); err != nil {
		return err
	}
	if l.Revision != m.Revision {
		return fmt.Errorf("覆盖账本与威胁模型的源码版本不一致")
	}
	return nil
}

type CoverageAssessment struct {
	Ready         bool     `json:"ready"`
	Files         int      `json:"files"`
	ReviewedFiles int      `json:"reviewed_files"`
	ExcludedFiles int      `json:"excluded_files"`
	PendingFiles  int      `json:"pending_files"`
	Units         int      `json:"units"`
	ReviewedUnits int      `json:"reviewed_units"`
	Gaps          []string `json:"gaps"`
}

// PrepareCoverage overwrites every model-provided host field and fills omitted
// files as pending. A fresh manifest is mandatory even when reusing old checks.
func PrepareCoverage(ctx context.Context, root string, l *CoverageLedger) error {
	if l.SchemaVersion != CoverageVersion || strings.TrimSpace(l.Revision) == "" {
		return fmt.Errorf("覆盖账本版本或源码版本无效")
	}
	m, err := SnapshotSource(ctx, root)
	if err != nil {
		return err
	}
	if l.ManifestHash != m.SHA256 {
		return fmt.Errorf("源码清单已变化或未绑定；请重新读取 get_audit_coverage")
	}
	l.Manifest = m
	files := map[string]SourceFile{}
	for _, f := range m.Files {
		files[f.Path] = f
	}
	seen := map[string]bool{}
	for _, f := range l.Files {
		if _, ok := files[f.Path]; !ok || seen[f.Path] {
			return fmt.Errorf("覆盖文件不在当前清单内或重复：%s", f.Path)
		}
		if f.Status != "pending" && f.Status != "reviewed" && f.Status != "excluded" {
			return fmt.Errorf("未知文件覆盖状态")
		}
		seen[f.Path] = true
	}
	for _, f := range m.Files {
		if !seen[f.Path] {
			l.Files = append(l.Files, FileCoverage{Path: f.Path, Status: "pending"})
		}
	}
	sort.Slice(l.Files, func(i, j int) bool { return l.Files[i].Path < l.Files[j].Path })
	if _, err = evidenceIDs(l.Evidence); err != nil {
		return err
	}
	l.Evidence = VerifySources(root, l.Evidence)
	for _, e := range l.Evidence {
		if f, ok := files[e.Path]; !ok || (e.Verified && e.SHA256 != f.SHA256) {
			return fmt.Errorf("覆盖引用与当前源码清单不一致：%s", e.Path)
		}
	}
	unitIDs := map[string]bool{}
	for i := range l.Units {
		u := &l.Units[i]
		if !nonempty([]string{u.Surface, u.Boundary, u.Subsystem, u.AttackClass, u.Lifecycle}) {
			return fmt.Errorf("覆盖单元缺少入口、边界、子系统、攻击类别或生命周期")
		}
		u.ID = Digest([]string{u.Surface, u.Boundary, u.Subsystem, u.AttackClass, u.Lifecycle})
		if unitIDs[u.ID] {
			return fmt.Errorf("覆盖语义单元重复")
		}
		unitIDs[u.ID] = true
		if u.Status != "planned" && u.Status != "reviewed" && u.Status != "blocked" && u.Status != "not_applicable" {
			return fmt.Errorf("未知语义覆盖状态")
		}
		for _, p := range u.Paths {
			if _, ok := files[p]; !ok {
				return fmt.Errorf("覆盖单元引用了清单外路径：%s", p)
			}
		}
	}
	return nil
}

func AssessCoverage(l *CoverageLedger, current *SourceManifest) CoverageAssessment {
	a := CoverageAssessment{Gaps: []string{}}
	gap := func(s string) { a.Gaps = append(a.Gaps, s) }
	if l == nil || l.Manifest == nil || current == nil {
		gap("尚未建立绑定源码清单的语义覆盖账本")
		return a
	}
	if l.ManifestHash != current.SHA256 || l.Manifest.SHA256 != current.SHA256 || Digest(l.Manifest) != Digest(current) {
		gap("源码清单已变化，旧覆盖检查须重新签收")
	}
	refs := map[string]SourceEvidence{}
	currentFiles := map[string]SourceFile{}
	for _, f := range current.Files {
		currentFiles[f.Path] = f
	}
	for _, e := range l.Evidence {
		if f, ok := currentFiles[e.Path]; !ok || !e.Verified || f.SHA256 == "" || f.SHA256 != e.SHA256 {
			gap("覆盖源码引用未通过当前清单核验：" + e.ID)
			e.Verified = false
		}
		refs[e.ID] = e
	}
	reviewedPaths := map[string]bool{}
	a.Units = len(l.Units)
	if a.Units == 0 {
		gap("没有语义覆盖单元；文件数量不能代替安全审查")
	}
	for _, u := range l.Units {
		if u.Status == "not_applicable" && strings.TrimSpace(u.Reason) != "" {
			continue
		}
		valid := u.Status == "reviewed" && nonempty(u.Paths) && nonempty(u.EvidenceIDs) &&
			nonempty([]string{u.Invariant, u.Result}) && (u.Method == "source" || u.Method == "structure")
		paths := map[string]bool{}
		for _, p := range u.Paths {
			paths[p] = true
		}
		supported := map[string]bool{}
		for _, id := range u.EvidenceIDs {
			e, ok := refs[id]
			if !ok || !e.Verified || !paths[e.Path] {
				valid = false
			} else {
				supported[e.Path] = true
			}
		}
		for p := range paths {
			valid = valid && supported[p]
		}
		if !valid {
			gap("覆盖单元未闭合或缺少核验引用：" + u.Surface + " / " + u.AttackClass + " / " + u.Lifecycle)
			continue
		}
		a.ReviewedUnits++
		for p := range paths {
			reviewedPaths[p] = true
		}
	}
	byPath := map[string]FileCoverage{}
	for _, f := range l.Files {
		byPath[f.Path] = f
	}
	for _, f := range current.Files {
		a.Files++
		r := byPath[f.Path]
		switch {
		case r.Status == "excluded" && strings.TrimSpace(r.Reason) != "":
			a.ExcludedFiles++
		case r.Status == "reviewed" && reviewedPaths[f.Path] && f.Kind == "text" && strings.TrimSpace(r.Reason) != "":
			a.ReviewedFiles++
		default:
			a.PendingFiles++
			gap("文件未审或缺少排除依据：" + f.Path)
		}
	}
	if a.Files == 0 || a.ReviewedFiles == 0 {
		gap("没有任何实际语义检查支持的源码文件")
	}
	a.Ready = len(a.Gaps) == 0
	return a
}
