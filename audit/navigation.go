package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const NavigationVersion = "source-navigation/v1"

type NavigationRequest struct {
	Paths     []string `json:"paths"`
	Operation string   `json:"operation"` // symbols / references / callees / boundary
	Query     string   `json:"query"`
	Line      int      `json:"line"`
	Offset    int      `json:"offset"`
	Limit     int      `json:"limit"`
}
type NavigationHit struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	FileHash  string `json:"file_sha256"`
	Name      string `json:"name"`
	Enclosing string `json:"enclosing,omitempty"`
	Start     int    `json:"start_line"`
	End       int    `json:"end_line"`
	Precision string `json:"precision"`
}
type NavigationResult struct {
	Version    string            `json:"version"`
	Hits       []NavigationHit   `json:"hits"`
	Files      map[string]string `json:"file_sha256"`
	Gaps       []string          `json:"gaps"`
	Partial    bool              `json:"partial"`
	HasMore    bool              `json:"has_more"`
	NextOffset int               `json:"next_offset"`
	Total      int               `json:"total"`
}

// Navigation never writes coverage. Go uses its native AST; other supported
// stacks return explicitly unparsed text candidates. Neither resolves runtime
// dispatch, authentication, reachability, or dependency implementations.
func NavigateSource(ctx context.Context, rootPath string, req NavigationRequest) (*NavigationResult, error) {
	if len(req.Paths) == 0 || len(req.Paths) > 32 {
		return nil, fmt.Errorf("请提供1至32个源码相对路径，先用Glob定位，分批导航")
	}
	if req.Offset < 0 || req.Offset > 100000 || req.Line < 0 || len(req.Query) > 200 {
		return nil, fmt.Errorf("导航范围或查询无效")
	}
	switch req.Operation {
	case "symbols", "references", "callees", "boundary":
	default:
		return nil, fmt.Errorf("operation必须为symbols/references/callees/boundary")
	}
	if (req.Operation == "references" || req.Operation == "callees") && strings.TrimSpace(req.Query) == "" {
		return nil, fmt.Errorf("references/callees需要query符号")
	}
	if req.Operation == "boundary" && req.Line <= 0 {
		return nil, fmt.Errorf("boundary需要正整数line")
	}
	if req.Limit <= 0 {
		req.Limit = 30
	}
	req.Limit = min(req.Limit, 100)
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out := &NavigationResult{Version: NavigationVersion, Hits: []NavigationHit{}, Files: map[string]string{}, Gaps: []string{"仅检查paths指定文件；AST调用位置不等于已解析调用图，动态分派、反射、宏和依赖仍须查源码", "导航和读取行为不产生语义审计覆盖，也不证明入口可达或漏洞成立"}, Partial: true}
	seen := map[string]bool{}
	for _, p := range req.Paths {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if path.Clean(p) != p || p == "." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\:") {
			return nil, fmt.Errorf("非法源码相对路径：%s", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		info, e := root.Lstat(p)
		if e != nil || !info.Mode().IsRegular() || info.Size() > MaxSourceBytes {
			out.Gaps = append(out.Gaps, p+"：缺失、符号链接、非普通文件或超过2MiB上限")
			continue
		}
		f, e := root.Open(p)
		if e != nil {
			out.Gaps = append(out.Gaps, p+"：无法读取")
			continue
		}
		opened, statErr := f.Stat()
		b, readErr := io.ReadAll(io.LimitReader(f, MaxSourceBytes+1))
		f.Close()
		after, afterErr := root.Lstat(p)
		if statErr != nil || !os.SameFile(info, opened) || readErr != nil || len(b) > MaxSourceBytes || int64(len(b)) != info.Size() || afterErr != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
			out.Gaps = append(out.Gaps, p+"：读取失败或读取时源码变化")
			continue
		}
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			out.Gaps = append(out.Gaps, p+"：二进制或非UTF8，未解析")
			continue
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(b))
		out.Files[p] = hash
		if strings.EqualFold(path.Ext(p), ".go") {
			hits, e := navigateGo(p, hash, b, req)
			if e != nil {
				out.Gaps = append(out.Gaps, p+"：Go解析失败，不能视为无符号/无调用者")
				continue
			}
			out.Hits = append(out.Hits, hits...)
		} else {
			hits, gap := navigateText(p, hash, b, req)
			out.Hits = append(out.Hits, hits...)
			out.Gaps = append(out.Gaps, p+"："+gap)
		}
	}
	sort.Slice(out.Hits, func(i, j int) bool {
		a, b := out.Hits[i], out.Hits[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.ID < b.ID
	})
	out.Total = len(out.Hits)
	start := min(req.Offset, len(out.Hits))
	end := min(start+req.Limit, len(out.Hits))
	out.Hits = out.Hits[start:end]
	out.HasMore = end < out.Total
	if out.HasMore {
		out.NextOffset = end
	}
	return out, nil
}

func navigationHit(p, hash, name, enclosing, precision string, start, end int) NavigationHit {
	h := NavigationHit{Path: p, FileHash: hash, Name: name, Enclosing: enclosing, Start: start, End: end, Precision: precision}
	h.ID = Digest(struct {
		Version string
		Hit     NavigationHit
	}{NavigationVersion, h})
	return h
}
func navigateGo(p, hash string, b []byte, req NavigationRequest) ([]NavigationHit, error) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, p, b, 0)
	if err != nil {
		return nil, err
	}
	var functions []NavigationHit
	ast.Inspect(f, func(n ast.Node) bool {
		name := ""
		switch fn := n.(type) {
		case *ast.FuncDecl:
			name = fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				start, end := fs.Position(fn.Recv.List[0].Type.Pos()).Offset, fs.Position(fn.Recv.List[0].Type.End()).Offset
				name = string(b[start:end]) + "." + name
			}
		case *ast.FuncLit:
			name = "<anonymous>"
		default:
			return true
		}
		functions = append(functions, navigationHit(p, hash, name, "", "go_ast_declaration", fs.Position(n.Pos()).Line, fs.Position(n.End()).Line))
		return true
	})
	var out []NavigationHit
	if req.Operation == "symbols" {
		for _, fn := range functions {
			if req.Query == "" || strings.Contains(fn.Name, req.Query) {
				out = append(out, fn)
			}
		}
		return out, nil
	}
	if req.Operation == "boundary" {
		for _, fn := range functions {
			if fn.Start <= req.Line && req.Line <= fn.End {
				out = append(out, fn)
			}
		}
		return out, nil
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch target := call.Fun.(type) {
		case *ast.Ident:
			name = target.Name
		case *ast.SelectorExpr:
			name = target.Sel.Name
		default:
			name = "<unresolved>"
		}
		line := fs.Position(call.Pos()).Line
		enclosing := ""
		width := int(^uint(0) >> 1)
		for _, fn := range functions {
			if fn.Start <= line && line <= fn.End && fn.End-fn.Start < width {
				enclosing = fn.Name
				width = fn.End - fn.Start
			}
		}
		if (req.Operation == "references" && name == req.Query) || (req.Operation == "callees" && enclosing == req.Query) {
			out = append(out, navigationHit(p, hash, name, enclosing, "go_ast_call_unresolved", line, fs.Position(call.End()).Line))
		}
		return true
	})
	return out, nil
}

var textDeclaration = regexp.MustCompile(`(?:\b(?:async\s+)?(?:def|function|func|fn|fun)\s+|\b(?:class|interface|trait|struct)\s+|\b(?:const|let|var)\s+)([A-Za-z_$][A-Za-z0-9_$]*)`)

func navigateText(p, hash string, b []byte, req NavigationRequest) ([]NavigationHit, string) {
	if !strings.Contains("|.py|.js|.jsx|.ts|.tsx|.java|.kt|.cs|.php|.rb|.rs|.c|.h|.cpp|.hpp|", "|"+strings.ToLower(path.Ext(p))+"|") {
		return nil, "不支持的语法，未解析；请使用Read/Grep继续核验"
	}
	if req.Operation == "boundary" || req.Operation == "callees" {
		return nil, "此语言尚未接入语法解析器，函数边界/被调关系未知，请使用Read/Grep核验"
	}
	var out []NavigationHit
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(req.Query) + `\b`)
	for i, line := range strings.Split(string(b), "\n") {
		name := ""
		if req.Operation == "symbols" {
			if m := textDeclaration.FindStringSubmatch(line); len(m) > 1 && (req.Query == "" || strings.Contains(m[1], req.Query)) {
				name = m[1]
			}
		} else if word.MatchString(line) {
			name = req.Query
		}
		if name != "" {
			out = append(out, navigationHit(p, hash, name, "", "unparsed_text_candidate", i+1, i+1))
		}
	}
	return out, "仅文本候选，可能包含注释/字符串且会漏报；未解析类型、函数边界和调用关系，零命中不代表无符号或无调用者"
}
