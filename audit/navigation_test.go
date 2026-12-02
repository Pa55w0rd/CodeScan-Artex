package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNavigationASTCandidatesAndFreshness(t *testing.T) {
	root := t.TempDir()
	src := []byte("package demo\nfunc Sink() {}\nfunc Entry() {\n // Sink() is not a call\n s := `Sink()`\n _ = s\n Sink()\n}\n")
	if err := os.WriteFile(filepath.Join(root, "app.go"), src, 0600); err != nil {
		t.Fatal(err)
	}
	req := NavigationRequest{Paths: []string{"app.go"}, Operation: "references", Query: "Sink"}
	out, err := NavigateSource(t.Context(), root, req)
	if err != nil || len(out.Hits) != 1 || out.Hits[0].Start != 7 || out.Hits[0].Enclosing != "Entry" {
		t.Fatal(out, err)
	}
	id := out.Hits[0].ID
	again, err := NavigateSource(t.Context(), root, req)
	if err != nil || again.Hits[0].ID != id {
		t.Fatal("相同源码ID不稳定", err)
	}
	if err = os.WriteFile(filepath.Join(root, "app.go"), append(src, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	changed, err := NavigateSource(t.Context(), root, req)
	if err != nil || changed.Hits[0].ID == id {
		t.Fatal("源码变化仍复用了旧ID", err)
	}
	req.Operation = "boundary"
	req.Line = 7
	out, err = NavigateSource(t.Context(), root, req)
	if err != nil || out.Hits[0].Name != "Entry" || out.Hits[0].End != 8 {
		t.Fatal(out, err)
	}
	req.Operation = "callees"
	req.Query = "Entry"
	out, err = NavigateSource(t.Context(), root, req)
	if err != nil || len(out.Hits) != 1 || out.Hits[0].Precision != "go_ast_call_unresolved" {
		t.Fatal(out, err)
	}
}

func TestNavigationPartialAndUnsupportedNeverBecomeCoverage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("# Sink()\ndef Entry():\n    Sink()\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := NavigateSource(t.Context(), root, NavigationRequest{Paths: []string{"app.py"}, Operation: "references", Query: "Sink", Limit: 1})
	if err != nil || !out.Partial || !out.HasMore || out.NextOffset != 1 || out.Total != 2 || out.Hits[0].Precision != "unparsed_text_candidate" {
		t.Fatal(out, err)
	}
	out, err = NavigateSource(t.Context(), root, NavigationRequest{Paths: []string{"app.py"}, Operation: "callees", Query: "Entry"})
	if err != nil || len(out.Hits) != 0 || len(out.Gaps) < 3 {
		t.Fatal(out, err)
	}
	for _, p := range []string{"../secret", "/tmp/x", "C:/secret", "sub\\secret"} {
		if _, err = NavigateSource(t.Context(), root, NavigationRequest{Paths: []string{p}, Operation: "symbols"}); err == nil {
			t.Fatal("路径越界未拒绝", p)
		}
	}
	if err = os.WriteFile(filepath.Join(root, "broken.go"), []byte("package main\nfunc incomplete("), 0600); err != nil {
		t.Fatal(err)
	}
	out, err = NavigateSource(t.Context(), root, NavigationRequest{Paths: []string{"broken.go", "missing.go"}, Operation: "symbols"})
	if err != nil || len(out.Gaps) < 4 || !out.Partial {
		t.Fatal(out, err)
	}
}
