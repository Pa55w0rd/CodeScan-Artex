package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

func TestCoverageCLIRecordsIncompleteWithoutChangingSource(t *testing.T) {
	root, output := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(output, "manifest.json")
	if err := run([]string{"inventory", "-source", root, "-out", manifestPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m audit.SourceManifest
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	l := audit.CoverageLedger{SchemaVersion: audit.CoverageVersion, Revision: "fixture", ManifestHash: m.SHA256}
	b, _ = json.Marshal(l)
	ledgerPath := filepath.Join(output, "ledger.json")
	if err = os.WriteFile(ledgerPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	resultPath := filepath.Join(output, "result.json")
	if err = run([]string{"verify-coverage", "-source", root, "-ledger", ledgerPath, "-out", resultPath}, &bytes.Buffer{}); err == nil {
		t.Fatal("incomplete coverage returned success")
	}
	if _, err = os.Stat(resultPath); err != nil {
		t.Fatal("incomplete result was not retained")
	}
	if err = run([]string{"inventory", "-source", root, "-out", filepath.Join(root, "output.json")}, &bytes.Buffer{}); err == nil {
		t.Fatal("output was allowed to change source inventory")
	}
}
