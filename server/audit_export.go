package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

type checkedZipWriter struct {
	io.Writer
	hash hash.Hash
	size int64
}

func (w *checkedZipWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.hash.Write(b[:n])
	w.size += int64(n)
	return n, err
}

func checkedZipEntry(zw *zip.Writer, name string, files map[string]*checkedZipWriter) (io.Writer, error) {
	if _, exists := files[name]; exists {
		return nil, fmt.Errorf("重复证据包路径：%s", name)
	}
	w, err := zw.Create(name)
	if err != nil {
		return nil, err
	}
	c := &checkedZipWriter{Writer: w, hash: sha256.New()}
	files[name] = c
	return c, nil
}

func writeAuditZipEntries(create func(string) (io.Writer, error), f *db.DBFinding) error {
	prefix := fmt.Sprintf("audit/%d/", f.ID)
	write := func(name string, v any) error {
		w, err := create(prefix + name)
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(v)
	}
	if err := audit.VerifyRecords(f.AuditRecords); err != nil {
		return err
	}
	if err := audit.VerifyRecords(f.ThreatModelRecords); err != nil {
		return err
	}
	if err := write("history.json", f.AuditRecords); err != nil {
		return err
	}
	if err := write("reviews.json", f.AuditReviews); err != nil {
		return err
	}
	if err := write("threat-model-history.json", f.ThreatModelRecords); err != nil {
		return err
	}
	if codeMap := audit.Summarize(f.ThreatModelRecords).CodeMap; codeMap != nil {
		if err := write("code-map.json", json.RawMessage(codeMap.Document)); err != nil {
			return err
		}
	}
	if coverage := audit.Summarize(f.ThreatModelRecords).Coverage; coverage != nil {
		if err := write("coverage-ledger.json", json.RawMessage(coverage.Document)); err != nil {
			return err
		}
	}
	s := audit.Summarize(f.AuditRecords)
	if err := write("quality.json", s.Quality); err != nil {
		return err
	}
	if s.Case == nil {
		return nil
	}
	var c audit.Case
	if err := json.Unmarshal(s.Case.Document, &c); err != nil {
		return err
	}
	if err := write("case.json", c); err != nil {
		return err
	}
	if c.PoC != nil {
		if err := write("poc.json", c.PoC); err != nil {
			return err
		}
		w, err := create(prefix + "poc.txt")
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, c.PoC.Artifact); err != nil {
			return err
		}
	}
	for i, e := range c.Evidence {
		if err := write(fmt.Sprintf("sources/%d.json", i+1), e); err != nil {
			return err
		}
		w, err := create(fmt.Sprintf("%ssources/%d.txt", prefix, i+1))
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, e.Snippet); err != nil {
			return err
		}
	}
	for _, r := range s.Executions {
		if err := write(fmt.Sprintf("execution-%d.json", r.Revision), r.Document); err != nil {
			return err
		}
	}
	return nil
}

func writeZipManifest(zw *zip.Writer, files map[string]*checkedZipWriter) error {
	manifest := audit.BundleManifest{Version: audit.Version, Files: map[string]audit.BundleFile{}}
	for name, w := range files {
		manifest.Files[name] = audit.BundleFile{SHA256: hex.EncodeToString(w.hash.Sum(nil)), Size: w.size}
	}
	w, err := zw.Create("manifest.json")
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(manifest)
}
