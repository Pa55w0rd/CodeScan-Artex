package audit

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBundleRejectsTamperingExtraFilesAndTrailingJSON(t *testing.T) {
	data := []byte("original evidence")
	h := sha256.Sum256(data)
	manifest := BundleManifest{Version: Version, Files: map[string]BundleFile{"evidence.txt": {SHA256: hex.EncodeToString(h[:]), Size: int64(len(data))}}}
	for _, tc := range []struct {
		name        string
		body        []byte
		extra, tail bool
		wantOK      bool
	}{
		{"valid", data, false, false, true},
		{"tampered", []byte("changed evidence!"), false, false, false},
		{"extra-file", data, true, false, false},
		{"trailing-JSON", data, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "evidence.zip")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			z := zip.NewWriter(f)
			w, err := z.Create("evidence.txt")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write(tc.body); err != nil {
				t.Fatal(err)
			}
			if tc.extra {
				w, _ = z.Create("unlisted.txt")
				_, _ = w.Write([]byte("unlisted"))
			}
			w, _ = z.Create("manifest.json")
			if err = json.NewEncoder(w).Encode(manifest); err != nil {
				t.Fatal(err)
			}
			if tc.tail {
				_, _ = w.Write([]byte("{}"))
			}
			if err = z.Close(); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			if err = VerifyBundle(path); (err == nil) != tc.wantOK {
				t.Fatalf("verify=%v wantOK=%v", err, tc.wantOK)
			}
		})
	}
}
