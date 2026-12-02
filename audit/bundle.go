package audit

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

type BundleFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size_bytes"`
}
type BundleManifest struct {
	Version string                `json:"schema_version"`
	Files   map[string]BundleFile `json:"files"`
}

// VerifyBundle reads compressed entries without extracting or executing them.
func VerifyBundle(path string) error {
	z, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer z.Close()
	entries := map[string]*zip.File{}
	var total uint64
	for _, f := range z.File {
		if !fs.ValidPath(f.Name) || strings.Contains(f.Name, "\\") || entries[f.Name] != nil {
			return fmt.Errorf("证据包存在非法或重复路径：%s", f.Name)
		}
		entries[f.Name] = f
		total += f.UncompressedSize64
		if f.UncompressedSize64 > 1<<30 || total > 1<<30 || len(entries) > 100000 {
			return fmt.Errorf("证据包超过离线校验大小上限")
		}
	}
	mf := entries["manifest.json"]
	if mf == nil {
		return fmt.Errorf("缺少 SHA-256 清单")
	}
	r, err := mf.Open()
	if err != nil {
		return err
	}
	var m BundleManifest
	manifestBytes, readErr := io.ReadAll(io.LimitReader(r, (16<<20)+1))
	closeErr := r.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if len(manifestBytes) > 16<<20 {
		return fmt.Errorf("清单超过16 MiB上限")
	}
	err = json.Unmarshal(manifestBytes, &m)
	if err != nil {
		return err
	}
	if m.Version != Version || len(m.Files) != len(entries)-1 {
		return fmt.Errorf("证据包版本或文件数量与清单不一致")
	}
	for name, want := range m.Files {
		f := entries[name]
		if f == nil || name == "manifest.json" || want.Size < 0 || uint64(want.Size) != f.UncompressedSize64 {
			return fmt.Errorf("清单文件缺失或长度不一致：%s", name)
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(r, want.Size+1))
		closeErr := r.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
			return fmt.Errorf("证据文件 SHA-256 不匹配：%s", name)
		}
	}
	return nil
}
