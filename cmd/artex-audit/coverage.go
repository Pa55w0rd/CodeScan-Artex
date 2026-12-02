package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/audit"
)

func runCoverage(args []string, output io.Writer) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(output)
	root := fs.String("source", "", "上传源码的根目录")
	out := fs.String("out", "", "结果JSON，须位于源码目录外")
	ledgerPath := fs.String("ledger", "", "覆盖账本JSON；verify-coverage必填")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *root == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("必须提供 -source 和 -out；不接受多余位置参数")
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	absOut, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absOut)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("结果须保存在源码目录外，避免输出改变被核验的清单")
	}
	var result any
	var ready = true
	if args[0] == "inventory" {
		result, err = audit.SnapshotSource(context.Background(), *root)
	} else {
		if *ledgerPath == "" {
			return errors.New("verify-coverage 必须提供 -ledger")
		}
		f, e := os.Open(*ledgerPath)
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
		f.Close()
		if e != nil || len(b) > 4<<20 {
			return errors.New("账本读取失败或超过 4 MiB")
		}
		var ledger audit.CoverageLedger
		if e = json.Unmarshal(b, &ledger); e != nil {
			return e
		}
		if e = audit.PrepareCoverage(context.Background(), *root, &ledger); e != nil {
			return e
		}
		assessment := audit.AssessCoverage(&ledger, ledger.Manifest)
		ready = assessment.Ready
		result = struct {
			Ledger     audit.CoverageLedger     `json:"ledger"`
			Assessment audit.CoverageAssessment `json:"assessment"`
		}{ledger, assessment}
	}
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0600); err != nil {
		return err
	}
	fmt.Fprintf(output, "源码覆盖检查结果已写入：%s\n", *out)
	if !ready {
		return errors.New("覆盖账本尚有缺口；结果已保留，不可声明完整交付")
	}
	return nil
}
