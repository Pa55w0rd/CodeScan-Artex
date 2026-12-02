// artex-audit runs explicitly requested local reproductions outside the agent
// process. No shell, model credentials, production target or remote DNS is used.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Autumn-27/artex/audit"
)

func run(args []string, output io.Writer) error {
	if len(args) > 0 && (args[0] == "inventory" || args[0] == "verify-coverage") {
		return runCoverage(args, output)
	}
	if len(args) == 2 && args[0] == "check-bundle" {
		if err := audit.VerifyBundle(args[1]); err != nil {
			return err
		}
		fmt.Fprintln(output, "证据包文件数量、长度及 SHA-256 校验通过。")
		return nil
	}
	if len(args) == 0 || (args[0] != "verify" && args[0] != "run-http") {
		return errors.New("用法：artex-audit verify|run-http -case case.json -source 源码目录 -out 结果.json；run-http 另需 -target http://127.0.0.1:端口；inventory/verify-coverage 可离线检查源码覆盖")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(output)
	casePath := fs.String("case", "", "漏洞审计契约 JSON")
	source := fs.String("source", "", "对应的只读源码根目录")
	out := fs.String("out", "", "结果文件")
	target := fs.String("target", "", "本地复现环境 origin（只允许回环 IP）")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *casePath == "" || *source == "" || *out == "" {
		return errors.New("必须提供 -case、-source、-out")
	}
	f, err := os.Open(*casePath)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	f.Close()
	if err != nil || len(b) > 2<<20 {
		return errors.New("契约读取失败或超过 2 MiB")
	}
	var c audit.Case
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	c.Evidence = audit.VerifySources(*source, c.Evidence)
	if c.ThreatModel != nil {
		c.ThreatModel.Evidence = audit.VerifySources(*source, c.ThreatModel.Evidence)
	}
	var result any = &c
	if args[0] == "run-http" {
		e, err := audit.RunHTTP(context.Background(), &c, *target)
		if err != nil {
			return err
		}
		if key := os.Getenv("ARTEX_AUDIT_EXECUTION_KEY"); key != "" {
			if err := audit.SignExecution(e, key); err != nil {
				return err
			}
		}
		result = e
	}
	b, err = json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if e, ok := result.(*audit.Execution); ok {
		fmt.Fprintf(output, "执行状态：%s；记录：%s\n", e.Outcome, *out)
		if e.Signature == "" {
			fmt.Fprintln(output, "未配置 ARTEX_AUDIT_EXECUTION_KEY；此记录可离线复核，不能导入为平台可信执行证据。")
		}
	} else {
		fmt.Fprintf(output, "源码引用检查完成；质量状态：%s；结果：%s\n", c.Assess().State, *out)
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
