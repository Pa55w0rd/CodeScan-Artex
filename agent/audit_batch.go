package agent

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	actool "github.com/Autumn-27/norma/tool"
)

func (w *Worker) beginAuditBatch(ctx context.Context, tsx *ToolSet, intent *db.Node, tools []actool.CoreTool) (*db.AuditBatch, bool, error) {
	if tsx.ts == nil || tsx.auditRoot() == "" {
		return nil, true, nil
	}
	if _, err := os.Stat(tsx.auditRoot()); os.IsNotExist(err) {
		return nil, true, nil
	}
	manifest, err := audit.SnapshotSource(ctx, tsx.auditRoot())
	if err != nil {
		return nil, false, err
	}
	configHash := w.auditBatchConfig(tsx, intent, tools)
	return tsx.ts.BeginAuditBatch(ctx, tsx.taskID, intent.ID, manifest.SHA256, configHash, intent.Payload)
}

func (w *Worker) auditBatchConfig(tsx *ToolSet, intent *db.Node, tools []actool.CoreTool) string {
	provider := fmt.Sprintf("%T:%s", w.prov, w.model)
	if p, ok := w.prov.(interface{ AuditConfigFingerprint() string }); ok {
		provider = p.AuditConfigFingerprint()
	}
	specs := []map[string]any{}
	for _, t := range tools {
		specs = append(specs, map[string]any{"name": t.Name(), "description": t.Description(), "schema": t.InputSchema()})
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i]["name"].(string) < specs[j]["name"].(string) })
	constraints := ""
	if w.wantConstraints() {
		constraints = constraintBlock(tsx.ts)
	}
	return audit.Digest(map[string]any{"policy": "codescan-batch/v1", "provider": provider, "tools": specs, "max_turns": w.maxTurns, "max_tokens": w.maxTokens(), "run_seconds": w.runTimeout.Seconds(), "context_window": w.compactionWindow(), "constraints": constraints, "system": workerSystem(w.proxyAddr, w.proxyCACert, w.workDir, ensureRunDir(w.workDir, tsx.taskID, intent.ID))})
}

func (w *Worker) finishWorkerBatch(ctx context.Context, tsx *ToolSet, b *db.AuditBatch, intent *db.Node, tools []actool.CoreTool, reason harness.TerminalReason, writes WriteCounts, runErr error) error {
	if b == nil {
		return nil
	}
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	state := "finished"
	if reason == harness.ReasonTimeout || reason == harness.ReasonMaxTurns || reason == reasonTaskBudgetExceeded {
		state = "exhausted"
	} else if ctx.Err() != nil {
		state = "interrupted"
	} else if runErr != nil {
		state = "blocked"
	}
	terminal := string(reason)
	manifest, sourceErr := audit.SnapshotSource(finishCtx, tsx.auditRoot())
	if sourceErr != nil || manifest.SHA256 != b.SourceHash {
		state = "blocked"
		terminal = "source_changed_or_unavailable"
		sourceErr = fmt.Errorf("审计期间源码变化或不可读取，本批材料须按当前源码复核")
	} else if w.auditBatchConfig(tsx, intent, tools) != b.ConfigHash {
		state = "blocked"
		terminal = "config_changed"
		sourceErr = fmt.Errorf("审计期间模型或配置发生变化，本批材料须按当前配置复核")
	}
	if err := tsx.ts.FinishAuditBatch(finishCtx, b.ID, state, terminal, writes); err != nil {
		return err
	}
	return sourceErr
}
