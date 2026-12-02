"use client";

import * as React from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { http } from "@/lib/api";

type Budget = {
  revision: number;
  max_calls: number;
  max_tokens: number;
  used_calls: number;
  charged_tokens: number;
  uncertain_calls: number;
};
type Batch = {
  id: string;
  intent_id: number;
  binding_hash: string;
  source_hash: string;
  attempt: number;
  state: string;
  terminal_reason: string;
  started_at: string;
};
type BatchPage = { batches: Batch[]; has_more: boolean; next_offset: number };
const labels: Record<string, string> = {
  running: "执行中", finished: "执行结束", interrupted: "已中断", exhausted: "预算耗尽", blocked: "受阻",
};

export function AuditRuntimePanel({ taskId, canEdit }: { taskId: string; canEdit: boolean }) {
  const [open, setOpen] = React.useState(false);
  const [budget, setBudget] = React.useState<Budget | null>(null);
  const [page, setPage] = React.useState<BatchPage>({ batches: [], has_more: false, next_offset: 0 });
  const [offset, setOffset] = React.useState(0);
  const [error, setError] = React.useState("");
  const [editing, setEditing] = React.useState(false);
  const [calls, setCalls] = React.useState("");
  const [tokens, setTokens] = React.useState("");
  const [editRevision, setEditRevision] = React.useState(0);
  const [busy, setBusy] = React.useState(false);
  const [refresh, setRefresh] = React.useState(0);

  React.useEffect(() => {
    setOffset(0); setBudget(null); setPage({ batches: [], has_more: false, next_offset: 0 }); setEditing(false); setError("");
  }, [taskId]);
  React.useEffect(() => {
    if (!open) return;
    let alive = true;
    let pending = false;
    const load = async () => {
      if (pending) return;
      pending = true;
      try {
        const [b, p] = await Promise.all([
          http<Budget>(`/tasks/${taskId}/audit/budget`),
          http<BatchPage>(`/tasks/${taskId}/audit/batches?limit=20&offset=${offset}`),
        ]);
        if (alive) { setBudget(b); setPage(p); setError(""); }
      } catch (e) { if (alive) setError(e instanceof Error ? e.message : "运行信息加载失败"); }
      finally { pending = false; }
    };
    void load();
    const timer = setInterval(load, 10000);
    return () => { alive = false; clearInterval(timer); };
  }, [taskId, open, offset, refresh]);

  const save = async () => {
    if (!/^\d+$/.test(calls) || !/^\d+$/.test(tokens) || !Number.isSafeInteger(Number(calls)) || !Number.isSafeInteger(Number(tokens))) {
      setError("预算需要填写非负整数，0表示不设该项上限"); return;
    }
    setBusy(true); setError("");
    try {
      const b = await http<Budget>(`/tasks/${taskId}/audit/budget`, { method: "PUT", body: JSON.stringify({
        expected_revision: editRevision, max_calls: Number(calls), max_tokens: Number(tokens),
      }) });
      setBudget(b); setEditing(false); setRefresh((n) => n + 1);
    } catch (e) { setError(e instanceof Error ? e.message : "预算保存失败"); }
    finally { setBusy(false); }
  };

  return (
    <div className="mt-4 space-y-3 border-t pt-3">
      <Button variant="ghost" size="sm" onClick={() => setOpen((value) => !value)} aria-expanded={open}>
        {open ? "收起" : "查看"}累计预算与审计批次
      </Button>
      {open && <>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        {budget && <>
          <p className="text-sm">累计请求 {budget.used_calls.toLocaleString()} / {budget.max_calls || "未设上限"}，计入预算的 token {budget.charged_tokens.toLocaleString()} / {budget.max_tokens || "未设上限"}。</p>
          {budget.uncertain_calls > 0 && <p className="text-xs text-amber-600">{budget.uncertain_calls} 次调用尚无完整用量，保留预占额度，重启后不会自动退款。</p>}
          <p className="text-xs text-muted-foreground">请求数包含失败与外层重试。token按请求体字节数加输出上限预占，收到用量后按输入加输出结算；这是预算估算，不是账单。程序停止后可增加预算继续，已消耗额度不清零。</p>
          {canEdit && !editing && <Button size="sm" variant="outline" onClick={() => {
            setCalls(String(budget.max_calls)); setTokens(String(budget.max_tokens)); setEditRevision(budget.revision); setEditing(true);
          }}>设置累计预算</Button>}
          {!canEdit && <p className="text-xs text-muted-foreground">暂停任务并等待在途调用结束后，可修改累计预算。</p>}
          {canEdit && editing && <div className="flex flex-wrap items-end gap-2">
            <label className="space-y-1 text-xs">累计请求上限<Input aria-label="累计请求上限" type="number" min="0" step="1" value={calls} onChange={(e) => setCalls(e.target.value)} /></label>
            <label className="space-y-1 text-xs">累计token上限<Input aria-label="累计token上限" type="number" min="0" step="1" value={tokens} onChange={(e) => setTokens(e.target.value)} /></label>
            <Button size="sm" disabled={busy} onClick={() => void save()}>保存预算</Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setEditing(false)}>取消</Button>
          </div>}
        </>}
        <p className="text-xs text-muted-foreground">批次绑定启动时的源码、配置、模型材料和意图版本。执行结束不等于审计覆盖；版本变化时隔离旧会话，旧材料须复核。</p>
        {page.batches.length ? <div className="overflow-x-auto"><table className="w-full text-left text-xs">
          <thead><tr><th className="py-2">启动时间</th><th>意图／尝试</th><th>源码／批次版本</th><th>执行状态</th><th>终态原因</th></tr></thead>
          <tbody>{page.batches.map((b) => <tr key={b.id} className="border-t">
            <td className="py-2 whitespace-nowrap">{new Date(b.started_at).toLocaleString("zh-CN", { hour12: false })}</td>
            <td>#{b.intent_id}／{b.attempt}</td>
            <td title={`${b.source_hash}\n${b.binding_hash}`}>{b.source_hash.slice(0, 10)}／{b.binding_hash.slice(0, 10)}</td>
            <td>{labels[b.state] ?? b.state}</td><td>{b.terminal_reason || "—"}</td>
          </tr>)}</tbody>
        </table></div> : <p className="text-xs text-muted-foreground">尚无版本化批次记录，旧记录保留在逐次模型请求与执行过程。</p>}
        <div className="flex gap-2">
          <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 20))}>上一页</Button>
          <Button size="sm" variant="outline" disabled={!page.has_more} onClick={() => setOffset(page.next_offset)}>下一页</Button>
        </div>
      </>}
    </div>
  );
}
