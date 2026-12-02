"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { http } from "@/lib/api";

type Assessment = {
  ready: boolean;
  files: number;
  reviewed_files: number;
  excluded_files: number;
  pending_files: number;
  units: number;
  reviewed_units: number;
  gaps: string[];
};
type Coverage = {
  revision: number;
  source_manifest: { sha256: string; files: { path: string; kind: string; issue?: string }[] };
  ledger: {
    files: { path: string; status: string; reason: string }[] | null;
    units:
      | {
          id: string;
          surface: string;
          boundary: string;
          attack_class: string;
          lifecycle: string;
          status: string;
          result: string;
          reason: string;
        }[]
      | null;
  } | null;
  assessment: Assessment;
};
type Gate = {
  ready: boolean;
  state: string;
  snapshot_sha256: string;
  finding_count: number;
  gaps: string[];
  limitations: string[];
};

function download(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function AuditCoveragePanel({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<Coverage | null>(null);
  const [gate, setGate] = React.useState<Gate | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [refresh, setRefresh] = React.useState(0);
  React.useEffect(() => {
    let active = true;
    setBusy(true);
    setData(null);
    setGate(null);
    setError("");
    const base = `/tasks/${encodeURIComponent(taskId)}/audit`;
    void Promise.allSettled([
      http<Coverage>(`${base}/coverage?refresh=${refresh}`),
      http<Gate>(`${base}/gate?refresh=${refresh}`),
    ]).then(([coverage, result]) => {
      if (!active) return;
      if (coverage.status === "fulfilled") setData(coverage.value);
      if (result.status === "fulfilled") setGate(result.value);
      const errors = [coverage, result].flatMap((x) =>
        x.status === "rejected" ? [String(x.reason?.message ?? x.reason)] : [],
      );
      setError([...new Set(errors)].join("；"));
      setBusy(false);
    });
    return () => {
      active = false;
    };
  }, [taskId, refresh]);
  const a = data?.assessment;
  const statuses: { [key: string]: string } = {
    pending: "待审",
    planned: "待检查",
    reviewed: "已检查",
    excluded: "已排除",
    blocked: "受阻",
    not_applicable: "不适用",
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">审计覆盖与交付检查</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-muted-foreground text-xs">
          文件清单与当前源码绑定，已排除文件单独计数。检查完成表示材料可以进入复核；漏洞结论和实际复现结果分别记录。
        </p>
        {error && (
          <p role="alert" className="text-destructive text-sm">
            读取未完成：{error}
          </p>
        )}
        {busy && <p className="text-muted-foreground text-sm">正在核对当前源码与审计材料…</p>}
        {a && (
          <p className="text-sm">
            文件共 {a.files} 项，已检查 {a.reviewed_files} 项，排除 {a.excluded_files} 项，待审 {a.pending_files}{" "}
            项；语义检查完成 {a.reviewed_units}/{a.units} 项。
          </p>
        )}
        {gate && (
          <>
            <Badge variant={gate.ready ? "secondary" : "outline"}>
              {gate.ready ? "材料可交付复核" : "交付检查尚有缺口"}
            </Badge>
            <p className="text-sm">
              发现材料共 {gate.finding_count} 条，未闭合项 {gate.gaps.length} 项。
            </p>
            {gate.gaps.length > 0 && (
              <details open>
                <summary className="cursor-pointer text-sm">当前缺口</summary>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                  {[...new Set(gate.gaps)].slice(0, 100).map((gap) => (
                    <li key={gap}>{gap}</li>
                  ))}
                </ul>
                {gate.gaps.length > 100 && <p className="mt-2 text-xs">页面展示前 100 项，完整结果可下载。</p>}
              </details>
            )}
          </>
        )}
        {data?.ledger && (
          <details>
            <summary className="cursor-pointer text-sm">文件签收与排除依据</summary>
            <div className="mt-2 max-h-80 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr>
                    <th className="p-2">文件</th>
                    <th className="p-2">状态</th>
                    <th className="p-2">依据</th>
                  </tr>
                </thead>
                <tbody>
                  {(data.ledger.files ?? []).slice(0, 100).map((f) => (
                    <tr key={f.path} className="border-t">
                      <td className="p-2">{f.path}</td>
                      <td className="p-2">{statuses[f.status] ?? f.status}</td>
                      <td className="p-2">{f.reason || "尚未登记"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-2 text-muted-foreground text-xs">页面展示前 100 项，完整账本可下载。</p>
          </details>
        )}
        {(data?.ledger?.units ?? []).slice(0, 100).map((u) => (
          <details key={u.id} className="rounded-md border p-3 text-sm">
            <summary className="cursor-pointer">
              {u.surface} · {u.attack_class} · {statuses[u.status] ?? u.status}
            </summary>
            <p className="mt-2">
              边界：{u.boundary}；生命周期：{u.lifecycle}。
            </p>
            <p>{u.result || u.reason || "尚未完成检查"}</p>
          </details>
        ))}
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" disabled={busy} onClick={() => setRefresh((x) => x + 1)}>
            重新核对
          </Button>
          {data && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => download(`task-${taskId}-source-manifest.json`, data.source_manifest)}
            >
              下载源码清单
            </Button>
          )}
          {data?.ledger && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => download(`task-${taskId}-coverage-ledger.json`, data.ledger)}
            >
              下载覆盖账本
            </Button>
          )}
          {gate && (
            <Button size="sm" variant="outline" onClick={() => download(`task-${taskId}-audit-gate.json`, gate)}>
              下载交付检查结果
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
