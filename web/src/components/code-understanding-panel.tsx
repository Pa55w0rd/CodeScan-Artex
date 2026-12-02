"use client";

import * as React from "react";
import { http } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

type MapPage = {
  revision: number;
  status: { state: string; code_map_sha256?: string; module_count: number; entry_point_count: number; gaps: string[] };
  gap_count: number;
  purpose: string;
  analysis_capabilities: string;
  items: Record<string, unknown>[];
  total: number;
  has_more: boolean;
  required_checks_total: number;
};
const sections = {
  entry_points: "入口与权限",
  modules: "模块职责",
  surface_reviews: "暴露面复核",
  relations: "调用、数据流与依赖",
  unknowns: "未知项与核验计划",
  required_checks: "入口待审清单",
  files: "源码文件清单",
  evidence: "源码证据",
  gaps: "地图缺口",
};
const states: Record<string, string> = {
  pending: "尚未保存地图",
  draft: "地图补全中",
  stale: "源码已变化，待复核",
  ready: "地图基础就绪",
  not_required: "无需代码地图",
};

export function CodeUnderstandingPanel({ taskId, mode }: { taskId: string; mode?: string }) {
  const [open, setOpen] = React.useState(false);
  const [section, setSection] = React.useState("entry_points");
  const [offset, setOffset] = React.useState(0);
  const [page, setPage] = React.useState<MapPage | null>(null);
  const [error, setError] = React.useState("");
  const [refresh, setRefresh] = React.useState(0);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    setPage(null);
    setOffset(0);
    setError("");
  }, [taskId]);
  React.useEffect(() => {
    let alive = true;
    setBusy(true);
    void http<MapPage>(`/tasks/${taskId}/code-map?section=${section}&offset=${offset}`)
      .then((value) => {
        if (alive) {
          setPage(value);
          setError("");
        }
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e.message : "代码地图读取失败");
      })
      .finally(() => {
        if (alive) setBusy(false);
      });
    return () => {
      alive = false;
    };
  }, [taskId, section, offset, refresh]);
  React.useEffect(() => {
    if (!open) return;
    const timer = setInterval(() => setRefresh((v) => v + 1), 30_000);
    return () => clearInterval(timer);
  }, [open]);
  const flow =
    mode === "code_audit"
      ? "代码理解 → 代码审计 → 独立复核"
      : mode === "threat_modeling"
        ? "代码理解 → 威胁建模 → 模型交付检查"
        : "代码理解 → 威胁建模 → 代码审计 → 独立复核";
  return (
    <section className="rounded-lg border bg-card p-4 space-y-3" aria-label="代码理解与共享地图">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-medium">代码理解与共享地图</h3>
          <p className="text-xs text-muted-foreground mt-1">{flow}</p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-sm">{states[page?.status.state ?? "pending"]}</span>
          <Button size="sm" variant="outline" onClick={() => setOpen(!open)}>
            {open ? "收起" : "查看地图"}
          </Button>
        </div>
      </div>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      {page && (
        <p className="text-xs text-muted-foreground">
          材料版本 {page.revision} · 模块 {page.status.module_count} · 入口 {page.status.entry_point_count} · 入口待审项{" "}
          {page.required_checks_total} · 地图缺口 {page.gap_count}
        </p>
      )}
      {open && (
        <>
          <p className="text-sm text-muted-foreground">
            CodeAnalyst 整理结构与事实，ThreatModeler 独立核对威胁。地图就绪和引用匹配均不代表审计完成或系统安全。
          </p>
          {page?.purpose && <p className="text-sm whitespace-pre-wrap">{page.purpose}</p>}
          {page?.analysis_capabilities && (
            <p className="text-xs text-muted-foreground whitespace-pre-wrap">
              分析能力与限制：{page.analysis_capabilities}
            </p>
          )}
          {!!page?.status.gaps.length && (
            <details>
              <summary className="cursor-pointer text-sm">
                查看地图缺口（前 {page.status.gaps.length} 项，共 {page.gap_count} 项）
              </summary>
              <ul className="mt-2 list-disc pl-5 text-xs space-y-1">
                {page.status.gaps.map((gap, i) => (
                  <li key={`${i}:${gap}`}>{gap}</li>
                ))}
              </ul>
            </details>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              aria-label="地图内容"
              value={section}
              onChange={(e) => {
                setSection(e.target.value);
                setOffset(0);
              }}
            >
              {Object.entries(sections).map(([key, label]) => (
                <NativeSelectOption key={key} value={key}>
                  {label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => setRefresh((v) => v + 1)}>
              刷新
            </Button>
            <span className="text-xs text-muted-foreground">共 {page?.total ?? 0} 项</span>
          </div>
          <div className="space-y-2 max-h-[36rem] overflow-auto" aria-busy={busy}>
            {page?.items.map((item, i) => (
              <details key={String(item.id ?? item.path ?? `${offset + i}`)} className="rounded border p-2">
                <summary className="cursor-pointer text-sm break-words">
                  {String(
                    item.locator ??
                      item.name ??
                      item.statement ??
                      item.path ??
                      item.detail ??
                      item.surface ??
                      item.id ??
                      "条目",
                  )}{" "}
                  {item.status ? `· ${String(item.status)}` : ""}
                </summary>
                <pre className="mt-2 whitespace-pre-wrap break-all text-xs">{JSON.stringify(item, null, 2)}</pre>
              </details>
            ))}
            {!busy && page?.items.length === 0 && (
              <p className="text-sm text-muted-foreground">当前分类尚无已保存条目。</p>
            )}
          </div>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={offset === 0 || busy}
              onClick={() => setOffset(Math.max(0, offset - 20))}
            >
              上一页
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!page?.has_more || busy}
              onClick={() => setOffset(offset + 20)}
            >
              下一页
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
