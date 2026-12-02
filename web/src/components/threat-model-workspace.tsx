"use client";

import * as React from "react";
import { Download, RefreshCw, Search } from "lucide-react";

import type { ThreatModelDocument, ThreatModelSummary } from "@/components/audit-evidence-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

type Section = "overview" | "entries" | "flows" | "stride" | "threats" | "unknowns" | "evidence";
const PAGE_SIZE = 50;
const STATUS: { [key: string]: string } = {
  confirmed: "有静态依据",
  unknown: "未知待核验",
  effective: "静态检查有效",
  partial: "部分覆盖",
  missing: "检查范围内缺失",
  not_applicable: "不适用",
  supported: "有源码依据",
  out_of_scope: "范围外",
  reviewed: "已评审",
  not_reviewed: "未评审",
  external_entity: "外部实体",
  process: "处理组件",
  data_store: "数据存储",
};
const STRIDE: { [key: string]: string } = {
  S: "身份伪装",
  T: "篡改",
  R: "抵赖",
  I: "信息泄露",
  D: "拒绝服务",
  E: "权限提升",
};

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="rounded-lg border border-dashed p-6 text-sm text-muted-foreground">{children}</p>;
}

function TextLine({ label, children }: { label: string; children?: React.ReactNode }) {
  return (
    <div className="grid gap-1 text-sm sm:grid-cols-[7rem_minmax(0,1fr)]">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 whitespace-pre-wrap break-words">{children || "尚未登记"}</dd>
    </div>
  );
}

export function ThreatModelWorkspace({
  taskId,
  data,
  error,
  refresh,
}: {
  taskId: string;
  data: ThreatModelSummary | null;
  error: string;
  refresh: () => void;
}) {
  const [section, setSection] = React.useState<Section>("overview");
  const [query, setQuery] = React.useState("");
  const [entryStatus, setEntryStatus] = React.useState("all");
  const [rowLimit, setRowLimit] = React.useState(PAGE_SIZE);
  const [gapLimit, setGapLimit] = React.useState(5);
  const m = data?.model?.document;
  const phase = data?.modeling;
  const mode = phase?.task_mode;
  const standalone = mode === "threat_modeling";
  const codeAudit = mode === "code_audit";
  const modeName = standalone
    ? "独立威胁建模"
    : codeAudit
      ? "独立代码审计"
      : mode === "full_audit"
        ? "完整审计"
        : "组合审计 · 兼容流程";
  const stateName: { [key: string]: string } = {
    pending: "等待建立模型",
    draft: "模型草稿待补齐",
    ready: standalone ? "建模材料已就绪" : "基础模型已就绪",
    stale: "源码已变化，需重新核对",
    not_required: codeAudit ? "无需前置建模" : "当前不强制建模",
  };
  const gaps = [...new Set([...(phase?.gaps ?? []), ...(m ? (data?.quality.gaps ?? []) : [])])];
  const entries = m?.entry_points ?? [];
  const confirmed = entries.filter((e) => e.status === "confirmed").length;
  const evidence = m?.evidence ?? [];
  const verified = evidence.filter((e) => e.verified).length;
  const elements = React.useMemo(
    () =>
      m
        ? [
            ...(m.components ?? []).map((e) => ({ kind: "component", id: e.id, name: e.name, label: "组件" })),
            ...(m.flows ?? []).map((e) => ({ kind: "flow", id: e.id, name: `${e.from} → ${e.to}`, label: "数据流" })),
            ...(m.boundaries ?? []).map((e) => ({ kind: "boundary", id: e.id, name: e.name, label: "边界" })),
            ...(m.entry_points ?? []).map((e) => ({ kind: "entry_point", id: e.id, name: e.locator, label: "入口" })),
          ]
        : [],
    [m],
  );
  const coverageIndex = React.useMemo(() => {
    const index = new Map<string, { status: string; reason: string }>();
    for (const e of m?.coverage ?? []) index.set(`component:${e.component_id}:${e.stride}`, e);
    for (const e of m?.element_coverage ?? []) index.set(`${e.kind}:${e.id}:${e.stride}`, e);
    return index;
  }, [m]);
  const componentNames = React.useMemo(() => new Map((m?.components ?? []).map((e) => [e.id, e.name])), [m]);
  const reviewed = [...coverageIndex.values()].filter((e) => e.status !== "not_reviewed").length;
  const needle = query.trim().toLowerCase();
  const matches = (value: unknown) => !needle || JSON.stringify(value).toLowerCase().includes(needle);
  const filteredEntries = entries.filter((e) => matches(e) && (entryStatus === "all" || e.status === entryStatus));
  const filteredElements = elements.filter(matches);
  const filteredFlows = (m?.flows ?? []).filter(matches);
  const filteredComponents = (m?.components ?? []).filter(matches);
  const filteredBoundaries = (m?.boundaries ?? []).filter(matches);
  const filteredThreats = (m?.threats ?? []).filter(matches);
  const filteredControls = (m?.control_reviews ?? []).filter(matches);
  const filteredUnknowns = (m?.assumptions ?? []).filter(matches);
  const filteredEvidence = evidence.filter(matches);
  const nav: { id: Section; label: string; count?: number }[] = [
    { id: "overview", label: "系统概览" },
    { id: "entries", label: "入口与权限", count: entries.length },
    { id: "flows", label: "数据流与边界", count: (m?.flows?.length ?? 0) + (m?.boundaries?.length ?? 0) },
    { id: "stride", label: "STRIDE 评审", count: elements.length },
    { id: "threats", label: "威胁与控制", count: (m?.threats?.length ?? 0) + (m?.control_reviews?.length ?? 0) },
    { id: "unknowns", label: "未知与范围", count: m?.assumptions?.length ?? 0 },
    { id: "evidence", label: "源码证据", count: evidence.length },
  ];
  const selected = nav.find((e) => e.id === section)!;
  const filteredCount = {
    overview: 0,
    entries: filteredEntries.length,
    flows: Math.max(filteredFlows.length, filteredComponents.length, filteredBoundaries.length),
    stride: filteredElements.length,
    threats: Math.max(filteredThreats.length, filteredControls.length),
    unknowns: filteredUnknowns.length,
    evidence: filteredEvidence.length,
  }[section];
  const navigate = (next: Section, search = "") => {
    setSection(next);
    setQuery(search);
    setRowLimit(PAGE_SIZE);
    setEntryStatus("all");
  };
  const refs = (ids?: string[]) =>
    ids?.length ? (
      <div className="mt-2 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
        <span>源码依据</span>
        {ids.map((id) => (
          <button
            className="rounded border px-1.5 py-0.5 font-mono text-primary hover:bg-muted focus-visible:outline-2"
            key={id}
            onClick={() => navigate("evidence", id)}
          >
            {id}
          </button>
        ))}
      </div>
    ) : (
      <p className="mt-2 text-xs text-muted-foreground">源码依据尚未登记</p>
    );
  const save = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `task-${taskId}-threat-model.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-w-0 space-y-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1.5">
            <p className="text-xs text-muted-foreground">{modeName}</p>
            <CardTitle className="text-lg">威胁建模工作区</CardTitle>
            <p className="max-w-3xl text-sm text-muted-foreground">
              {standalone
                ? "梳理系统、权限与信任边界，交付可追溯的威胁模型。材料通过检查后结束建模任务。"
                : codeAudit
                  ? "当前任务直接开展代码审计，威胁模型不作为启动或完成前置条件。"
                  : "规划者先建立基础模型，通过检查后继续接口与代码审计。"}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={refresh}>
              <RefreshCw className="size-3.5" />
              刷新
            </Button>
            <Button size="sm" variant="outline" disabled={!m} onClick={save}>
              <Download className="size-3.5" />
              下载完整材料
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant={phase?.state === "ready" ? "secondary" : "outline"}>
              {stateName[phase?.state ?? "pending"] ?? phase?.state}
            </Badge>
            {data?.model && (
              <>
                <span>模型版本 {data.model.revision}</span>
                <span className="text-muted-foreground">
                  保存于 {new Date(data.model.created_at).toLocaleString("zh-CN")}
                </span>
              </>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            就绪表示建模材料及引用通过检查；威胁假设仍需后续核验，不能视为漏洞已确认或已复现。
          </p>
          {error && (
            <p role="alert" className="text-sm text-destructive">
              读取失败：{error}。可点击刷新重试。
            </p>
          )}
        </CardContent>
      </Card>

      {gaps.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4" aria-label="建模待补项">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">
              待补项 <span className="ml-1 tabular-nums text-muted-foreground">{gaps.length}</span>
            </h3>
            <span className="text-xs text-muted-foreground">先处理这些缺口，再检查交付状态</span>
          </div>
          <ul className="list-disc space-y-1.5 pl-5 text-sm">
            {gaps.slice(0, gapLimit).map((gap) => (
              <li className="break-words" key={gap}>
                {gap}
              </li>
            ))}
          </ul>
          {gaps.length > gapLimit && (
            <Button className="mt-2 h-auto px-0 py-1 text-xs" variant="link" onClick={() => setGapLimit((n) => n + 40)}>
              继续查看待补项（已显示 {gapLimit} / {gaps.length}）
            </Button>
          )}
        </div>
      )}

      {!m ? (
        <Empty>
          {data
            ? codeAudit
              ? "当前未建立威胁模型，可直接在审计流程中查看接口、漏洞和覆盖材料。"
              : "尚未保存结构化模型。任务启动后，规划者会分批读取源码并保存建模材料，进度将在此显示。"
            : "正在读取建模材料…"}
        </Empty>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            {[
              {
                label: "入口与权限",
                value: entries.length,
                note: `${confirmed} 项有静态依据，${entries.length - confirmed} 项待核验`,
                target: "entries" as Section,
              },
              {
                label: "组件与数据流",
                value: `${m.components?.length ?? 0} / ${m.flows?.length ?? 0}`,
                note: `${m.boundaries?.length ?? 0} 条信任边界`,
                target: "flows" as Section,
              },
              {
                label: "STRIDE 评审项",
                value: `${reviewed} / ${elements.length * 6}`,
                note: "已评审或有依据地排除 / 应评审",
                target: "stride" as Section,
              },
              {
                label: "源码引用核验",
                value: `${verified} / ${evidence.length}`,
                note: "保存时引用匹配，不证明调用可达",
                target: "evidence" as Section,
              },
            ].map((stat) => (
              <button
                key={stat.label}
                onClick={() => navigate(stat.target)}
                className="min-w-0 rounded-xl border bg-card p-4 text-left hover:bg-muted/30 focus-visible:outline-2 focus-visible:outline-primary"
              >
                <p className="text-xs text-muted-foreground">{stat.label}</p>
                <p className="my-1.5 text-2xl font-semibold tabular-nums tracking-tight">{stat.value}</p>
                <p className="text-xs text-muted-foreground">{stat.note}</p>
              </button>
            ))}
          </div>

          <div className="grid min-w-0 gap-4 lg:grid-cols-[190px_minmax(0,1fr)]">
            <nav
              aria-label="威胁模型分区"
              className="flex flex-wrap content-start gap-1 rounded-xl border bg-card p-2 lg:sticky lg:top-4 lg:h-fit lg:flex-col"
            >
              {nav.map((item) => (
                <button
                  key={item.id}
                  aria-current={section === item.id ? "page" : undefined}
                  onClick={() => navigate(item.id)}
                  className={cn(
                    "flex items-center justify-between gap-3 rounded-md px-3 py-2.5 text-left text-sm focus-visible:outline-2 focus-visible:outline-primary",
                    section === item.id
                      ? "bg-primary/10 font-medium text-primary"
                      : "text-muted-foreground hover:bg-muted",
                  )}
                >
                  <span>{item.label}</span>
                  {item.count !== undefined && <span className="text-xs tabular-nums opacity-75">{item.count}</span>}
                </button>
              ))}
            </nav>
            <Card className="min-w-0 overflow-hidden">
              <CardHeader className="gap-3 border-b">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle className="text-base">{selected.label}</CardTitle>
                  {section !== "overview" && (
                    <span className="text-xs text-muted-foreground">
                      {needle ? "匹配明细" : "每类明细"}最多显示 {Math.min(rowLimit, filteredCount)} / {filteredCount}
                    </span>
                  )}
                </div>
                {section !== "overview" && (
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative min-w-0 flex-1">
                      <Search aria-hidden className="absolute top-2.5 left-3 size-4 text-muted-foreground" />
                      <Input
                        aria-label={`搜索${selected.label}`}
                        className="pl-9"
                        placeholder={
                          section === "entries" ? "搜索 URI、处理函数、权限或证据 ID" : "搜索名称、说明、路径或证据 ID"
                        }
                        value={query}
                        onChange={(e) => {
                          setQuery(e.target.value);
                          setRowLimit(PAGE_SIZE);
                        }}
                      />
                    </div>
                    {section === "entries" && (
                      <select
                        aria-label="入口核验状态"
                        className="h-9 rounded-md border bg-background px-2 text-sm"
                        value={entryStatus}
                        onChange={(e) => {
                          setEntryStatus(e.target.value);
                          setRowLimit(PAGE_SIZE);
                        }}
                      >
                        <option value="all">全部状态</option>
                        <option value="confirmed">有静态依据</option>
                        <option value="unknown">未知待核验</option>
                      </select>
                    )}
                  </div>
                )}
              </CardHeader>
              <CardContent className="min-w-0 space-y-4 pt-5">
                {section === "overview" && <Overview model={m} />}
                {section === "entries" &&
                  (filteredEntries.length ? (
                    <div className="overflow-x-auto">
                      <table className="w-full min-w-[760px] table-fixed text-left text-sm">
                        <caption className="sr-only">入口的真实定位、认证授权、启用条件及核验计划</caption>
                        <thead>
                          <tr className="border-b text-xs text-muted-foreground">
                            <th className="w-[34%] p-3 font-medium">入口与处理位置</th>
                            <th className="w-[28%] p-3 font-medium">认证与授权</th>
                            <th className="w-[20%] p-3 font-medium">暴露与启用条件</th>
                            <th className="p-3 font-medium">核验状态</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredEntries.slice(0, rowLimit).map((e) => (
                            <tr key={e.id} className="border-b align-top last:border-0">
                              <td className="space-y-2 p-3">
                                <p className="text-xs text-muted-foreground">
                                  {e.id} · {e.kind}
                                </p>
                                <p className="break-all font-mono text-xs font-medium">{e.locator}</p>
                                <p className="break-all text-xs text-muted-foreground">{e.handler}</p>
                                {refs(e.evidence_ids)}
                              </td>
                              <td className="space-y-2 break-words p-3">
                                <p>
                                  <span className="text-xs text-muted-foreground">认证</span>
                                  <br />
                                  {e.authentication || "尚未登记"}
                                </p>
                                <p>
                                  <span className="text-xs text-muted-foreground">授权</span>
                                  <br />
                                  {e.authorization || "尚未登记"}
                                </p>
                              </td>
                              <td className="space-y-2 break-words p-3">
                                <p>{e.exposure}</p>
                                <p className="text-xs text-muted-foreground">{e.condition}</p>
                              </td>
                              <td className="space-y-2 break-words p-3">
                                <Badge variant="outline">{STATUS[e.status] ?? e.status}</Badge>
                                {e.validation_plan && (
                                  <p className="text-xs text-muted-foreground">核验计划：{e.validation_plan}</p>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <Empty>没有匹配的入口记录。</Empty>
                  ))}
                {section === "flows" && (
                  <>
                    <h4 className="text-sm font-medium">组件清单</h4>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {filteredComponents.slice(0, rowLimit).map((c) => (
                        <article className="min-w-0 rounded-lg border p-3 text-sm" key={c.id}>
                          <p className="break-words font-medium">{c.name}</p>
                          <p className="mt-1 text-xs text-muted-foreground">
                            {c.id} · {STATUS[c.kind] ?? c.kind}
                          </p>
                          {refs(c.evidence_ids)}
                        </article>
                      ))}
                    </div>
                    <h4 className="text-sm font-medium">调用与数据流</h4>
                    {filteredFlows.slice(0, rowLimit).map((f) => (
                      <article key={f.id} className="rounded-lg border p-4 text-sm">
                        <div className="flex flex-wrap items-center gap-2 font-medium">
                          <span className="rounded bg-muted px-2 py-1">{componentNames.get(f.from) ?? f.from}</span>
                          <span aria-label="流向">→</span>
                          <span className="rounded bg-muted px-2 py-1">{componentNames.get(f.to) ?? f.to}</span>
                          <span className="text-xs font-normal text-muted-foreground">{f.id}</span>
                        </div>
                        <dl className="mt-3 space-y-2">
                          <TextLine label="传递数据">{f.data}</TextLine>
                          <TextLine label="跨越边界">{f.boundary_ids?.join("、") || "未声明"}</TextLine>
                          <TextLine label="实际保护">{f.protection}</TextLine>
                        </dl>
                        {refs(f.evidence_ids)}
                      </article>
                    ))}
                    <h4 className="text-sm font-medium">信任边界</h4>
                    {filteredBoundaries.slice(0, rowLimit).map((b) => (
                      <article key={b.id} className="rounded-lg border p-3 text-sm">
                        <p className="font-medium">
                          {b.id} · {b.name}
                        </p>
                        <p className="mt-1 text-xs text-muted-foreground">
                          关联组件：{b.component_ids?.map((id) => componentNames.get(id) ?? id).join("、")}
                        </p>
                        {refs(b.evidence_ids)}
                      </article>
                    ))}
                    {filteredCount === 0 && <Empty>没有匹配的组件、数据流或边界。</Empty>}
                  </>
                )}
                {section === "stride" && (
                  <>
                    <p className="text-xs text-muted-foreground">
                      展开单元格查看依据。评审表示已检查威胁适用性，不等于漏洞验证。
                    </p>
                    {filteredElements.length ? (
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[780px] text-left text-xs">
                          <thead>
                            <tr className="border-b">
                              <th className="p-2 font-medium">模型元素</th>
                              {Object.entries(STRIDE).map(([s, name]) => (
                                <th className="p-2 font-medium" key={s}>
                                  {s}
                                  <br />
                                  <span className="text-muted-foreground">{name}</span>
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {filteredElements.slice(0, rowLimit).map((e) => (
                              <tr className="border-b align-top last:border-0" key={`${e.kind}:${e.id}`}>
                                <td className="max-w-60 break-all p-2">
                                  <p className="text-muted-foreground">
                                    {e.label} · {e.id}
                                  </p>
                                  <p className="mt-1 font-medium">{e.name}</p>
                                </td>
                                {Object.keys(STRIDE).map((s) => {
                                  const c = coverageIndex.get(`${e.kind}:${e.id}:${s}`);
                                  return (
                                    <td className="p-2" key={s}>
                                      <details>
                                        <summary
                                          className={cn(
                                            "cursor-pointer whitespace-nowrap rounded px-1.5 py-1",
                                            !c || c.status === "not_reviewed" ? "bg-amber-500/10" : "bg-muted",
                                          )}
                                        >
                                          {STATUS[c?.status ?? "not_reviewed"]}
                                        </summary>
                                        <p className="mt-2 min-w-28 max-w-60 whitespace-pre-wrap break-words text-muted-foreground">
                                          {c?.reason || "尚未登记评审依据"}
                                        </p>
                                      </details>
                                    </td>
                                  );
                                })}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <Empty>没有匹配的模型元素。</Empty>
                    )}
                  </>
                )}
                {section === "threats" && (
                  <>
                    <h4 className="text-sm font-medium">威胁假设（{filteredThreats.length}）</h4>
                    {filteredThreats.slice(0, rowLimit).map((t) => (
                      <article className="rounded-lg border p-4 text-sm" key={t.id}>
                        <div className="mb-2 flex flex-wrap items-center gap-2">
                          <Badge variant="outline">
                            {t.stride} · {STRIDE[t.stride]}
                          </Badge>
                          <span className="text-xs text-muted-foreground">{t.id} · 待核验假设</span>
                        </div>
                        <p className="whitespace-pre-wrap break-words font-medium">{t.scenario}</p>
                        <dl className="mt-3 space-y-2">
                          <TextLine label="成立前提">{t.preconditions?.join("；")}</TextLine>
                          <TextLine label="关联数据流">{t.flow_ids?.join("、")}</TextLine>
                          <TextLine label="控制与缓解">{t.mitigation}</TextLine>
                          <TextLine label="核验及反证">{t.validation_plan}</TextLine>
                        </dl>
                        {refs(t.evidence_ids)}
                      </article>
                    ))}
                    <h4 className="pt-2 text-sm font-medium">安全控制评估（{filteredControls.length}）</h4>
                    <div className="grid gap-3 xl:grid-cols-2">
                      {filteredControls.slice(0, rowLimit).map((c) => (
                        <article className="min-w-0 rounded-lg border p-4 text-sm" key={c.domain}>
                          <p className="mb-2 break-words font-medium">{c.domain}</p>
                          <Badge variant="outline">{STATUS[c.status] ?? c.status}</Badge>
                          <p className="mt-2 whitespace-pre-wrap break-words">{c.reason}</p>
                          {c.validation_plan && (
                            <p className="mt-2 text-xs text-muted-foreground">核验计划：{c.validation_plan}</p>
                          )}
                          {refs(c.evidence_ids)}
                        </article>
                      ))}
                    </div>
                    {filteredCount === 0 && <Empty>没有匹配的威胁假设或控制记录。</Empty>}
                  </>
                )}
                {section === "unknowns" &&
                  (filteredUnknowns.length ? (
                    filteredUnknowns.slice(0, rowLimit).map((a) => (
                      <article key={a.id} className="rounded-lg border p-4 text-sm">
                        <div className="mb-2 flex items-center gap-2">
                          <Badge variant="outline">{STATUS[a.status] ?? a.status}</Badge>
                          <span className="text-xs text-muted-foreground">{a.id}</span>
                        </div>
                        <p className="whitespace-pre-wrap break-words">{a.statement}</p>
                        {a.validation_plan && (
                          <p className="mt-2 whitespace-pre-wrap break-words text-muted-foreground">
                            核验计划：{a.validation_plan}
                          </p>
                        )}
                        {refs(a.evidence_ids)}
                      </article>
                    ))
                  ) : (
                    <Empty>尚无匹配的假设、未知条件或范围排除记录。没有记录不代表不存在未知条件。</Empty>
                  ))}
                {section === "evidence" && (
                  <>
                    <p className="text-xs text-muted-foreground">
                      以下为保存模型时的引用记录。源码的新变化以顶部建模状态为准。
                    </p>
                    {filteredEvidence.length ? (
                      filteredEvidence.slice(0, rowLimit).map((e) => (
                        <article key={e.id} className="min-w-0 overflow-hidden rounded-lg border">
                          <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/30 px-4 py-3">
                            <div className="min-w-0">
                              <p className="break-all font-mono text-xs">
                                {e.path}:{e.start_line}–{e.end_line}
                              </p>
                              <p className="mt-1 text-xs text-muted-foreground">{e.id}</p>
                            </div>
                            <Badge variant="outline">{e.verified ? "保存时引用匹配" : "引用待核对"}</Badge>
                          </div>
                          <pre className="max-h-96 overflow-auto p-4 font-mono text-xs leading-relaxed">
                            <code>{e.snippet}</code>
                          </pre>
                          <div className="space-y-1 border-t px-4 py-2 text-xs text-muted-foreground">
                            {e.reason && <p className="break-words">{e.reason}</p>}
                            <p className="break-all">SHA-256：{e.sha256 || "尚未生成"}</p>
                          </div>
                        </article>
                      ))
                    ) : (
                      <Empty>没有匹配的源码证据。</Empty>
                    )}
                  </>
                )}
                {filteredCount > rowLimit && (
                  <Button className="w-full" variant="outline" onClick={() => setRowLimit((n) => n + PAGE_SIZE)}>
                    每类继续显示 {PAGE_SIZE} 条（完整记录可下载）
                  </Button>
                )}
              </CardContent>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}

function Overview({ model: m }: { model: ThreatModelDocument }) {
  return (
    <div className="space-y-6">
      <dl className="space-y-4">
        <TextLine label="系统目的">{m.context?.purpose}</TextLine>
        <TextLine label="建模范围">{m.scope}</TextLine>
        <TextLine label="技术栈">{m.context?.stack?.join("、")}</TextLine>
        <TextLine label="保护资产">{m.context?.assets?.join("、")}</TextLine>
        <TextLine label="部署与条件">{m.context?.deployment}</TextLine>
        <TextLine label="AI 能力适用性">{m.context?.ai_applicability}</TextLine>
        <TextLine label="边界识别依据">{m.context?.boundary_rationale}</TextLine>
      </dl>
      <div className="space-y-2 rounded-lg bg-muted/30 p-4">
        <p className="text-xs font-medium">版本与可追溯信息</p>
        <dl className="space-y-2 font-mono text-xs">
          <TextLine label="源码版本">{m.source_revision}</TextLine>
          <TextLine label="建模方法">{m.methodology ?? "历史基础模型"}</TextLine>
          <TextLine label="源码清单摘要">{m.source_manifest_sha256}</TextLine>
        </dl>
      </div>
    </div>
  );
}
