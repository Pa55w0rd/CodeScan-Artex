"use client";

import * as React from "react";

import { toast } from "sonner";

import { ThreatModelWorkspace } from "@/components/threat-model-workspace";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { http } from "@/lib/api";

type Evidence = {
  id: string;
  path: string;
  start_line: number;
  end_line: number;
  snippet: string;
  sha256: string;
  verified: boolean;
  reason?: string;
};
type PoC = {
  kind: string;
  environment: string[];
  setup: string[];
  steps: string[];
  artifact: string;
  expected: string;
  negative_control: string;
  cleanup: string[];
  http?: unknown;
};
type Model = {
  scope: string;
  source_revision: string;
  methodology?: string;
  source_manifest_sha256?: string;
  evidence?: Evidence[];
  context?: {
    purpose: string;
    stack: string[];
    assets: string[];
    deployment: string;
    ai_applicability: string;
    boundary_rationale?: string;
  };
  components: { id: string; name: string; kind: string; evidence_ids?: string[] }[];
  boundaries: { id: string; name: string; component_ids: string[]; evidence_ids?: string[] }[];
  flows: {
    id: string;
    from: string;
    to: string;
    data: string;
    boundary_ids: string[];
    protection?: string;
    evidence_ids?: string[];
  }[];
  entry_points?: {
    id: string;
    kind: string;
    locator: string;
    handler: string;
    authentication: string;
    authorization: string;
    exposure: string;
    condition: string;
    status: string;
    validation_plan?: string;
    evidence_ids: string[];
  }[];
  control_reviews?: {
    domain: string;
    status: string;
    reason: string;
    validation_plan?: string;
    evidence_ids: string[];
  }[];
  assumptions?: { id: string; statement: string; status: string; validation_plan?: string; evidence_ids: string[] }[];
  threats: {
    id: string;
    stride: string;
    scenario: string;
    mitigation: string;
    validation_plan?: string;
    preconditions?: string[];
    flow_ids?: string[];
    evidence_ids?: string[];
  }[];
  coverage: { component_id: string; stride: string; status: string; reason: string }[];
  element_coverage?: { kind: string; id: string; stride: string; status: string; reason: string }[];
};
type Case = {
  source_revision: string;
  threat_ids: string[];
  threat_model_hash: string;
  trace: string[];
  evidence: Evidence[];
  controls: { evidence_id: string; outcome: string; reason: string }[];
  preconditions: string[];
  impact: string;
  remediation: string;
  reasoning?: {
    attacker_control: string;
    trust_boundary: string;
    root_cause: string;
    violated_invariant: string;
    steps: { from_id: string; to_id: string; reason: string }[] | null;
    counter_checks: { question: string; outcome: string; evidence_ids: string[] | null; reason: string }[] | null;
    unknowns: string[] | null;
    variants: { status: string; patterns: string[] | null; scope: string[] | null; result: string };
  };
  poc?: PoC;
};
type Record<T> = {
  revision: number;
  document: T;
  content_sha256: string;
  event_hash: string;
  actor: string;
  created_at: string;
};
type Summary = {
  revision: number;
  modeling?: {
    task_mode?: "full_audit" | "code_audit" | "threat_modeling" | "legacy_audit";
    required: boolean;
    state: string;
    gaps: string[];
    model_sha256?: string;
    source_manifest_sha256?: string;
  };
  case?: Record<Case>;
  model?: Record<Model>;
  executions: Record<{
    outcome: string;
    reason: string;
    case_sha256: string;
    target: string;
    started_at: string;
    limitations: string[];
  }>[];
  quality: { state: string; gaps: string[]; fingerprint?: string };
};

export type { Evidence as ThreatModelEvidence, Model as ThreatModelDocument, Summary as ThreatModelSummary };

const STATES: { [key: string]: string } = {
  needs_validation: "待补充证据",
  poc_generated: "PoC 已生成，尚未执行",
  oracle_matched: "本地判据匹配",
  not_reproduced: "本次未复现",
  blocked: "执行未完成",
  modeled: "模型已建立",
};

const COUNTER_OUTCOMES: { [key: string]: string } = {
  supports_claim: "检查后仍支持断言",
  refutes_claim: "反驳断言",
  unknown: "待验证",
};

function download(name: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function SourceView({ evidence }: { evidence: Evidence[] }) {
  return (
    <div className="space-y-3">
      {evidence.map((e) => (
        <details key={e.id} className="rounded-md border p-3">
          <summary className="cursor-pointer text-sm">
            {e.id} · {e.path}:{e.start_line}–{e.end_line} · {e.verified ? "引用匹配" : "引用未通过"}
          </summary>
          {e.reason && <p className="mt-2 text-destructive text-sm">{e.reason}</p>}
          <p className="my-2 break-all font-mono text-muted-foreground text-xs">SHA-256：{e.sha256 || "不可用"}</p>
          <pre className="overflow-auto whitespace-pre-wrap rounded bg-muted p-3 text-xs">{e.snippet}</pre>
        </details>
      ))}
    </div>
  );
}

export function AuditEvidencePanel({
  findingId,
  contextTask,
  readOnly = false,
}: {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
}) {
  const [data, setData] = React.useState<Summary | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const input = React.useRef<HTMLInputElement>(null);
  const path = `/exploration/findings/${encodeURIComponent(findingId)}/audit${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`;
  const load = React.useCallback(
    () =>
      http<Summary>(path)
        .then(setData)
        .catch((e: Error) => setError(e.message)),
    [path],
  );
  React.useEffect(() => {
    setData(null);
    setError("");
    void load();
  }, [load]);
  const c = data?.case?.document;

  async function importExecution(file: File) {
    if (!data) return;
    if (file.size > 4 * 1024 * 1024) {
      toast.error("执行记录超过 4 MiB 上限");
      return;
    }
    setBusy(true);
    try {
      const execution: unknown = JSON.parse(await file.text());
      const endpoint = `/exploration/findings/${encodeURIComponent(findingId)}/audit/executions${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`;
      const result = await http<Summary>(endpoint, {
        method: "POST",
        body: JSON.stringify({ expected_revision: data.revision, execution }),
      });
      setData(result);
      toast.success("执行记录签名、版本与判据校验通过");
    } catch (e) {
      toast.error(`导入失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
      if (input.current) input.current.value = "";
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">威胁关联、证据链与 PoC</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <p role="alert" className="text-destructive text-sm">
            加载失败：{error}
          </p>
        )}
        {!data && !error && <p className="text-muted-foreground text-sm">正在读取证据材料…</p>}
        {data && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="secondary">{STATES[data.quality.state] ?? data.quality.state}</Badge>
              <span className="text-muted-foreground text-xs">材料版本 {data.revision}</span>
            </div>
            <p className="text-muted-foreground text-xs leading-relaxed">
              源码引用匹配只说明代码存在。PoC
              生成和本地判据匹配分别记录；漏洞是否成立由独立复核判断，本地执行不能证明生产环境受影响。
            </p>
            {data.quality.gaps.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-sm">
                {data.quality.gaps.map((gap) => (
                  <li key={gap}>{gap}</li>
                ))}
              </ul>
            )}
            {c && (
              <>
                <p className="break-all text-sm">
                  源码版本：{c.source_revision}；关联威胁：{(c.threat_ids ?? []).join("、") || "未关联"}
                </p>
                <p className="break-all text-sm">Source → Sink：{(c.trace ?? []).join(" → ")}</p>
                {c.reasoning && (
                  <div className="space-y-2 rounded-md border p-3 text-sm">
                    <p>攻击者能力：{c.reasoning.attacker_control}</p>
                    <p>信任边界：{c.reasoning.trust_boundary}</p>
                    <p>根因：{c.reasoning.root_cause}</p>
                    <p>被破坏的不变式：{c.reasoning.violated_invariant}</p>
                    {(c.reasoning.steps ?? []).map((step) => (
                      <p key={`${step.from_id}-${step.to_id}-${step.reason}`}>
                        {step.from_id} → {step.to_id}：{step.reason}
                      </p>
                    ))}
                    <details>
                      <summary className="cursor-pointer">反证与同类变体检查</summary>
                      <div className="mt-2 space-y-2">
                        {(c.reasoning.counter_checks ?? []).map((check) => (
                          <p key={`${check.question}-${(check.evidence_ids ?? []).join(",")}-${check.reason}`}>
                            {check.question}（{COUNTER_OUTCOMES[check.outcome] ?? check.outcome}）：{check.reason}
                            ；证据：{(check.evidence_ids ?? []).join("、")}。
                          </p>
                        ))}
                        {(c.reasoning.unknowns ?? []).map((unknown) => (
                          <p key={unknown} className="text-destructive">
                            待验证事实：{unknown}
                          </p>
                        ))}
                        <p>变体检查：{c.reasoning.variants.result}</p>
                        <p>
                          检索范围：{(c.reasoning.variants.scope ?? []).join("、")}；模式：
                          {(c.reasoning.variants.patterns ?? []).join("、")}。
                        </p>
                      </div>
                    </details>
                    <p className="break-all text-muted-foreground text-xs">
                      根因指纹：{data.quality.fingerprint || "尚未形成"}；仅供分组参考。
                    </p>
                  </div>
                )}
                <SourceView evidence={c.evidence} />
                <div className="space-y-2 text-sm">
                  {(c.controls ?? []).map((x) => (
                    <p key={`${x.evidence_id}-${x.outcome}-${x.reason}`}>
                      安全控制 {x.evidence_id}（{x.outcome}）：{x.reason}
                    </p>
                  ))}
                </div>
                <p className="text-sm">成立条件：{(c.preconditions ?? []).join("；")}</p>
                <p className="text-sm">影响：{c.impact}</p>
                <p className="text-sm">修复：{c.remediation}</p>
                {c.poc && (
                  <details className="rounded-md border p-3" open>
                    <summary className="cursor-pointer font-medium text-sm">PoC · {c.poc.kind}</summary>
                    <div className="mt-3 space-y-3 text-sm">
                      <p>环境：{(c.poc.environment ?? []).join("；")}</p>
                      <p>准备：{(c.poc.setup ?? []).join("；")}</p>
                      <ol className="list-decimal space-y-1 pl-5">
                        {(c.poc.steps ?? []).map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ol>
                      <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 text-xs">
                        {c.poc.artifact || JSON.stringify(c.poc.http, null, 2)}
                      </pre>
                      <p>成功判据：{c.poc.expected}</p>
                      <p>阴性对照：{c.poc.negative_control}</p>
                      <p>清理：{(c.poc.cleanup ?? []).join("；")}</p>
                    </div>
                  </details>
                )}
                {data.executions.map((r) => (
                  <div key={r.event_hash} className="rounded-md border p-3 text-sm">
                    <p>
                      执行 v{r.revision}：{STATES[r.document.outcome] ?? r.document.outcome} ·{" "}
                      {r.document.case_sha256 === data.case?.content_sha256 ? "匹配当前材料" : "属于历史材料"}
                    </p>
                    <p>{r.document.reason}</p>
                    <p className="text-muted-foreground text-xs">
                      {r.document.started_at} · {r.document.target}
                    </p>
                  </div>
                ))}
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" size="sm" onClick={() => download(`finding-${findingId}-case.json`, c)}>
                    下载复现契约
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => download(`finding-${findingId}-audit.json`, data)}>
                    下载证据与执行记录
                  </Button>
                  {!readOnly && (
                    <Button variant="outline" size="sm" disabled={busy} onClick={() => input.current?.click()}>
                      导入本地签名执行记录
                    </Button>
                  )}
                </div>
                <input
                  ref={input}
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  aria-label="选择本地签名执行记录"
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (file) void importExecution(file);
                  }}
                />
              </>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function ThreatModelPanel({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<Summary | null>(null);
  const [error, setError] = React.useState("");
  const [refresh, setRefresh] = React.useState(0);
  React.useEffect(() => {
    setData(null);
    setError("");
  }, [taskId]);
  React.useEffect(() => {
    let active = true;
    let loading = false;
    const load = () => {
      if (loading) return;
      loading = true;
      void http<Summary>(`/tasks/${encodeURIComponent(taskId)}/threat-model?refresh=${refresh}`)
        .then((x) => {
          if (active) {
            setData(x);
            setError("");
          }
        })
        .catch((e: Error) => {
          if (active) setError(e.message);
        })
        .finally(() => {
          loading = false;
        });
    };
    load();
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden") load();
    }, 15000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [taskId, refresh]);
  return <ThreatModelWorkspace taskId={taskId} data={data} error={error} refresh={() => setRefresh((x) => x + 1)} />;
}
