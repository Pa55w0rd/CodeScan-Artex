"use client";

import * as React from "react";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { modelRequestDuration, modelRequestRate, modelRequestTime } from "@/lib/model-request-time";
import type { ModelRequestCall } from "@/lib/types";

const roles: Record<string, string> = {
  goals: "目标拆解",
  planner: "规划",
  codeanalyst: "代码理解",
  threatmodeler: "威胁建模",
  worker: "审计",
  mainagent: "主助手",
  judge: "复核",
};

function missingMetricReason(call: ModelRequestCall) {
  if (!call.timing_mode) return "旧记录未采集分段时序，不回填估算";
  if (call.timing_mode === "non_streaming") return "非流式调用无法观测首个输出及分段速度";
  if (call.ttft_ms == null) return "本次未收到有效的正文、推理或工具调用输出";
  if (call.status !== "ok") return "调用失败或中断，用量可能不完整，不计算速度";
  return "用量未上报、只有一个输出块或不足两个输出 token，无法计算该指标";
}

export function ModelRequestTimeline({ taskId }: { taskId: string }) {
  const [open, setOpen] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [calls, setCalls] = React.useState<ModelRequestCall[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const size = 20;

  React.useEffect(() => {
    setPage(0);
    setCalls([]);
    setTotal(0);
  }, [taskId]);
  React.useEffect(() => {
    if (!open) return;
    let alive = true;
    let pending = false;
    const load = async () => {
      if (pending) return;
      pending = true;
      setLoading(true);
      try {
        const result = await api.modelRequestCalls(taskId, page, size);
        if (alive) {
          setCalls(result.calls);
          setTotal(result.total);
          setError("");
        }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : "请求明细加载失败");
      } finally {
        pending = false;
        if (alive) setLoading(false);
      }
    };
    void load();
    const timer = setInterval(() => void load(), 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [open, taskId, page]);

  return (
    <details className="rounded-md border" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer px-3 py-2 text-sm font-medium">逐次模型请求记录与时间戳</summary>
      {open && (
        <div className="space-y-2 border-t p-3">
          <p className="text-xs text-muted-foreground">
            调用结束后记录，包含失败调用；无需开启原文录制。时间按本地时区显示。TTFT
            为首个有效输出到达耗时；Prefill、Decode
            速率为客户端估算，包含网络、排队或缓冲影响，不能视为服务端纯计算速度。
          </p>
          <p className="text-xs text-muted-foreground">
            Prefill = 未缓存输入 / TTFT；Decode =（输出 token − 1）/
            首个输出至调用结束的时间。旧记录、非流式调用及缺少用量的指标显示「—」，悬停查看原因。
          </p>
          {process.env.NEXT_PUBLIC_MOCK === "1" && (
            <p className="text-xs text-amber-700">当前为本地演示数据，仅验证指标展示与交互。</p>
          )}
          {error && (
            <p role="alert" className="text-xs text-destructive">
              {error}
            </p>
          )}
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1340px] text-left text-xs">
              <thead className="border-b text-muted-foreground">
                <tr>
                  {[
                    "请求开始时间",
                    "请求结束时间",
                    "模型 / 配置",
                    "角色",
                    "TTFT",
                    "Prefill tok/s（估算）",
                    "Decode tok/s（估算）",
                    "Decode 耗时",
                    "总耗时",
                    "输入 / 输出",
                    "状态 / 模式",
                  ].map((label) => (
                    <th key={label} className="whitespace-nowrap px-2 py-2 font-medium">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {calls.map((call) => (
                  <tr key={call.id} className="border-b last:border-0">
                    <td className="whitespace-nowrap px-2 py-2" title={call.started_at || "旧记录未采集开始时间"}>
                      {modelRequestTime(call.started_at)}
                    </td>
                    <td
                      className="whitespace-nowrap px-2 py-2"
                      title={call.completed_at || `旧记录写入时间：${call.recorded_at}`}
                    >
                      {modelRequestTime(call.completed_at || call.recorded_at)}
                      {!call.completed_at && <span className="block text-muted-foreground">旧记录写入时间</span>}
                    </td>
                    <td className="max-w-48 truncate px-2 py-2" title={`${call.model} / ${call.profile_name}`}>
                      {call.model}
                      <span className="block text-muted-foreground">{call.profile_name || "—"}</span>
                    </td>
                    <td className="whitespace-nowrap px-2 py-2">{roles[call.worker] || call.worker || "—"}</td>
                    <td
                      className="whitespace-nowrap px-2 py-2 tabular-nums"
                      title={
                        call.ttft_ms == null
                          ? missingMetricReason(call)
                          : `首个有效输出：${modelRequestTime(call.first_token_at)}；包括调用内重试、排队与网络耗时`
                      }
                    >
                      {modelRequestDuration(call.ttft_ms)}
                    </td>
                    <td
                      className="whitespace-nowrap px-2 py-2 tabular-nums"
                      title={
                        call.prefill_tokens_per_second == null
                          ? missingMetricReason(call)
                          : `（输入 ${call.input_tokens} − 缓存读 ${call.cache_read}）/ TTFT；有效输入速度估算，非服务端纯 Prefill 速度`
                      }
                    >
                      {modelRequestRate(call.prefill_tokens_per_second)}
                    </td>
                    <td
                      className="whitespace-nowrap px-2 py-2 tabular-nums"
                      title={
                        call.decode_tokens_per_second == null
                          ? missingMetricReason(call)
                          : "（输出 token − 1）/ 首个输出至调用结束的时间；使用供应商用量，不把输出块数当作 token 数"
                      }
                    >
                      {modelRequestRate(call.decode_tokens_per_second)}
                    </td>
                    <td
                      className="whitespace-nowrap px-2 py-2 tabular-nums"
                      title={
                        call.decode_ms == null
                          ? missingMetricReason(call)
                          : "首个有效输出到调用结束的客户端观测时长，包含流末尾与缓冲耗时"
                      }
                    >
                      {modelRequestDuration(call.decode_ms)}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 tabular-nums">
                      {modelRequestDuration(call.latency_ms)}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 tabular-nums">
                      {call.input_tokens.toLocaleString()} / {call.output_tokens.toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2">
                      {call.status === "ok" ? "成功" : "失败"}
                      <span className="block text-muted-foreground">
                        {call.timing_mode === "streaming"
                          ? "流式"
                          : call.timing_mode === "non_streaming"
                            ? "非流式"
                            : "旧记录"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {calls.length === 0 && (
              <p className="py-3 text-xs text-muted-foreground">
                {loading ? "正在加载请求明细…" : "暂无已结束的模型调用记录"}
              </p>
            )}
          </div>
          <div className="flex items-center justify-end gap-2 text-xs text-muted-foreground">
            <span>
              共 {total} 次 · 第 {page + 1} / {Math.max(1, Math.ceil(total / size))} 页
            </span>
            <Button variant="outline" size="sm" disabled={page === 0 || loading} onClick={() => setPage((p) => p - 1)}>
              上一页
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={(page + 1) * size >= total || loading}
              onClick={() => setPage((p) => p + 1)}
            >
              下一页
            </Button>
          </div>
        </div>
      )}
    </details>
  );
}
