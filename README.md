<div align="center">

# CodeScan-Artex / SCA Audit

LLM 多 Agent 驱动的 **威胁建模、代码审计与 PoC 证据管理平台**（Go 后端 + Next.js 前端）

</div>

---

## 文档导航

- [核心能力](#核心能力)
- [威胁建模与证据链](#威胁建模与证据链)
- [审计覆盖与收官检查](#审计覆盖与收官检查)
- [本地 PoC 复现](#本地-poc-复现)
- [Docker Compose 部署](#docker-compose-部署)
- [其他安装方式](#其他安装方式)
- [配置](#配置)
- [本地运行与测试](#本地运行与测试)
- [完整集成说明](AUDIT_INTEGRATION.md)
- [开源方法调研与本轮优化](AUDIT_RESEARCH.md)
- [代码理解与专职建模 Agent](CODE_UNDERSTANDING.md)

## 这是什么

CodeScan-Artex 以 SCA Audit 的任务编排与双图为基础，把「审计一个代码仓库」拆成可并行的意图，由多个 LLM Agent 读取源码、核对权限、追踪数据流，并记录检查范围与证据缺口。**资产图**描述系统暴露的接口与所需权限，**探索图**记录结论的来源，结构化审计材料则把威胁模型、漏洞、PoC 和复核证据关联起来。

本项目基于 [Ernket/CodeScan-Artex](https://github.com/Ernket/CodeScan-Artex) 及其上游 [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) 继续开发，保留原有许可和提交历史。

平台围绕可交付的审计材料组织工作：**接口与权限清单、威胁模型、覆盖账本、漏洞证据链、PoC 和证据包**。模型追踪 **Source → 安全控制 → Sink**，程序核对源码片段、行范围和文件摘要，独立会话复核结论，并保留探索图与工具调用记录。外部静态分析结果可以作为后续集成的候选来源；当前尚未内置自动 SARIF/SCA 导入。

**审计 Agent 保持静态分析边界。** 审计工具不向被测目标发起请求，不执行目标代码或系统命令。操作员可在本地复现环境中独立运行 HTTP PoC；程序按真实观测、阴性对照和签名验证记录结果。

## 核心能力

| 能力 | 当前实现 |
| --- | --- |
| 威胁建模 | 完整审计与独立建模先建立代码地图并执行建模；独立代码审计可跳过正式建模。记录系统上下文、入口/权限、数据流、边界、控制、假设和 STRIDE 评审 |
| 代码审计 | 接口与权限判定、Source→Sink 追踪、安全控制检查、依赖版本与可达性分析 |
| 源码证据 | 相对路径、精确行范围、原样片段和文件 SHA-256；服务端重新读取并校验 |
| 语义覆盖 | 宿主源码清单、文件签收/排除、入口×边界×子系统×攻击类别×生命周期检查，版本变化后重新核对 |
| 反证与收官 | 逐跳传播解释、可能推翻断言的防护检查、根因指纹；最后目标须通过当前材料与报告版本门禁 |
| 逐漏洞 PoC | HTTP、代码或手工 PoC；记录环境、准备、步骤、载荷、成功判据、阴性对照和清理 |
| 本地验证 | 独立 `artex-audit` 运行器，仅连接显式回环 IP；保存请求参数、响应头与原始正文 |
| 独立复核 | 新会话核查漏洞成立条件，保存评审时的材料快照、结论与依据 |
| 证据生命周期 | 追加版本、并发版本比较、哈希溯源；证据变化使旧详细报告标记为待更新 |
| 交付与恢复 | Markdown / JSON / CSV / ZIP；证据包清单校验，任务归档恢复保留审计与复核材料 |
| 版本化执行批次 | worker 启动绑定源码、模型材料、意图、提示及工具配置；版本变化后隔离会话，保留每次尝试和中断状态 |
| 任务累计预算 | 可选的请求数与 token 预算；请求前原子预占，并发及重启不会重置，预算耗尽单独标记 |
| 只读代码导航 | `navigate_source` 有界查询声明、调用位置和函数边界；Go 使用 AST，其他语言提供标注缺口的文本候选 |
| 专职代码理解与建模 | CodeAnalyst 维护共享代码地图，ThreatModeler 独立建模；各自可配模型、预算、提示词并保留请求记录 |
| 入口待审分母 | 地图入口生成待审项，源码与地图变化触发复核；结构理解不会自动记为已完成安全审计 |

设计分别参考了威云的建模与源码校验、VeriAudit 的结构化证据与验证分工，以及知弈 AgentOS 的版本与溯源机制，并在主项目的 Go 架构中独立实现。具体来源和许可证边界见[集成说明](AUDIT_INTEGRATION.md)。

## 威胁建模与证据链

```mermaid
flowchart LR
  A[选择任务类型并上传源码] --> X[完整审计 / 默认]
  X --> Y[威胁建模与入口权限复核]
  Y --> C[代码审计 / Source 到 Sink]
  A -->|独立代码审计| C
  A --> B[独立威胁建模]
  B --> M[系统 / 入口权限 / 数据流 / 边界 / STRIDE]
  M --> N[模型与源码交付检查 / 结束建模任务]
  C --> D[源码引用与 SHA-256 校验]
  D --> E[逐漏洞 PoC 材料]
  E --> F[独立会话复核]
  E --> G[操作员本地 HTTP 验证]
  F --> H[报告 / 证据包 / 归档恢复]
  G --> H
```

新建页默认选择「完整审计」，在同一个任务内先建模、再审计；也可选择「独立威胁建模」或「独立代码审计」。三种选择分别带出跨语言目标模板并保留已编辑草稿。任务详情的「威胁建模」工作区按系统概览、入口权限、数据流与边界、STRIDE、威胁控制、未知范围和源码证据分区展示。顶部集中显示状态、版本与待补项；支持 URI/权限搜索、入口状态筛选、证据跳转及完整 JSON 下载，每类先渲染 50 条。

**创建任务默认只保存，需要点击启动；显式启用 `auto_start` 才会立即运行。** 类型决定实际执行及交付规则：

| 类型 | 执行与交付 |
| --- | --- |
| 完整审计 `full_audit`（新建页默认） | 必须上传源码；先拆解目标，由 Planner 建模并复核真实入口与权限；基础模型通过检查后，在同一任务中继续代码审计。模型就绪不会结束任务，仍须交付逐漏洞证据链、反证、PoC 材料、模型关联、覆盖账本和报告。 |
| 独立威胁建模 `threat_modeling` | 必须上传源码；Planner 直接分批保存 `code-first-stride/v2` 模型，不启动审计 Worker、不派审计意图、不要求 PoC 或审计账本。模型、当前源码及目标检查通过后结束；附加人工目标不会自动忽略。 |
| 独立代码审计 `code_audit` | 拆解目标后直接审计入口与代码；不以威胁模型、威胁 ID 或模型摘要作为门槛，覆盖账本可只绑定源码清单。证据链、反证、逐漏洞 PoC、源码覆盖及报告版本检查继续执行。 |
| 已有任务 `legacy_audit` | 保留原有组合流程及原始目标、模型、证据和进度；上传源码的任务继续先完成建模，再放行审计。新建界面不提供此类型。 |

新建页面及前端创建客户端默认显式提交 `task_mode=full_audit`。HTTP 创建接口接受三种类型；为兼容旧调用，原始 HTTP 请求省略该字段时仍为 `code_audit`。旧 Go 创建调用未指定模式时保留兼容行为；现有 `spawn_task` 编排入口创建独立代码审计，完整审计和独立建模须通过支持源码上传的创建入口。已有任务不会自动改为新类型。

源码代码审计即使清空自填目标，也会保留宿主的审计交付目标，不能经由「没有目标」提前结束；该目标不会冒充原始要求已拆解。

完整审计、独立代码审计及旧组合任务先完成目标拆解。模型/API 失败时保留原始总目标并等待补做，不把失败轮当作成功；运行时按 30 秒、1 分钟、2 分钟、4 分钟、最多 5 分钟退避。暂停、重启及继续任务保留状态，成功提交原子写入并去重。独立建模不调用通用目标拆解，由宿主维护模型交付目标；不会拆出后续漏洞审计任务。

总览「LLM Token 用量」可展开逐次模型请求明细，查看开始/结束时间、模型与配置、角色、TTFT、Prefill tok/s、Decode tok/s、Decode 耗时、总耗时、输入/输出及状态；包含失败和中断调用，无需开启原文录制。LLM 录制的接口返回同一组指标。新时间由调用现场采集，以带时区时间保存，界面按本地时区显示到毫秒；旧记录只显示已有写入时间，不补造分段时序。每条记录对应一次平台模型调用，SDK 内部的连接重试仍包含在同一次调用和耗时中。记录在调用结束后写入，查看明细不会触发模型请求。

指标采用客户端口径，不改变流式配置、不额外发起模型调用：

| 字段 | 采集与计算方式 |
| --- | --- |
| `latency_ms`（总耗时） | 本次调用开始至结束，保留现有统计口径；内部重试、排队、传输及流末尾均计入，不含调用结束后的数据库写入。 |
| `first_token_at` / `ttft_ms` | 从消费流开始到首个非空正文、推理内容或工具调用输出；空文本、角色、用量、签名及心跳不算首个输出。实际观测的是输出块到达，不声称与引擎生成首 token 的时刻相同。 |
| `prefill_tokens_per_second` | **估算**：`(input_tokens − cache_read) / (ttft_ms / 1000)`，表示未缓存输入的有效处理速率；缓存写仍计入。TTFT 还包含重试、排队、首 token 解码及网络，不能解释为服务端纯 Prefill 速度。 |
| `decode_ms` / `decode_tokens_per_second` | 从首个输出到调用结束的客户端观测时长；**估算**：`(output_tokens − 1) / (decode_ms / 1000)`。使用供应商用量，不以输出块数代替 token 数。仅有一个输出块、输出不超过一个 token、用量缺失、失败或中断时不计算速度。 |
| `timing_mode` | `streaming` 或 `non_streaming`；非流式只能观测总耗时，不能从整体响应反推出 TTFT 与分段速度。历史未采集字段保持空值，在界面显示「—」并解释原因。 |

Decode 估算采用请求级 TPOT 的倒数，口径参考 [vLLM 指标定义](https://docs.vllm.ai/en/stable/design/metrics/#grafana-dashboard)。客户端时序会受网关缓冲及调用方消费速度影响；服务端纯 Prefill/Decode 计时需另行接入服务端提供的指标，不能拿实例级聚合统计填充单次请求。

建模状态区分待建模、草稿、就绪、源码变化后需重新核对，以及无需前置建模。保存时由宿主核验源码引用和完整文件清单摘要；规划、恢复和最终交付重新核对源码。运行条件、权限或依赖行为未知时，保留未知及核验计划；威胁假设不等于漏洞。检查只能核对已登记材料，不能自动证明所有真实入口均已发现。

本轮参考本地 `threat-modeling` 与 `agent-threat-modeling` 技能，将系统理解、DFD、边界、控制评估及威胁假设落实为结构化字段。界面增加入口权限清单、安全控制、假设及数据流/边界/入口的 STRIDE 覆盖。新建任务目标模板也改为跨语言流程；仅当被审对象实际包含 AI/Agent 能力时，才补充工具委托、上下文和记忆等边界。详细行为与限制见[威胁建模工作流](THREAT_MODELING.md)，新版示例见 [threat-model.v2.json](examples/audit-demo/threat-model.v2.json)。

Agent 通过 `get_audit_context`、`save_threat_model`、`report_finding.audit_case` 和 `save_finding_audit` 维护材料。模型可见的漏洞上报契约要求 `audit_case`；旧格式调用仍可保存风险，但会明确标记缺少结构化材料。

大型威胁模型可先用 `Write/Edit` 保存到当前任务的 JSON 文件，再通过 `save_threat_model(expected_revision, model_path)` 提交，避免大段内联参数被截断。流式参数异常、缺字段、错误证据引用和不合法状态会得到具体诊断；版本与源码校验保持生效。用法见[模型保存与参数诊断](THREAT_MODELING.md#模型保存与参数诊断)。

### 长程任务与大上下文

- 单轮输出采用阶段预算：目标拆解最多 4096 token，规划、审计及会话最多 8192；配置更小则取更小值，0 使用阶段默认。较小上下文还会限制回复占比，避免一轮用满 SDK 默认的 32768。
- 单次 `run_seconds/MaxDuration` 是主探索预算，模型请求尾部与有限收尾会增加总耗时；worker 默认收尾最多 4 轮，管理员显式配置仍优先。收尾不再提供 `TodoWrite`、`Read/Grep/Glob/LS`，要求批量保存已有增量并总结，不能继续扫仓库。`timeout/max_turns` 仍为 `exhausted`，需要续接，不能算审计完成。
- worker 的相同工具、相同参数、相同错误累计 3 次时，宿主在下一次模型请求前停止该轮，终态为 `repeated_tool_error`、意图为 `blocked`。修正参数或成功重试不受这一计数限制；规划者应先查断点并修正工具、编号或批次，不能原样重派。任务隔离、材料归属和版本检查仍然生效。
- Planner 每轮主探索预算遵循 Agent 界面的 `run_seconds`：1200 秒按 20 分钟执行，0 表示不限制单轮时长；任务剩余时限更短时仍优先按剩余时间收尾。未设置轮数时默认 24 轮，默认收尾 2 轮。请求尾部和收尾可能增加总耗时；管理员显式配置的正数轮数仍优先。规划器同一工具返回同类错误 3 次（即使换了参数），或单轮累计 8 次工具错误时止损，保存断点，避免反复调用未开放的 Bash 或重写生成脚本。
- 连续 3 轮规划因模型/API 故障结束后，任务停止并显示 `planner_model_unavailable`，保留所有材料；服务恢复后可重新启动。计数从本任务持久化结果读取，重启不会清零；成功规划会打断故障连续计数，用户暂停和工具错误不算供应商故障。后端正常关闭时，运行中的意图回到待执行状态，避免误标为审计阻塞。
- 空闲审计规划轮会核对真实落地进展：目标未完成、没有待执行意图时，单纯回复“已派发”或“No tool calls needed”不算成功。宿主立即纠偏一次并精简这次请求的工具菜单；仍无新增意图、目标判定、漏洞或审计材料提交时，结果显示 `planner_no_progress`，任务标记为失败并保留全部记录，修正后可重新启动。已有意图在推进、独立建模、建模前置和任务终局不受这条派发检查干扰；每个任务独立核对，其他任务的写入不能充当本任务进展。
- 尚无审计意图、审计事实和审计材料的新审计，首次派发只提供 `add_intent` 的工具声明和明确派发指令，避免整个证据/PoC工具集合干扰本地模型；真实动作落库后恢复完整工具菜单。该策略保留原始目标、操作约束、同一模型和权限检查，不伪造工具结果。
- 每次 worker 结果携带持久化断点：实际写入计数、主探索预算、收尾轮数上限、工具错误及最多 20 项待办。续跑自动读取本任务同一意图的断点、恢复待办；旧会话可从成功的 `TodoWrite` 回执恢复待办。待办是模型自报进度，`completed` 不代表证据已保存或审计通过；旧记录没有计数时显示未知，不补造。超时提示不再固定宣称“已收尾写回事实”。
- `record_fact` 对同一意图下内容、证据及资产关联完全相同的重试复用原事实，支持并发及跨轮恢复；新增证据或其他意图仍单独保留。全仓覆盖拆为入口调用链或相关文件的小批次；worker 通过 `record_fact` 交接覆盖草稿路径、源码摘要和剩余项，由规划者合并后用 `save_audit_coverage` 提交，不能用漏洞材料工具 `save_finding_audit` 代替。
- 内置压缩在 128K 以上窗口按容量的 85% 设置本地工作阈值，摘要最多 4096 token，保留最近 8 条消息。启用实验性 Noa 时仍由 Noa 管理上下文。
- `get_audit_context`、`get_audit_coverage` 默认分页并标注总数、`partial`、`next_offset`；正文投影受限，完整材料可显式 `full=true` 读取。规划和交付缺口按批返回，摘要不能冒充完整覆盖。
- 模型、覆盖账本使用任务目录文件分段维护，通过 `model_path` / `ledger_path` 和实际 `expected_revision` 提交；保存返回小型回执，原文与追加版本保留。
- 覆盖账本优先通过 `ledger_patch` / `ledger_patch_path` 增量合并：文件按路径、证据按 ID、单元按语义维度更新，未提供条目保留；首次遗漏文件由宿主填为 `pending`，不必手写全仓清单。源码/模型绑定变化或版本冲突时拒绝复用旧检查。完整 `ledger` / `ledger_path` 仍表示整份替换。
- 漏洞材料支持 `case_patch` 局部合并，未提供字段保留；嵌套对象递归更新，数组显式提供时整组替换。完整替换可使用 `audit_case` / `audit_case_path`，三者必须选一。`get_audit_gate.report_checks` 返回实际报告与证据版本；本地 Markdown 文件不等于平台漏洞报告，应读取 `get_finding_traffic.version` 后调用 `update_finding_report`，其旧参数 `finding_id` 仍使用 `finding_node_id`。审计链 `revision` 不能代替 `evidence_version`。
- 默认破坏性命令规则区分执行调用与 `Write/Edit/MultiEdit` 中的报告、源码引用和 PoC 文本，避免因引用 `DROP`、`TRUNCATE` 或删除接口而误拦。执行类调用、自定义规则和用户修改过的内置规则继续按原配置匹配；审计 Agent 仍没有执行命令能力。
- Agent 整份替换材料时，若在同一源码清单下撤销已分类文件、移除语义单元，或减少旧漏洞证据/PoC/推理，工具默认拒绝保存并提示改用增量。确需修正旧结论时可提供实际 `replace_reason`，该说明随工具调用留痕；这不会把待审或未知项改为已审。
- 同一端点存在平台正在处理的 HTTP 模型请求时，连接测试显示「端点忙，本次未测试」，避免把排队直接显示为连接失败。该判断只覆盖本进程观测到的请求；未改变远端模型并发或容量。

| 材料状态 | 含义 |
| --- | --- |
| `needs_validation` | 源码证据或 PoC 存在缺口，保留具体原因 |
| `poc_generated` | 已生成 PoC 材料，所引用源码通过校验，尚不表示执行成功 |
| `oracle_matched` | 本地攻击观测满足指定判据，且阴性对照未出现成功标记 |
| `not_reproduced` | 本次观测未满足判据，不表示漏洞不存在 |
| `blocked` | 执行失败、观测不完整或响应截断，无法确认 |

材料状态与独立复核的 `confirmed / refuted / inconclusive` 分开。源码匹配不证明调用可达，判据匹配也不自动确认漏洞。STRIDE 评审记录不能当作程序测得的全仓库覆盖率。

执行记录的 `target_source_binding=unverified` 表示尚未证明运行端口对应的进程由所引用源码构建，不能据此确认生产部署版本。

## 借鉴 Mantis 的长程执行机制

任务总览的 **累计预算与审计批次** 可查看每个 worker 批次的启动时间、意图、尝试次数、源码摘要和执行终态。相同版本续跑沿用会话；源码、模型材料、意图或启动配置变化时使用不同会话。运行结束会再次核对源码与配置；变化则保留材料并标记待复核。`finished` 只代表一次执行结束，不会自动将文件标记为已审计。

暂停任务并等待在途调用结束后，可在总览设置累计请求数与 token 上限。旧任务默认不启用累计限制；设置上限会计入此前的逐次请求账本，增加上限不会清空消耗。请求数包含失败和外层重试；供应商 SDK 内部建连重试仍属于同一次 Provider 调用，不是 HTTP 物理请求数。预算耗尽显示 `task_budget_exhausted`，保留材料，调整预算后手动恢复。

token 预算先按请求体字节数加回复上限估算预占，收到用量后按账本的输入加输出结算，缓存字段不再重复相加。缺少用量、取消或进程中断时保留预占并标注未知，不自动当作免费调用。估算不等于实际分词或计费；在途调用可能超出估算，严格控制请求次数时使用请求数上限。

规划者、审计 worker 和主助手可用 `navigate_source`，先通过 Glob 选取最多 32 个源码相对路径，再查询 `symbols`、`references`、`callees` 或 `boundary`。返回文件 SHA-256、稳定定位 ID、分页信息与能力缺口。Go 的调用结果也未解析运行时派发；Python、JS/TS、Java 等当前仅提供文本候选，不提供可靠函数边界或调用图。零命中不能作为无调用者、不可达或安全结论。

接口：`GET/PUT /api/tasks/{id}/audit/budget`、`GET /api/tasks/{id}/audit/batches?limit=20&offset=0`。预算写入须提供当前 `expected_revision`、`max_calls` 和 `max_tokens`；0 表示不设对应上限。预算与批次随任务归档和恢复，源码证据链及既有交付门禁继续独立检查。

本轮还增加了包含路径约束、SQL 参数绑定、跨文件租户授权及阴性对照的离线评测起点，区分工程回归、计分器自检与真实模型效果。来源、使用方式和限制见 [Mantis 借鉴落地说明](research/mantis-adoption-20261110/README.md)。

## 审计覆盖与收官检查

任务详情的「威胁模型」页签可查看当前源码清单、文件签收与排除依据、语义检查和交付缺口。Agent 使用 `get_audit_coverage` 读取宿主清单及模型摘要，由规划者通过 `save_audit_coverage` 汇总实际检查，使用 `get_audit_gate` 核对交付条件。

未登记文件保持待审；排除文件单独计数，不增加已审文件数。源码或模型变化、未完成意图、缺少逐跳反证/PoC、详细报告版本过期，都会阻止 Agent 将最后一个目标标记完成。通过后的 `ready_for_review` 表示材料可交付复核，不等于漏洞已独立确认或已动态复现。

每条 `audit_case.reasoning` 记录攻击者能力、信任边界、不变式、相邻证据的传播解释、反证、未知事实与同根因变体检查。程序检查引用与路径连续性，语义判断仍由独立复核完成。

```powershell
go run ./cmd/artex-audit inventory -source examples/audit-demo/source -out source-manifest.json
go run ./cmd/artex-audit verify-coverage -source examples/audit-demo/source -ledger examples/audit-demo/coverage-ledger.json -out coverage-result.json
```

离线结果应保存在源码目录外。清单上限、受阻/排除规则、接口契约及六个开源项目的来源取舍见[调研与优化说明](AUDIT_RESEARCH.md)。

## 本地 PoC 复现

以下路径穿越样例只监听 `127.0.0.1:18765`，使用仓库自带的测试 canary，不需要 LLM 或 PostgreSQL。命令均在主项目根目录执行。

先在一个终端启动样例：

```powershell
python examples/audit-demo/source/app.py
```

在另一个终端校验材料并执行正反对照：

```powershell
go run ./cmd/artex-audit verify -case examples/audit-demo/case.json -source examples/audit-demo/source -out verified-case.json
go run ./cmd/artex-audit run-http -case examples/audit-demo/case.json -source examples/audit-demo/source -target http://127.0.0.1:18765 -out execution.json
```

正常请求读取公开文件，攻击请求尝试读取目录外 canary。结果记录在 `execution.json`；完成后停止样例服务。实际漏洞使用详情页下载的 `case.json` 和对应源码根目录，不能用样例结果证明实际项目受影响。

需要导入执行记录时，为运行器与后端配置相同的独立 `ARTEX_AUDIT_EXECUTION_KEY`（至少 32 字节），再从漏洞详情选择「导入本地签名执行记录」。未签名记录可离线查看；服务端不会将其作为可信执行记录接收。代码和手工 PoC 目前需在对应环境中执行，没有自动原生程序或 TCP 执行器。

运行器不解析目标域名、不使用代理、不跟随重定向。每个请求最多 128 KiB、每个响应正文最多 256 KiB，正文用 Base64 与 SHA-256 保留；截断会阻止判据确认。

HTTP PoC 可以使用 `proof_contains` 专属标记，或使用 `oracle: {"kind":"json_value","pointer":"/owner/id","equals":"fixture-victim"}` 精确比较 JSON 字段，二者只能选择一个。正常对照命中、重复 JSON 键、尾随内容和非法 Pointer 不会被当作成功。判据匹配仍需结合源码与真实权限语义复核。

从发现页导出「一漏洞一文件」ZIP 后，可校验报告、源码片段、PoC、执行记录、独立复核快照与文件清单：

```powershell
go run ./cmd/artex-audit check-bundle findings.zip
```

校验包括文件集合、长度、ZIP CRC 和 SHA-256。完整材料格式、API、并发与恢复规则见[集成说明](AUDIT_INTEGRATION.md)。

---

## 安全边界（红线）

以下工具约束适用于审计 Agent；操作员独立执行的本地 PoC 使用上一节的回环地址限制。

`agent/codeaudit_tools.go` 是「Agent 能调用什么」的唯一真源。工具来源侧是**三层防线**，缺一不可；写入侧另有拦截规则兜底：

**① Agent 的通用工具集只从 7 个本地文件工具构造**

```
Read · Write · Edit · MultiEdit · LS · Glob · Grep
```

没有 `Bash`。没有 `WebFetch` / `WebSearch`。其余全是平台自己的领域工具（登记资产、写回图、登记漏洞、依赖查询、复核结论）。

**② 装配层不再注入危险来源**

`server/hostTools()` 不返回流量工具、自定义工具与 MCP；`server/assembly.go` 不再展开 MCP 服务器——所以**连 `mcp__*` 工具都不会出现在 Agent 的工具列表里**。系统设置里的「MCP」「自定义工具」入口只保留历史数据查看。

**③ 兜底黑名单：配置也绕不过去**

即使有人往 DB 的 `tools` 表、可见性配置或宿主工具里塞进危险工具，也会在 `AugmentTools` 的最后一步按名字剔除：

```go
var codeAuditDeniedTools = []string{
    "bash", "shell", "shell_session", "sleep", "monitor",
    "webfetch", "websearch", "web_search", "fetch", "curl", "wget", "http", "http_request",
    "command", "script",              // 自定义工具的 command / script kind（http kind 的 key 就是 "http"，已在上行）
    "task", "taskoutput", "taskstop", "tasklist",   // 子代理会把上述能力递归带进去
    "mcp__*", "traffic_*",
    "intercept_execute", "intercept_approve",
    "browser*", "playwright*", "selenium*",
    "nmap*", "nuclei*", "sqlmap*", "ffuf*", "dirsearch*", "hydra*", "metasploit*",
    "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "test_custom_tool",
}
```

**④ 写入侧还有拦截规则**

被测源码是审计证据，任何改动都会让结论不可复现。拦截规则按优先级匹配工具输入，首条命中即生效：

| 优先级 | 规则 | 匹配 | 动作 |
| --- | --- | --- | --- |
| 30 | 被测源码只读 | `\.\./source/` | 拒绝 |
| 20 | 工作区外写入需审批 | `\.\./` | 转人工 |
| 10 | 平台不出网 | `https?://` | 拒绝 |

拦截范围只覆盖写入类工具（`Write` / `Edit` / `MultiEdit`）——读工具的常规路径本来就是 `../source`、`../deps`。被拦下的调用会挂在任务详情的「拦截审批」里等人工裁决。

---

## 截图预览

> 以下截图取自既有 `NEXT_PUBLIC_MOCK=1` 离线演示数据，可参考[在线 Demo](https://artex-demo.vercel.app/)。新增威胁模型与 PoC 接口需要当前源码的真实后端，截图和既有 Mock 不能作为这些功能的验证结果。

| 仪表盘（总览 / Token 消耗 / 活动流） | 任务列表 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 任务 · 执行过程（会话 / 工具调用） | 探索链路（意图 · 事实 · 漏洞血缘） |
| :---: | :---: |
| ![执行过程](screenshots/sessions.png) | ![探索链路](screenshots/graph.png) |

| 发现（跨任务漏洞汇总 · 按严重度 / 任务分组） | 漏洞复核（三态结论 + 逐条核对依据） |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![复核](screenshots/retests.png) |

| 测试资产 · 接口与**所需权限** | 资产覆盖图（力导向 · 已测高亮 · 节点折叠） |
| :---: | :---: |
| ![接口资产](screenshots/assets.png) | ![资产覆盖图](screenshots/assets_test.png) |

| 第三方依赖（清单 / 类名索引 / 按需反编译） | 人在环路对话 |
| :---: | :---: |
| ![依赖](screenshots/deps.png) | ![对话](screenshots/chat.png) |

| Agent 管理（提示词 / 工具 / 技能可见性） | LLM 配置（多档位 · 轮询与退避） |
| :---: | :---: |
| ![Agent](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| 后端日志（工具调用 / 拦截 / 依赖索引） |
| :---: |
| ![日志](screenshots/logs.png) |

---

## 一次审计是怎么跑的

### 引擎与意图生命周期

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 源码 / 依赖目录
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读态势(graph_overview 预取 + coverage/scope)
  P->>FR: 派 0..N 个意图(带 asset_ids)
  Note over P,FR: 大多数唤醒派 0 个——无新方向即结束
  W->>FR: claimNext 领一条意图
  W->>DB: 取意图 asset_ids 的原始资产作为初始信息
  W->>PX: 本地读取源码(Read / Grep / Glob)
  PX-->>W: 文件内容(全程留痕)
  W->>DB: 写回 fact / asset / finding + 每步 activity
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```

> **worker 的工作目录**是意图目录 `tasks/<taskID>/i<intentID>`，因此代码在 `../source`、第三方依赖在 `../deps`。

### 双图架构：探索图 + 资产图

系统把「**要查什么**」和「**查到了什么程度**」拆成两张相互独立、又通过锚点相连的图：

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实"]
    I2["intent 意图 B"]
    FD["finding 缺陷"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    APP["app 应用"]
    EP["endpoint 接口<br/>(带所需权限)"]
    LEG["root_domain / subdomain / ip / service<br/>(保留既有数据类型)"]
    APP --> EP
  end
  I1 -. anchor .-> APP
  F1 -. anchor .-> EP
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

- **资产图（全局共享）**：跨任务同一份的资产真值库，`exploration_anchors(node_id, asset_id)` 把探索节点锚定到具体资产。代码审计主要产出 **`app`（应用）** 与 **`endpoint`（接口）** 两类节点；接口节点带 `url / method / params / permission / file / line`。父子关系与去重 key 全部由程序计算，Agent 只提交原始信息。
- **探索图（每任务独立）**：节点为 `goal / intent / fact / finding / hint`，靠 `spawns / derived_from / yields / proves` 连成**血缘链**，回答「哪个方向派生自哪些事实、产出了什么缺陷」。
- 两图相连后，既能从「探索方向」看它查的是哪些接口，也能从「某个接口」反查它在本任务被哪些意图读过、得出过哪些事实——这支撑了**资产测试覆盖度**与**资产覆盖图**（范围内资产 + 已测高亮）。

### 接口权限判定（本平台的核心产出）

每个接口都要判定「**谁能调**」，取值六档：

`公开` / `注册用户` / `登录用户` / `管理员权限` / `内部接口` / `其他`

判定依据按优先级：① 网关白名单（最外层，命中即「公开」）② 类/方法级鉴权注解（`@PreAuthorize`、`@Secured` 等）③ 自研鉴权工具类与拦截器 ④ 路由分组与中间件注册范围。

两条容易判错的规则，平台按代码**实际生效**的边界记：

- **中间件兜底会骗人**：网关只验 token 有效性的路径，后端如果没注解，实际权限是「登录用户」而不是「管理员权限」——这类「标注权限 ≠ 实际权限」的接口会单独报出来。
- **没看到任何鉴权校验、且不在白名单豁免清单里的接口，一律按「内部接口」处理**——未鉴权、内网专用、调试/管理接口是最重要的发现。

### 第三方依赖（SCA）与可达性

任务目录下的 `deps/` 是**清单 + 按需反编译产物**，和 `../source` 是两回事：默认一个 jar 都没被反编译，里面通常只有 `../deps/INDEX.md`（依赖清单）和 `../deps/index/classes.txt`（类名索引）。

看依赖源码的正确顺序是三步，而不是盲扫：

1. 先 `Grep ../deps/index/classes.txt` 定位「这个类在哪个依赖里」（很便宜）；
2. `list_dependencies` 看坐标、版本与源码状态；
3. **只对确有必要的那一个**依赖调 `ensure_dependency_source(gav="group:artifact:version")`，它把该 jar 变成可读源码并返回**落盘路径**（不会把整包代码倒进上下文），拿到路径后自己 `Read` / `Grep`。

> 实测一个 1.7 MB 的 jar 反编译要 40~60 秒，所以平台不提供「全部反编译」。**反编译产物不是原始源码**（行号、结构、变量名都可能不同），引用时必须注明。

**可达性三步**（缺一步都不算缺陷）：

| 步骤 | 怎么做 | 判不通过的典型情形 |
| --- | --- | --- |
| ① 版本命中 | `pom.xml` / `build.gradle` 的坐标与版本落在已知漏洞区间 | **这一步只是候选，不是结论** |
| ② 调用点可达 | 核查业务调用、框架配置、反射或注册入口到组件的实际路径 | 未找到路径时保留待核实；确认未启用或不可达后再排除 |
| ③ 入参可控 | 命中的那处调用，参数是否来自请求或外部数据 | 参数是常量 / 内部可信值 / 已被白名单约束 |

只有三步全过才登记为漏洞。**仅凭版本命中 CVE、或「用了字符串拼接」就上报是被明令禁止的**——嫌疑项只能记为「存疑/待核实」。

### 漏洞复核（独立会话 · 三态结论）

从漏洞详情或列表手动发起，平台会拉一个**独立的复核 Agent 会话**，它只复核这一个漏洞：重新核对触发路径是否可达、危险输入是否可控、关键校验是否真的缺失、原证据（`文件:行号` + 代码片段）是否真实存在且没断章取义。**主动证伪优先**——存在有效校验、路径不可达、仅测试/死代码、只靠版本推断，都算复核通过（方向相反）。

结论三态，会话成功结束且结论为 `confirmed` 时，系统自动把漏洞状态改为「已确认」；`refuted` 改为「误报」；`inconclusive`（缺源码、反编译不可读）保留原状态：

| verdict | 含义 | 联动 |
| --- | --- | --- |
| `confirmed` | 漏洞真实：触发路径、可控输入、危险操作三者闭合 | 状态 → 已确认 |
| `refuted` | 漏洞不成立：证据被证伪或不足以支撑结论 | 状态 → 误报 |
| `inconclusive` | 缺源码或证据，无法判定（需写清缺什么） | 状态不变 |

原证据与报告始终保留，复核只新增独立结论。同一漏洞正在复核时复用已有会话。

### worker 间的过程级信息交换

一次深入的审计里，很多有价值的观察（某个入口没走鉴权、某个参数一路没被校验、某个配置被另一个 profile 覆盖）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动，worker 可以**跨 work 检索过程**：

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息以「执行过程」为粒度在 worker 之间流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

### planner 多轮共享 todolist → 稳定的审计链路

真实审计链往往**有前后依赖**（如：确认入口未鉴权 → 追踪该入口的参数是否可控 → 沿调用链走到 Sink → 判定缺陷成立），一次性并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办**：

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 入口与鉴权面　[已完成]"]
    T2["2 参数可控性　[进行中]"]
    T3["3 数据流到 Sink　[待前置]"]
    T4["4 缺陷归因与定级　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单。于是审计链在「事件驱动 + 每次唤醒是全新会话」的环境下依然**稳定推进、不重复、不错序**。

### 两层 Agent：编排循环 + 独立审计

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 发现 · 测试资产 · 覆盖图 · 对话 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务 / 引擎 / store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标拆解 + 识别审计范围"]
    PL["planner　规划（唯一意图生成者）"]
    WK["worker　执行者 ×N"]
    MA["mainagent　人在环路"]
    PT["独立审计　一人走完整条链"]
    RT["漏洞复核　独立会话三态结论"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    WS["源码包解压 / 任务工作目录"]
    DEPS["依赖清单 / 类名索引 / 按需反编译"]
    GUARD["拦截规则　工具输入匹配门"]
    ENR["asset / finding　资产与缺陷落库"]
    EXT["skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  API --> PT
  API --> RT
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Read / Grep / Glob 全程留痕"| WS
  WK --> DEPS
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务 / 资产 / 探索链路 / 覆盖图，人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、超时 / 暂停 / drain |
| **agent** | goals / planner / worker / mainagent 的编排循环，外加两个单脑 Agent：独立审计、漏洞复核 |
| **db** | 双图的 Postgres 落地（pgx）；schema 随 `go:embed` 每次启动幂等建表 |
| **支撑** | 源码包解压与工作目录、依赖索引与按需反编译、拦截门、技能 / 记忆 / 报告 |

---

## Docker Compose 部署

发布镜像为 `pa55w0rd01/codescan-artex`，当前提供 Linux/amd64 版本。先安装 Docker 和 Docker Compose：

```bash
git clone https://github.com/Pa55w0rd/CodeScan-Artex.git
cd CodeScan-Artex
cp .env.example .env
# 编辑 .env：替换 POSTGRES_PASSWORD；如需变更端口，设置 CODESCAN_LOCAL_PORT。
docker compose up -d
```

默认仅在本机开放 `http://127.0.0.1:17878`，首次访问按页面提示创建管理员账号。模型地址和凭据可在界面配置；`.env` 不应提交到仓库。若该端口已被本项目或其他服务占用，请在 `.env` 指定空闲端口。

Compose 使用独立的 PostgreSQL、任务数据和登录签名密钥卷。镜像内置 `artex-audit` 和 `skills/`；审计执行记录的签名校验需要配置独立的 `ARTEX_AUDIT_EXECUTION_KEY`。

### Windows 从源码构建本地镜像

需要 Docker Desktop、Go（版本见 [go.mod](go.mod)）和 Node.js/npm。在源码根目录运行：

```powershell
.\deploy-local.ps1
# 指定其他端口：.\deploy-local.ps1 -Port 17879
```

脚本使用 `compose.local.yml` 和独立的数据卷，从当前源码构建后端、前端及 `artex-audit`。该源码构建方式以 `ghcr.io/chu0119/artex:v0.3.80` 为运行基础，与直接拉取发布镜像是两种独立部署方式。

## 其他安装方式

### 源码编译

```bash
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
go build -o artex-audit ./cmd/artex-audit
./start.sh
```

源码运行需要另行配置 PostgreSQL；执行前根据需要复制并填写 `config.example.json`。构建跨平台压缩包可使用 `./build.sh --release`，具体可用平台以 [GitHub Releases](https://github.com/Pa55w0rd/CodeScan-Artex/releases) 的实际附件为准。

### 账号、部门与权限

平台是多用户的：账号存在 `users` 表（`is_admin` 区分管理员/普通用户），任务按**部门**隔离。

- **管理员**：账号管理（建号、改密、停用、提升/取消管理员）、部门管理（建部门、分配成员的部门与角色）、可查看全部任务。
- **普通用户**：只能看到自己创建的、以及自己所属部门下的任务。
- **部门角色**：`owner`（部门所有者）可对话、创建/暂停/删除任务；`visitor`（部门访客）只读——不能对话、不能创建任务、不能暂停/删除。
- 首次部署访问 `/setup` 创建管理员；之后账号的密码忘记时用仓库里的重置脚本（连库直接改 bcrypt 哈希，无需重启）：

```bash
./reset-password.sh                          # 默认重置 admin，交互输入新密码
./reset-password.sh -u someone -p 'NewPass!' # 重置指定账号
./reset-password.sh -m docker                # docker 部署（在 postgres 容器内执行）
```

---

## 更新升级

使用发布镜像时，在空闲时段备份 PostgreSQL、任务数据卷和登录签名密钥卷，然后执行：

```bash
docker compose pull artex
docker compose up -d artex
```

容器重建会中断正在运行的任务。数据库迁移由应用启动时执行，升级前应先验证备份和目标版本；不要删除 Compose 数据卷。Windows 的源码构建实例使用 `compose.local.yml`，更新时应按其对应部署方式重新构建。

页面内的更新检查指向本项目的 GitHub Release；只有对应平台的压缩包及 `SHA256SUMS` 存在时才能校验安装。容器部署推荐通过拉取镜像升级，容器重建会恢复镜像中的程序版本。

---

## 配置

**数据库**（`config.json`，或用环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。
可选：`ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用环境变量**：

| 变量 | 作用 |
| --- | --- |
| `ARTEX_PG_DSN` | 直接给出 Postgres 连接串，优先于 `config.json` |
| `ARTEX_SKILL_DIR` | 技能根目录（默认可执行文件旁的 `skills/`） |
| `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` | 覆盖 LLM 供应商 / 模型 / 端点 |
| `ARTEX_AUDIT_EXECUTION_KEY` | 本地 PoC 执行记录签名与验签，至少 32 字节；不提供给模型 |

本地 Compose 的 `.env.local` 使用独立前缀：`CODESCAN_LOCAL_PORT`、`CODESCAN_PG_USER`、`CODESCAN_PG_DB`、`CODESCAN_PG_PASSWORD`、`CODESCAN_AUDIT_EXECUTION_KEY`、`CODESCAN_RUNTIME_IMAGE`。这些变量由 `compose.local.yml` 映射到应用配置。

**常用启动参数**：`./start.sh -addr :7878`（`-addr` 前端 + API，默认 `:7878`）。启动脚本会把参数原样透传给 `artex`。

> `-proxy` 是早期版本用于流量录制的代理端口，代码审计平台默认空（关闭），一般不需要设置。

### Java 依赖读取与反编译（可选）

平台读第三方 jar 需要 `java` + 一个反编译 jar。**不配也能用**——依赖清单 `INDEX.md` 与类名索引 `index/classes.txt` 始终可用，`list_dependencies` 正常返回坐标、版本与源码状态，只是「按需反编译」会报不可用。

探测顺序：**显式配置 / 环境变量 → `<data>/tools/` 下的 jar → PATH 里的 `java`**。

| `config.json`（`java.*`） | 环境变量 | 说明 |
| --- | --- | --- |
| `java_path` | `ARTEX_JAVA_PATH` | `java` 可执行文件；留空则搜 PATH |
| `vineflower_jar` | `ARTEX_VINEFLOWER_JAR` | Vineflower（需 JRE 17+，多线程、对新版 Java 支持更好，**优先**） |
| `cfr_jar` | `ARTEX_CFR_JAR` | CFR（JRE 6+ 即可运行，**兜底**） |
| `timeout_seconds` | `ARTEX_DECOMPILE_TIMEOUT` | 单个 jar 的反编译上限，默认 180 秒 |
| `max_heap` | `ARTEX_DECOMPILE_MAX_HEAP` | 反编译 JVM 堆上限，默认 `2g` |
| `local_repo` | `ARTEX_JAVA_LOCAL_REPO` | 本地 Maven 仓库（通常 `~/.m2/repository`），**只读** |

```json
{
  "java": {
    "java_path": "/usr/bin/java",
    "cfr_jar": "/app/data/tools/cfr-0.152.jar",
    "local_repo": "/root/.m2/repository",
    "timeout_seconds": 180,
    "max_heap": "2g"
  }
}
```

配好 `local_repo` 后，任务可以按 `group:artifact:version` 直接从本地仓库取 jar（**硬链接**进任务自己的 `deps/jars`，从不写入仓库），不必每次手工上传——这才是「配一次、每个任务都受益」。仓库路径写错会降级为「只能上传」，不会让依赖处理整体坏掉。

### 反向代理部署（HTTPS / 只开放 443）

前端和 API/SSE 都由同一个后端端口（默认 `:7878`）提供，实时活动流默认走**同源**地址，因此**无需配置 `NEXT_PUBLIC_SSE_BASE`**，公网只开放 443、把 7878 留在内网即可。

同一主机同时登录原 Artex 与本项目时，Cookie 会跨端口共享。本项目使用独立的 `codescan_token` Cookie；原有按端口隔离的 localStorage 登录令牌继续保留，刷新后自动迁移 Cookie。退出或登录失效只清理本项目 Cookie，避免影响原 Artex。后端按 `Authorization` → 显式 `token` 参数 → 本项目 Cookie → 旧 Cookie 的顺序选择凭据，每次仍校验签名、期限、账号与任务权限；显式凭据无效时不降级使用 Cookie。

会话列表「重连中」表示实时通道未连通，不能据此判断模型或 Worker 停止。曾有普通 API 使用正确 Bearer 令牌返回 200、SSE 却被另一端口的旧 Cookie 遮蔽而返回 401 的问题；独立 Cookie 与显式凭据优先级共同解决该冲突。活动流连接恢复后按 `Last-Event-ID` 补拉数据库记录，保留会话分段；服务日志只记录连接/断开、任务 ID 与游标，不记录令牌。

SSE 是长连接 + 持续推送，反代**必须关闭缓冲**，否则浏览器能连上却收不到事件（表现为活动流一直转圈）。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:7878;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE 关键项：关缓冲、长超时、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 仅当 SSE 需要走与页面不同的来源（如独立子域）时，才在**构建期**设置 `NEXT_PUBLIC_SSE_BASE`（该变量在 `next build` 时固化进静态包，容器运行时再设无效）。

---

## 开发

### 本地运行与测试

```bash
./dev.sh    # 后端(:7878) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：使用独立 PostgreSQL 测试库设置 `ARTEX_PG_DSN`，再运行 `go test -p 1 ./...`
- **Mock 预览（无后端）**：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev` —— 预览既有内置演示路由；新增威胁模型与 PoC 功能使用真实后端验证。

新增审计契约与集成用例可以分别检查：

```powershell
go test ./audit -count=1
# 以下用例需要独立测试库，勿指向业务数据库：
go test -p 1 ./agent ./db ./server -run '^TestAudit' -count=1
```

验证请在隔离 PostgreSQL 测试库中运行项目测试。测试结果取决于当前平台和配置；静态验证、模型调用和真实项目审计应分别记录。

### Agent 与提示词

Agent 分两类，都在「Agent 管理」页配置（提示词版本、绑定 LLM、运行预算、工具与技能可见性）：

- **编排循环**：`goals`（目标拆解）/ `planner`（规划，唯一意图生成者）/ `worker`（执行者 ×N）/ `mainagent`（人在环路）。它们的默认提示词在 `agent/{goals,planner,worker,mainagent}.go`。
- **单脑 Agent**：`独立审计`（一人从代码结构 → 接口清单 → 权限判定 → 数据流追踪 → 缺陷确认 → 报告收尾走完整条链）与 `漏洞复核`（三态结论）。提示词分别在 `agent/promptcatalog.go` 与 `agent/retester.go`。

预置提示词**只在首次创建时写入**，之后你在 UI 里的编辑不会被升级覆盖；需要恢复默认时用提示词版本历史回退。

### 演示数据（Mock 模式）

`NEXT_PUBLIC_MOCK=1` 会短路 `web/src/lib/mock/` 已实现的演示路由，**不需要后端与数据库**。当前 Mock 未覆盖新增威胁模型和 PoC 接口，适合预览既有功能：

- 给 README / 文档出截图；
- 前端改动时验证各种空态、错误态与长列表；
- 部署一个纯静态的在线 Demo（Vercel 等）。

演示数据是一套完整的 `acme-mall`（Java / Spring Boot 多模块）审计剧本：3 个应用 + 17 个接口、14 条缺陷、8 个第三方依赖、12 条探索意图、3 段人机对话，外加一条已完成的漏洞复核记录。所有时间戳会在加载时**整体平移到「当前时间」**，所以 Demo 永远看起来是刚发生的、仪表盘的 7 天 / 30 天窗口也不会空。

---

## 交流群

扫码关注微信公众号 **SecSentry**，在公众号后台私信即可入群交流。

<div align="center">

<img src="screenshots/wx.png" alt="微信公众号 SecSentry" width="480" />

</div>

---

## 参考

https://github.com/oritera/Cairn

---

## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

这意味着任何人都可以自由使用、修改和分发本项目，但**衍生作品必须同样以 AGPL-3.0 开源**；特别地，**若你修改本项目并通过网络（如部署为在线服务）向用户提供，也必须向这些用户公开对应的完整源码**。

> ⚠️ **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**审计 Agent 静态读取源码，不执行目标代码；独立的 `artex-audit` 由操作员在本地复现环境手动运行。** PoC 生成、执行观测和漏洞确认分别记录，自动化结果仍须人工复核。

### 允许使用范围

- 审计**你自己拥有**的代码，或**已获得权利人明确书面授权**的代码；
- 阅读、学习与研究本项目源码，以及在**本地隔离环境**中进行技术原理验证；
- 个人学习、学术研究、内部代码审阅与安全自查。

### 禁止事项

- **严禁审计你无所有权、也未获授权的代码**——包括但不限于通过非正当途径取得的商业软件、他人私有的源代码仓库；
- **严禁将本项目的产出用于攻击、入侵、勒索或任何破坏性、犯罪性活动**，或将缺陷信息用于未授权披露、勒索与敲诈；
- 严禁将本工具用于任何实际的渗透测试、攻防对抗或对生产环境的变更；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。**本工具基于 LLM 生成审计结论，可能存在漏报与误报，不构成任何形式的安全保证或合规背书**——请务必人工复核后再据以决策。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
