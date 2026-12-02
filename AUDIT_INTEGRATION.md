# 威胁建模、代码审计与 PoC 证据闭环

本次以 CodeScan-Artex 的 Go Agent、双图、PostgreSQL、独立复核和现有报告为基础，吸收另外三个本地项目的设计，新增可以实际保存、展示、导出和验证的材料契约。其他三个项目未被修改，也未作为新的 Python 服务依赖引入。

2026-10-28 又对照六个公开项目及代码审计技能，补充源码清单/语义覆盖账本、逐跳反证、根因指纹、自动收官门禁与 JSON 观测判据。当前新增契约、来源、限制和后续路线见 [AUDIT_RESEARCH.md](AUDIT_RESEARCH.md)；旧材料缺少新字段时保留可读性并显示待补证。

## 继承了什么

| 来源及本地基线 | 经源码核对的优势 | 在主项目中的实现 |
| --- | --- | --- |
| 威云 `b85d826` | STRIDE、组件/数据流/信任边界；真实源码引用校验；部分完成范围 | `audit/model.go`、`audit/source.go`、`agent/audit_tools.go`、任务详情的「威胁模型」页签 |
| VeriAudit `82bf380` | Source→Sink、传播路径、安全控制、PoC 与独立验证的分工 | `audit.Case`、`audit.PoC`；复用原有独立漏洞复核，快照增加结构化材料；新增操作员本地 HTTP 验证器 |
| 知弈 AgentOS `53eb0300` | 内容摘要、不可覆盖的版本、前序哈希、归属校验、重试幂等 | `audit.Record`、`db/audit.go`、`audit_records`、归档恢复、ZIP 文件清单与离线校验 |

关键源码参照：

- 威云：`stride_gpt/agent/evidence.py`、`core/dfd.py`、`agent/persistence.py`。
- VeriAudit：`backend/app/models.py`、`agents/validator.py`、`agents/verify_tools.py`。
- 知弈：`apps/agentOS/src/components/communicator/provenance.py`、`provenance_store.py`、`components/executor/value_store.py`。

以上机制在 Go 中独立实现。VeriAudit 未找到明确许可证文件；知弈根 LICENSE 为 Mulan PSL v2，和 README 的 MIT 徽章不一致；威云为 MIT。因此没有直接复制这些项目的大段实现或提示词。

没有继承的缺陷包括：模型填 `reproduced=true` 就确认漏洞、用平均行号合成传播跳、把扫描器命中等同于漏洞、仅靠 HTTP 200 或反射字符串确认利用、用非空证据 ID 代替内容校验。

## 实际工作流

```mermaid
flowchart LR
  A[读取上传源码] --> B[STRIDE / 数据流 / 信任边界]
  B --> C[按威胁审计 Source 到 Sink]
  C --> D[原样源码片段与文件 SHA-256]
  D --> E[每漏洞的 PoC / 前提 / 对照 / 清理]
  E --> F[现有独立会话复核]
  E --> G[操作员本地 HTTP 验证]
  G --> H[签名观测 / 判据匹配 / 明确边界]
  F --> I[报告和证据 ZIP]
  H --> I
  I --> J[清单 / 长度 / SHA-256 离线核验]
```

新增任务领域工具：

| 工具 | 用途 |
| --- | --- |
| `get_audit_context` | 读取本任务威胁模型；传独立 `finding_id` 读取漏洞材料及版本 |
| `save_threat_model` | 保存结构化模型、STRIDE 评审状态和源码依据 |
| `report_finding.audit_case` | 漏洞与证据契约在同一事务中保存 |
| `save_finding_audit` | 追加修订证据或 PoC，保留旧版本 |

模型可见的 `report_finding` schema 要求 `audit_case`。旧调用仍可以保存风险，但返回 `needs_validation` 和补充要求；旧漏洞在详情及导出中也明确显示材料缺口。不会为了凑齐 PoC 伪造数据或隐去已经发现的风险。

系统追加审计工作规约，原有可编辑提示词和工具启用状态仍然有效。没有向审计 Agent 增加 Bash、网络、MCP 或通用执行工具。

## 每个漏洞的材料

`audit.Case` 保存：

- 源码版本标识、威胁 ID、威胁模型摘要及冻结快照。
- Source、Sink、按顺序引用的传播证据，以及安全控制是否有效和成立前提。
- 每段源码的相对路径、精确行范围、原样片段、文件 SHA-256、校验结果和失败原因。
- 影响、修复建议，以及 PoC 的环境、准备、执行步骤、载荷、成功判据、阴性对照和清理。

HTTP PoC 使用正常请求和攻击请求。代码或手工 PoC 必须保留实际载荷与复现步骤，目前由操作员在相应环境中执行；平台不会声称这些 PoC 已自动运行。

源码校验使用 `os.Root` 将读取限定在当前任务源码目录内，包括符号链接解析。逐行精确匹配避免在重复片段中随意选取第一处。大小上限为单文件 2 MiB；超限、丢失、内容变化和片段不匹配均保留为质量缺口。

`source_revision` 是审计使用的版本标识，文件内容通过 SHA-256 绑定。源码匹配不证明调用可达，也不证明安全控制可绕过；独立复核仍须核查路由、权限、控制权、净化逻辑和实际影响。

STRIDE 覆盖记录来自审计 Agent 的评审说明，不能当作程序测得的全仓库覆盖率。未检查项单独列出，未发现某类漏洞不等于该类别已经安全。

## 状态的含义

| 状态 | 含义 |
| --- | --- |
| `needs_validation` | 证据或 PoC 材料存在缺口，逐项返回原因 |
| `poc_generated` | 契约结构和已引用源码校验通过，PoC 材料已生成 |
| `oracle_matched` | 本地原始观测满足指定判据，且阴性对照未出现成功标记 |
| `not_reproduced` | 本次观测不满足判据，不表示漏洞不存在 |
| `blocked` | 执行失败、观测不完整或响应截断，无法确认 |

上述状态与漏洞处置状态、独立复核的 `confirmed/refuted/inconclusive` 分开。`oracle_matched` 不自动把漏洞改成「已确认」。通用字符串匹配不能验证 XSS 是否执行、SQL 是否真的改变查询语义，或越权是否实际影响其他主体，这些仍需漏洞类型对应的独立判断。

执行记录明确写 `target_source_binding=unverified`：本地运行器核验磁盘源码引用，但没有证明指定端口上的进程由该源码构建。源码/PoC 摘要不能被解释成运行镜像或生产部署版本证明。

## 运行本地样例

样例是专门构造的路径穿越服务，测试 canary 不是实际秘密。只监听 `127.0.0.1:18765`。

在主项目根目录的一个终端启动：

```powershell
python examples/audit-demo/source/app.py
```

在另一个终端执行：

```powershell
go run ./cmd/artex-audit verify -case examples/audit-demo/case.json -source examples/audit-demo/source -out verified-case.json
go run ./cmd/artex-audit run-http -case examples/audit-demo/case.json -source examples/audit-demo/source -target http://127.0.0.1:18765 -out execution.json
```

正常请求读取 `public/hello.txt`，攻击请求读取 `../canary.txt`。只有攻击响应包含指定 canary，且正常响应不包含，才得到 `oracle_matched`。完成后停止样例进程，删除本次临时输出。

对于实际发现，从漏洞详情「威胁关联、证据链与 PoC」下载 `case.json`，指定其对应的源码根目录和本地复现环境后运行。不得把本地样例结果当作实际项目已复现的证据。

运行器只允许明确的回环 IP origin，不解析域名，不使用代理，不跟随重定向，禁止请求覆盖 Host。它不启动目标进程、不运行 shell、不执行任意代码。每个请求最多 128 KiB，每个响应正文最多 256 KiB；响应头保留多值，正文用 Base64 和 SHA-256 保留字节。超限会记录截断并阻止判据确认。

执行记录保存显式请求参数、HTTP 解析后的响应头和原始响应正文，不是 TLS/TCP 抓包文件。

## 将执行记录导入平台

后端和操作员运行器使用同一个独立 `ARTEX_AUDIT_EXECUTION_KEY`，至少 32 字节。该密钥不写入源码、PoC、报告或证据包。Docker Compose 已支持注入此变量。

例如在本地运行器终端生成临时密钥，并以私有配置方式提供给对应后端：

```powershell
$env:ARTEX_AUDIT_EXECUTION_KEY = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

设置密钥后再运行 `run-http`，输出会附带 HMAC 签名。打开漏洞详情，选择「导入本地签名执行记录」。后端依次校验签名、当前 Case/PoC 摘要、请求与载荷、原始响应摘要、正反判据、源码当前哈希和材料版本。缺少密钥的记录可以离线查看，但不能作为平台可信执行记录导入。

HMAC 的信任边界是持有密钥的操作员；它防止模型或无密钥调用方伪造记录，不证明操作员提供的环境、构建或漏洞语义天然正确。

## API 与并发

- `GET/PUT /api/tasks/{id}/threat-model`：任务模型。
- `GET/PUT /api/exploration/findings/{id}/audit`：漏洞材料。
- `POST /api/exploration/findings/{id}/audit/executions`：签名观测导入。

写入带 `expected_revision`；首次为 0，更新使用刚读取的版本。不一致返回 409，完全相同的尾记录重试不增加版本。主体行锁、唯一索引和前序哈希串起每个版本。

漏洞材料或执行观测变化时，也会推进现有 `evidence_version`，使旧详细报告显示「证据材料已变更，待更新」。报告写入继续使用原有证据版本比较；`evidence_version` 是全部证据的版本，不能直接拿审计链的 `revision` 代替。

权限沿用原有任务/部门规则，继承漏洞在关联任务中只读。归档开始后拒绝追加材料，避免快照生成后写入的版本被清理掉。任务归档与恢复会携带全部审计记录；普通删除任务但保留漏洞时，保留漏洞材料及其冻结模型快照，任务自己的全部建模历史随任务删除。

## 导出与离线校验

原有 Markdown、JSON、CSV 和「一漏洞一文件」ZIP 入口保持可用。Markdown 增加结构化证据、PoC、执行状态与验证边界；JSON 增加审计历史。

ZIP 中包括：

```text
漏洞报告.md
audit/<finding_id>/case.json
audit/<finding_id>/quality.json
audit/<finding_id>/history.json
audit/<finding_id>/reviews.json       # 独立复核的原始快照、状态、结论与依据
audit/<finding_id>/threat-model-history.json
audit/<finding_id>/poc.json
audit/<finding_id>/poc.txt
audit/<finding_id>/sources/<序号>.json
audit/<finding_id>/sources/<序号>.txt
audit/<finding_id>/execution-<版本>.json
evidence/...                 # 原有真实流量证据，有则保留
manifest.json                # 除自身外全部文件的长度及 SHA-256
```

只有实际存在的 PoC 和执行记录才生成相应文件。源码材料是被引用的片段及整个文件的摘要，不是被测仓库完整副本；完整源码可继续通过原有任务归档保存。

```powershell
go run ./cmd/artex-audit check-bundle findings.zip
```

校验不解压、不执行文件，检查文件集合、路径、长度、ZIP CRC 与 SHA-256。哈希链和清单用于发现内容不一致，不提供外部签名或独立时间戳，不能宣称具有对管理员的不可篡改性。

## 验证记录

新增测试覆盖源码伪造/越界/变更、模型引用、材料缺口、HTTP 正反对照、重定向、二进制正文、重复响应头、截断、签名伪造、旧 PoC 记录、CAS、任务隔离、独立复核快照、归档恢复及 ZIP 清单篡改。

项目测试应在隔离环境执行并记录当前结果；前端构建和本地样例执行不等同于真实模型完成实际项目审计或生产部署验证。
