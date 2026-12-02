# Mantis 借鉴落地记录

日期：2026-11-10。基于 Google Mantis 固定提交 `b51f9ced3590d0a640134374772f7eb8e06e976f` 的源码研究，在 CodeScan-Artex 现有 Go 架构中独立实现首批机制，不引入 ADK 或复制完整工作流。

当前验证：7 个 Go 包编译通过，2 项导航测试和 7 项计分器测试通过；前端类型检查、33 页生产静态导出及 Linux 候选构建通过。已核对旧静态资源 166 项摘要一致、新页面静态引用 101 项无缺失。候选版本为 `codescan-mantis-219775b-20261110165435`，尚未部署。最终 PostgreSQL 并发预算、归档恢复及集成回归因 Docker 查询无响应待补验；重启 Docker 会影响其他项目，已单独请求确认。没有进行真实模型效果评测、浏览器交互或漏洞复现。

## 已落地的机制

1. **版本化批次**：每次 worker 启动形成宿主记录。绑定源码清单、当前威胁模型材料、意图与配置摘要，记录尝试次数、执行状态和写回计数。相同绑定续跑；变化时隔离旧对话及断点，旧证据不删除。结束时再次检查源码与配置。阶段运行结束不自动产生语义覆盖。
2. **跨重启累计预算**：可选的任务级请求数与 token 限制，所有经过任务 Provider 计量层的规划、审计、对话及压缩调用共用总账。并发请求先在 PostgreSQL 中原子预占；重启不退款。旧任务保持原策略，操作员在暂停且无在途调用时显式配置。当前 token 预占是估计，真实用量缺失则保守保留，实际计费不在此计算。
3. **导航工具**：`navigate_source` 只读、每次最多 32 文件、每文件 2MiB、每页最多 100 项。Go 原生 AST 提供函数声明/边界及语法上的调用位置；其他支持扩展名只返回文本候选，明确承认注释、字符串、漏报及未解析调用关系。当前不引入通用 tree-sitter，不执行目标或安装依赖。
4. **效果基线起点**：6 个刻意缩小的样例，三组正负对照：Python 文件路径、Go SQL、TS 跨文件租户授权。答案放在上传源码之外，评分与模型执行分开。工程回归不能代替检出率评测。
5. **可见与可恢复**：任务总览展示预算及分页批次，提供预算设置入口；归档恢复同步保存预算、预占记录和批次。预算耗尽使用独立终态，不再作为模型服务错误。

源码已有的漏洞契约、Source→Sink、反证、PoC 材料、独立复核、执行签名和报告版本门禁继续复用。本批没有增加自动运行目标、自动修复、生产验证或 CI 合并拦截。

## 官方来源与取舍

- [预算与批次](https://github.com/google/mantis/blob/b51f9ced3590d0a640134374772f7eb8e06e976f/reference/core/budget.py)：借鉴总量与单批边界；本项目增加持久化预算，避免重复启动时重新获得总额度。
- [结构索引](https://github.com/google/mantis/blob/b51f9ced3590d0a640134374772f7eb8e06e976f/reference/core/structural_index.py)：借鉴内容摘要、定位及能力缺口。本项目当前只为 Go 提供 AST，其他语言明确降级，不宣称已实现跨语言语义调用图。
- [补丁技能](https://github.com/google/mantis/blob/b51f9ced3590d0a640134374772f7eb8e06e976f/skills/mantis-patch/SKILL.md)：独立复现、阴性对照及再攻击值得后续采用；技能文字中的要求不能直接视为运行时硬约束。
- [分层评测](https://github.com/google/mantis/blob/b51f9ced3590d0a640134374772f7eb8e06e976f/reference/evals/README.md)：借鉴区分单阶段回归与端到端效果，公开练习项目不单独用于宣称真实挖洞能力。
- [GitHub Action 状态](https://github.com/google/mantis/blob/b51f9ced3590d0a640134374772f7eb8e06e976f/reference/docs/github-action.md)：官方当时仍说明未完成真实项目端到端验证，因此不直接作为本平台合并阻断能力。

上述是设计来源及边界说明，新增代码独立编写，未迁入 Mantis Python 模块或技能正文。

## 如何评测

只把 `fixtures/source/` 打包给审计任务，勿包含 `fixtures/answers.json`、评分器或观察模板。记录实际模型、配置指纹、请求用量和耗时；由独立复核者逐例判定，在模板中填写 `vulnerable`、`safe` 或 `unknown` 与复核依据。这里的 `safe` 只表示指定不变式被保护，不代表全项目安全。使用真实审计结果时将 `run_mode` 改为 `model_audit` 并填写 `model_id`、`config_fingerprint` 和 `reviewer`。

```powershell
python research/mantis-adoption-20261110/evaluate.py --source research/mantis-adoption-20261110/fixtures/source --answers research/mantis-adoption-20261110/fixtures/answers.json --observations observations.json --output effect-result.json
python -m unittest discover -s research/mantis-adoption-20261110 -p test_evaluate.py
```

结果包括精确率、召回率、负例误报率、未知比例及每条有效发现的输入输出 token/耗时。未审正例计入漏报，未审负例不计为正确排除；负例误报率只以已独立判定的负例为分母，没有判定则为 null。无阳性预测时精确率为 null，不写成 100%。重复样例、未知编号、缺少复核依据或源码变化时拒绝评分。真实模型效果仍依赖人工复核标签，评分器不验证独立身份、不自动判定漏洞，也不证明 PoC 或生产可达性。

这六例是公开回归起点，不是隐藏测试集。需要在同一模型与预算下比较前后效果，并另外保留未向审计者暴露答案、排除训练污染的项目样例；不能将本轮计分器自检表述为检出率提升。

## 后续优先级

1. 根据真实任务的导航开销与命中记录决定是否引入多语言解析器，继续暴露动态路由和反射缺口。
2. 为生产可达性增加构建、部署、路由与权限实证绑定；为复现增加漏洞版/修复版和独立执行者约束。
3. 加入同根因变体、良性对照、独立再攻击与风险分值的可复算条件。
4. 在旁路 CI 中先输出可追溯建议，再按真实项目效果决定门禁；快速知识查询通过不表示本次变更没有新漏洞。

具体验证、部署状态及限制以本目录的 `validation.json` 为准。
