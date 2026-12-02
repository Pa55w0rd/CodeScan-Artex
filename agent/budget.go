package agent

// ReplyBudget bounds each generation so long-running work advances through
// persisted batches instead of one monopolizing reply. Smaller profile limits
// are honored; zero selects the role default rather than the SDK's 32768.
func ReplyBudget(role string, configured, window int) int {
	cap := 8192
	if role == "goals" {
		cap = 4096
	}
	if configured > 0 && configured < cap {
		cap = configured
	}
	if window > 0 && window/4 < cap {
		cap = max(1, window/4)
	}
	return cap
}

const longRunGuidance = "\n\n**长程与上下文预算**：每个意图只推进一个可验收的小批次，例如一条入口调用链或一组相关文件；全仓覆盖拆给多个意图，不把整个账本作为一轮 worker 的目标。先持久化证据、版本和下一步，再继续。大模型/清单使用 get_audit_context/get_audit_coverage 的分页，明确读取范围；摘要不是完整模型，不能以摘要覆盖完整文件。用 Write/Edit 分段维护任务目录内的模型或覆盖账本，以路径和当前 revision 提交。覆盖账本由规划者读取各 worker 的增量、合并并用 save_audit_coverage 提交；没有此工具的 worker 只用 record_fact 交接草稿路径、源码摘要、已检查范围和剩余项，不能拿 save_finding_audit 代替。回复只汇报本批结论、证据 ID/路径、阻塞和下一步，不重复展开整仓材料。工具返回 partial=true 时继续读取 next_offset，不能把当前页当作全量覆盖。同一工具报错须先核对契约、编号与权限；相同参数及错误累计 3 次会触发宿主停止本轮，不能原样重派。预算耗尽的 exhausted 不是完成，下一轮须先读 get_worker_output 的持久化断点，修正阻塞或缩小批次。"
