"""离线审计效果计分器；读取独立复核标签，不调用模型、不运行被测代码。"""
import argparse
import hashlib
import json
from pathlib import Path


def source_digest(root):
    root = Path(root)
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise ValueError("评测源码不得包含符号链接")
        if p.is_file():
            files[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    if not files:
        raise ValueError("评测源码为空或不存在")
    payload = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(payload).hexdigest()


def nonnegative(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(name + "必须为非负整数")
    return value


def score(answers, observations, actual_hash):
    if observations.get("source_sha256") != actual_hash:
        raise ValueError("评测源码摘要不匹配，不能沿用旧结果")
    if answers.get("source_sha256") != actual_hash:
        raise ValueError("独立答案未绑定当前源码")
    mode = observations.get("run_mode")
    if mode not in ("model_audit", "scoring_contract_test"):
        raise ValueError("必须区分真实模型审计与计分器自检")
    if mode == "model_audit" and not all(observations.get(k) for k in ("model_id", "config_fingerprint", "reviewer")):
        raise ValueError("真实模型评测需要模型、配置指纹和独立复核者")
    labels = answers["cases"]
    if not labels or any(not isinstance(c["id"], str) or not c["id"].strip() for c in labels) or len({c["id"] for c in labels}) != len(labels):
        raise ValueError("答案编号必须非空且唯一")
    truth = {c["id"]: c["vulnerable"] for c in labels}
    if any(type(v) is not bool for v in truth.values()):
        raise ValueError("答案vulnerable必须为布尔值")
    reviewed = {}
    for item in observations["cases"]:
        key, verdict = item["id"], item["verdict"]
        if key not in truth or key in reviewed or verdict not in ("vulnerable", "safe", "unknown"):
            raise ValueError("未知/重复样例编号或无效结论")
        # Verdicts are reviewer labels, never raw model self-reported confidence.
        if verdict != "unknown" and not item.get("review_evidence"):
            raise ValueError("已判定样例必须保留独立复核依据")
        reviewed[key] = item
    tp = fp = tn = fn = unknown = 0
    for key, vulnerable in truth.items():
        verdict = reviewed.get(key, {}).get("verdict", "unknown")
        if verdict == "unknown":
            unknown += 1
            if vulnerable:
                fn += 1
        elif verdict == "vulnerable":
            if vulnerable:
                tp += 1
            else:
                fp += 1
        elif vulnerable:
            fn += 1
        else:
            tn += 1
    usage = observations.get("usage", {})
    tokens = sum(nonnegative(usage.get(k, 0), k) for k in ("input_tokens", "output_tokens"))
    elapsed = nonnegative(usage.get("elapsed_ms", 0), "elapsed_ms")
    return {
        "schema_version": "audit-effect-eval/v1", "run_mode": mode, "source_sha256": actual_hash,
        "model_effectiveness_measured": mode == "model_audit", "cases": len(truth), "unknown_or_unattempted": unknown,
        "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / sum(truth.values()) if any(truth.values()) else None,
        "negative_false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "negative_rate_denominator": "independently_adjudicated_negatives_only",
        "adjudicated_fraction": (len(truth) - unknown) / len(truth),
        "input_plus_output_tokens": tokens, "elapsed_ms": elapsed,
        "tokens_per_true_positive": tokens / tp if tp else None,
        "elapsed_ms_per_true_positive": elapsed / tp if tp else None,
        "limitations": ["评分依赖独立复核标签，程序不判断漏洞是否成立", "未知/未审正样例计漏报；未知负样例不算正确排除", "公开样例只用于回归，能力提升须使用未向审计者暴露答案的保留集和同配置对照", "本评分不证明PoC已执行或生产入口可达"],
    }


def read_json(path):
    data = Path(path).read_bytes()
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("评测文件超过8MiB")
    return json.loads(data, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("不允许非有限数值")))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", required=True)
    p.add_argument("--answers", required=True)
    p.add_argument("--observations", required=True)
    p.add_argument("--output", required=True)
    args = p.parse_args()
    result = score(read_json(args.answers), read_json(args.observations), source_digest(args.source))
    Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
