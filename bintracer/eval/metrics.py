"""Function-level scoring, failure attribution, and Markdown/JSON reporting."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, List, Optional, Set, Tuple

from bintracer.eval.dataset import EvalSample


class FailureBucket(str, Enum):
    """Primary attribution category for FN, FP, or ERROR samples."""

    NONE = "none"
    FUNC_NOT_FOUND = "func_not_found"
    NO_SINK_FOUND = "no_sink_found"
    BROKEN_BY_OPAQUE_CALL = "broken_by_opaque_call"
    BROKEN_BY_UNRESOLVED_ICALL = "broken_by_unresolved_icall"
    BROKEN_BY_NO_WRITER = "broken_by_no_writer"
    BROKEN_BY_MAX_DEPTH = "broken_by_max_depth"
    ONLY_PARAM_NO_CALLER = "only_param_no_caller"
    ONLY_CONSTANT = "only_constant"
    DECOMPILE_OR_TRACE_ERROR = "decompile_or_trace_error"
    GUARDED_PATH = "guarded_path"
    MAY_ALIAS_ONLY = "may_alias_only"
    UNEXPECTED_TAINT_PATH = "unexpected_taint_path"


@dataclass
class ScorerConfig:
    """Policy controlling how trace graphs map to function-level predictions."""

    treat_entry_param_as_taint: bool = False
    ignore_may_alias_only: bool = False
    ignore_guarded_paths: bool = False


@dataclass
class SampleEvalResult:
    """Evaluation outcome and attribution details for a single labeled function."""

    sample: EvalSample
    predicted: bool
    outcome: str  # "TP" | "FP" | "TN" | "FN" | "ERROR"
    failure_bucket: FailureBucket
    sinks_found: int = 0
    traces_run: int = 0
    taint_hits: int = 0
    guarded_taint_hits: int = 0
    may_alias_taint_hits: int = 0
    param_only_hits: int = 0
    leaf_reason_counts: Dict[str, int] = field(default_factory=dict)
    opaque_callees: List[str] = field(default_factory=list)
    boundary_funcs: List[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    error: str = ""
    diagnostic_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample": self.sample.to_dict(),
            "predicted": self.predicted,
            "outcome": self.outcome,
            "failure_bucket": self.failure_bucket.value,
            "sinks_found": self.sinks_found,
            "traces_run": self.traces_run,
            "taint_hits": self.taint_hits,
            "guarded_taint_hits": self.guarded_taint_hits,
            "may_alias_taint_hits": self.may_alias_taint_hits,
            "param_only_hits": self.param_only_hits,
            "leaf_reason_counts": dict(self.leaf_reason_counts),
            "opaque_callees": list(self.opaque_callees),
            "boundary_funcs": list(self.boundary_funcs),
            "elapsed_ms": round(float(self.elapsed_ms), 2),
            "error": self.error,
            "diagnostic_path": self.diagnostic_path,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SampleEvalResult":
        sraw = data["sample"]
        sample = EvalSample(
            sample_id=str(sraw["sample_id"]),
            binary_path=str(sraw["binary_path"]),
            binary_id=str(sraw["binary_id"]),
            func=sraw.get("func"),
            func_ea=sraw.get("func_ea"),
            label=bool(sraw.get("label", False)),
            cwe=str(sraw.get("cwe", "")),
            category=sraw.get("category"),
            sink=sraw.get("sink"),
            expected_source=sraw.get("expected_source"),
            arch=str(sraw.get("arch", "")),
            metadata=dict(sraw.get("metadata") or {}),
        )
        return cls(
            sample=sample,
            predicted=bool(data.get("predicted", False)),
            outcome=str(data.get("outcome", "ERROR")),
            failure_bucket=FailureBucket(
                str(data.get("failure_bucket", FailureBucket.NONE.value))
            ),
            sinks_found=int(data.get("sinks_found", 0)),
            traces_run=int(data.get("traces_run", 0)),
            taint_hits=int(data.get("taint_hits", 0)),
            guarded_taint_hits=int(data.get("guarded_taint_hits", 0)),
            may_alias_taint_hits=int(data.get("may_alias_taint_hits", 0)),
            param_only_hits=int(data.get("param_only_hits", 0)),
            leaf_reason_counts=dict(data.get("leaf_reason_counts") or {}),
            opaque_callees=list(data.get("opaque_callees") or []),
            boundary_funcs=list(data.get("boundary_funcs") or []),
            elapsed_ms=float(data.get("elapsed_ms", 0.0)),
            error=str(data.get("error", "")),
            diagnostic_path=data.get("diagnostic_path"),
        )


def _analyze_trace_paths(
    trace: Dict[str, Any],
) -> Tuple[List[Tuple[bool, bool]], List[str], List[str], Counter]:
    """Inspect one `TraceGraph` dict.

    Returns `(taint_path_flags, opaque_callees, boundary_funcs, leaf_counts)`
    where each item in `taint_path_flags` is `(has_guard, used_may_alias)`.
    """
    nodes_raw = trace.get("nodes") or []
    edges_raw = trace.get("edges") or []
    node_map: Dict[str, Dict[str, Any]] = {
        str(n["node_id"]): n for n in nodes_raw if "node_id" in n
    }
    leaf_ids: List[str] = list(trace.get("leaves") or [])
    if not leaf_ids:
        leaf_ids = [
            nid
            for nid, n in node_map.items()
            if n.get("termination_reason") is not None
        ]

    leaf_counts: Counter = Counter()
    opaque_callees: List[str] = []
    boundary_funcs: List[str] = []
    taint_leaf_ids: Set[str] = set()

    for lid in leaf_ids:
        node = node_map.get(lid)
        if node is None:
            continue
        reason = node.get("termination_reason")
        if reason:
            leaf_counts[str(reason)] += 1
        if reason == "taint_source":
            taint_leaf_ids.add(lid)
        elif reason in (
            "opaque_call",
            "unresolved_indirect_call",
            "no_writer_found",
            "max_depth",
            "call_boundary",
        ):
            fname = str(node.get("func_name") or node.get("func_ea") or "")
            if fname and fname not in boundary_funcs:
                boundary_funcs.append(fname)
            if reason == "opaque_call":
                callee = str((node.get("metadata") or {}).get("callee") or "")
                if callee and callee not in opaque_callees:
                    opaque_callees.append(callee)

    if not taint_leaf_ids:
        return ([], opaque_callees, boundary_funcs, leaf_counts)

    incoming: Dict[str, List[Dict[str, Any]]] = {}
    for edge in edges_raw:
        dst = str(edge.get("dst_id") or "")
        if dst:
            incoming.setdefault(dst, []).append(edge)

    root_id = str(trace.get("root_id") or "")
    taint_path_flags: List[Tuple[bool, bool]] = []

    if root_id and root_id in node_map:
        # Walk backwards from root tracking `(node_id, has_guard, used_may_alias)`.
        stack: List[Tuple[str, bool, bool]] = [(root_id, False, False)]
        visited: Set[Tuple[str, bool, bool]] = set()
        found_for_leaf: Dict[str, Set[Tuple[bool, bool]]] = {}
        while stack:
            cur_id, has_guard, used_may = stack.pop()
            state = (cur_id, has_guard, used_may)
            if state in visited:
                continue
            visited.add(state)
            if cur_id in taint_leaf_ids:
                found_for_leaf.setdefault(cur_id, set()).add((has_guard, used_may))
            for edge in incoming.get(cur_id, []):
                src_id = str(edge.get("src_id") or "")
                if not src_id:
                    continue
                edge_guard = bool(edge.get("guards"))
                edge_may = str(edge.get("provenance") or "") == "static_may_alias"
                stack.append((src_id, has_guard or edge_guard, used_may or edge_may))

        for lid in sorted(taint_leaf_ids):
            flags = found_for_leaf.get(lid)
            if not flags:
                taint_path_flags.append((False, False))
            else:
                # Pick the strongest path to this leaf: unguarded & non-may-alias first.
                best = min(flags, key=lambda pair: (pair[0], pair[1]))
                taint_path_flags.append(best)
    else:
        for _lid in sorted(taint_leaf_ids):
            taint_path_flags.append((False, False))

    return (taint_path_flags, opaque_callees, boundary_funcs, leaf_counts)


def score_function_traces(
    sample: EvalSample,
    sinks: List[Dict[str, Any]],
    traces: List[Dict[str, Any]],
    elapsed_ms: float = 0.0,
    config: Optional[ScorerConfig] = None,
    error: str = "",
) -> SampleEvalResult:
    """Classify a labeled function as TP/FP/TN/FN/ERROR with failure attribution."""
    cfg = config or ScorerConfig()
    if error:
        low = error.lower()
        bucket = (
            FailureBucket.FUNC_NOT_FOUND
            if ("could not resolve function" in low or "not found" in low)
            else FailureBucket.DECOMPILE_OR_TRACE_ERROR
        )
        return SampleEvalResult(
            sample=sample,
            predicted=False,
            outcome="ERROR",
            failure_bucket=bucket,
            sinks_found=len(sinks),
            traces_run=len(traces),
            elapsed_ms=elapsed_ms,
            error=error,
        )

    leaf_totals: Counter = Counter()
    opaque_all: List[str] = []
    boundary_all: List[str] = []
    taint_hits = 0
    guarded_taint_hits = 0
    may_alias_taint_hits = 0
    strong_taint_hits = 0
    effective_taint_hits = 0

    for trace in traces:
        flags, opq, bfuncs, lcounts = _analyze_trace_paths(trace)
        leaf_totals.update(lcounts)
        for c in opq:
            if c not in opaque_all:
                opaque_all.append(c)
        for bf in bfuncs:
            if bf not in boundary_all:
                boundary_all.append(bf)
        for has_guard, used_may in flags:
            taint_hits += 1
            if has_guard:
                guarded_taint_hits += 1
            if used_may:
                may_alias_taint_hits += 1
            if not has_guard and not used_may:
                strong_taint_hits += 1
            if cfg.ignore_guarded_paths and has_guard:
                continue
            if cfg.ignore_may_alias_only and used_may:
                continue
            effective_taint_hits += 1

    param_only_hits = int(leaf_totals.get("param", 0))
    predicted = effective_taint_hits > 0 or (
        cfg.treat_entry_param_as_taint and param_only_hits > 0
    )

    if sample.label and predicted:
        outcome = "TP"
        bucket = FailureBucket.NONE
    elif not sample.label and not predicted:
        outcome = "TN"
        bucket = FailureBucket.NONE
    elif sample.label and not predicted:
        outcome = "FN"
        if len(sinks) == 0:
            bucket = FailureBucket.NO_SINK_FOUND
        elif leaf_totals.get("opaque_call", 0) > 0:
            bucket = FailureBucket.BROKEN_BY_OPAQUE_CALL
        elif leaf_totals.get("unresolved_indirect_call", 0) > 0:
            bucket = FailureBucket.BROKEN_BY_UNRESOLVED_ICALL
        elif leaf_totals.get("no_writer_found", 0) > 0:
            bucket = FailureBucket.BROKEN_BY_NO_WRITER
        elif leaf_totals.get("max_depth", 0) > 0:
            bucket = FailureBucket.BROKEN_BY_MAX_DEPTH
        elif param_only_hits > 0:
            bucket = FailureBucket.ONLY_PARAM_NO_CALLER
        elif leaf_totals.get("constant", 0) > 0:
            bucket = FailureBucket.ONLY_CONSTANT
        elif traces:
            bucket = FailureBucket.DECOMPILE_OR_TRACE_ERROR
        else:
            bucket = FailureBucket.NO_SINK_FOUND
    else:
        outcome = "FP"
        if strong_taint_hits > 0:
            bucket = FailureBucket.UNEXPECTED_TAINT_PATH
        elif guarded_taint_hits > 0 and guarded_taint_hits == taint_hits:
            bucket = FailureBucket.GUARDED_PATH
        elif may_alias_taint_hits > 0 and may_alias_taint_hits == taint_hits:
            bucket = FailureBucket.MAY_ALIAS_ONLY
        elif guarded_taint_hits > 0:
            bucket = FailureBucket.GUARDED_PATH
        elif may_alias_taint_hits > 0:
            bucket = FailureBucket.MAY_ALIAS_ONLY
        else:
            bucket = FailureBucket.UNEXPECTED_TAINT_PATH

    return SampleEvalResult(
        sample=sample,
        predicted=predicted,
        outcome=outcome,
        failure_bucket=bucket,
        sinks_found=len(sinks),
        traces_run=len(traces),
        taint_hits=taint_hits,
        guarded_taint_hits=guarded_taint_hits,
        may_alias_taint_hits=may_alias_taint_hits,
        param_only_hits=param_only_hits,
        leaf_reason_counts=dict(leaf_totals),
        opaque_callees=opaque_all,
        boundary_funcs=boundary_all,
        elapsed_ms=elapsed_ms,
    )


def _ratio(num: int, den: int) -> float:
    return (num / den) if den > 0 else 0.0


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * p
    lo = int(idx)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


@dataclass
class EvaluationReport:
    """Aggregated dataset evaluation summary and attribution statistics."""

    total: int
    tp: int
    fp: int
    tn: int
    fn: int
    errors: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    fn_buckets: Dict[str, int]
    fp_buckets: Dict[str, int]
    error_buckets: Dict[str, int]
    leaf_reason_totals: Dict[str, int]
    top_opaque_callees: List[Tuple[str, int]]
    by_cwe: Dict[str, Dict[str, Any]]
    by_category: Dict[str, Dict[str, Any]]
    latency_ms: Dict[str, float]
    diagnostic_files: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total": self.total,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "errors": self.errors,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "fn_buckets": dict(self.fn_buckets),
            "fp_buckets": dict(self.fp_buckets),
            "error_buckets": dict(self.error_buckets),
            "leaf_reason_totals": dict(self.leaf_reason_totals),
            "top_opaque_callees": [
                {"callee": name, "count": cnt}
                for name, cnt in self.top_opaque_callees
            ],
            "by_cwe": dict(self.by_cwe),
            "by_category": dict(self.by_category),
            "latency_ms": {k: round(v, 2) for k, v in self.latency_ms.items()},
            "diagnostic_files": list(self.diagnostic_files),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        lines: List[str] = [
            "# binTracer 数据集评测报告",
            "",
            "## 总体指标",
            "",
            "| 指标 | 数值 |",
            "| :--- | :--- |",
            f"| 样本总数 | {self.total} |",
            f"| TP / FP / TN / FN / ERROR | {self.tp} / {self.fp} / {self.tn} / {self.fn} / {self.errors} |",
            f"| Precision | {self.precision:.4f} |",
            f"| Recall | {self.recall:.4f} |",
            f"| F1 | {self.f1:.4f} |",
            f"| Accuracy | {self.accuracy:.4f} |",
            f"| 耗时 (avg / p50 / p95 ms) | {self.latency_ms.get('avg', 0):.1f} / {self.latency_ms.get('p50', 0):.1f} / {self.latency_ms.get('p95', 0):.1f} |",
        ]

        def _table(title: str, data: Dict[str, int], col1: str = "原因") -> None:
            if not data:
                return
            lines.extend(["", f"## {title}", "", f"| {col1} | 数量 |", "| :--- | :--- |"])
            for k, v in sorted(data.items(), key=lambda x: (-x[1], x[0])):
                lines.append(f"| `{k}` | {v} |")

        _table("FN 漏报归因分布", self.fn_buckets)
        _table("FP 误报归因分布", self.fp_buckets)
        _table("ERROR 异常归因分布", self.error_buckets)
        _table("叶子节点终止原因统计", self.leaf_reason_totals, col1="TerminationReason")

        if self.top_opaque_callees:
            lines.extend(
                ["", "## 高频未知外部函数 (Top Opaque Callees)", "", "| 函数名 | 频次 |", "| :--- | :--- |"]
            )
            for name, cnt in self.top_opaque_callees:
                lines.append(f"| `{name}` | {cnt} |")

        if self.by_cwe:
            lines.extend(
                ["", "## 按 CWE 分组", "", "| CWE | TP | FP | TN | FN | ERROR | Recall |", "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"]
            )
            for cwe, m in sorted(self.by_cwe.items()):
                lines.append(
                    f"| `{cwe}` | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | {m['errors']} | {m['recall']:.3f} |"
                )

        if self.by_category:
            lines.extend(
                ["", "## 按 Category 分组", "", "| Category | TP | FP | TN | FN | ERROR | Recall |", "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"]
            )
            for cat, m in sorted(self.by_category.items()):
                lines.append(
                    f"| `{cat}` | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | {m['errors']} | {m['recall']:.3f} |"
                )

        if self.diagnostic_files:
            lines.extend(["", f"## 失败诊断包 ({len(self.diagnostic_files)} 个)", ""])
            for p in self.diagnostic_files[:50]:
                lines.append(f"- `{p}`")
            if len(self.diagnostic_files) > 50:
                lines.append(f"- _... 其余 {len(self.diagnostic_files) - 50} 个已省略_")

        return "\n".join(lines) + "\n"


def _group_metrics(
    results: List[SampleEvalResult], key_fn
) -> Dict[str, Dict[str, Any]]:
    grouped: Dict[str, Counter] = {}
    for r in results:
        key = str(key_fn(r) or "")
        if not key:
            continue
        grouped.setdefault(key, Counter())[r.outcome] += 1
    out: Dict[str, Dict[str, Any]] = {}
    for key, cnt in grouped.items():
        tp, fp, tn, fn, err = (
            cnt["TP"],
            cnt["FP"],
            cnt["TN"],
            cnt["FN"],
            cnt["ERROR"],
        )
        out[key] = {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "errors": err,
            "recall": round(_ratio(tp, tp + fn), 4),
            "precision": round(_ratio(tp, tp + fp), 4),
        }
    return out


def aggregate_results(results: List[SampleEvalResult]) -> EvaluationReport:
    """Aggregate per-sample results into confusion matrix and diagnostic report."""
    outcomes = Counter(r.outcome for r in results)
    tp = outcomes["TP"]
    fp = outcomes["FP"]
    tn = outcomes["TN"]
    fn = outcomes["FN"]
    errors = outcomes["ERROR"]

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = _ratio(tp + tn, tp + fp + tn + fn)

    fn_buckets = dict(Counter(r.failure_bucket.value for r in results if r.outcome == "FN"))
    fp_buckets = dict(Counter(r.failure_bucket.value for r in results if r.outcome == "FP"))
    error_buckets = dict(Counter(r.failure_bucket.value for r in results if r.outcome == "ERROR"))

    leaf_totals: Counter = Counter()
    opaque_counter: Counter = Counter()
    diag_files: List[str] = []
    latencies: List[float] = []

    for r in results:
        leaf_totals.update(r.leaf_reason_counts)
        for callee in r.opaque_callees:
            opaque_counter[callee] += 1
        if r.diagnostic_path:
            diag_files.append(r.diagnostic_path)
        latencies.append(float(r.elapsed_ms))

    latencies.sort()
    avg_ms = (sum(latencies) / len(latencies)) if latencies else 0.0
    latency_ms = {
        "avg": avg_ms,
        "p50": _percentile(latencies, 0.50),
        "p95": _percentile(latencies, 0.95),
    }

    return EvaluationReport(
        total=len(results),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        errors=errors,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=accuracy,
        fn_buckets=fn_buckets,
        fp_buckets=fp_buckets,
        error_buckets=error_buckets,
        leaf_reason_totals=dict(leaf_totals),
        top_opaque_callees=opaque_counter.most_common(20),
        by_cwe=_group_metrics(results, lambda r: r.sample.cwe),
        by_category=_group_metrics(results, lambda r: r.sample.category),
        latency_ms=latency_ms,
        diagnostic_files=diag_files,
    )
