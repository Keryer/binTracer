"""Batch ELF dataset evaluation runner with resumable JSONL and IR diagnostic dumps."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set

from bintracer.core.oracle import NullOracle, OracleResolver, SubprocessOracle
from bintracer.core.summaries import normalize_symbol_name
from bintracer.eval.dataset import EvalSample, group_samples_by_binary, load_dataset
from bintracer.eval.metrics import (
    EvaluationReport,
    SampleEvalResult,
    ScorerConfig,
    aggregate_results,
    score_function_traces,
)
from bintracer.runtime.client import BinTracerClient
from bintracer.runtime.gateway import BinTracerGateway, BinaryWorkerPool


_SAFE_FILE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_diag_filename(sample_id: str) -> str:
    stem = _SAFE_FILE_RE.sub("_", sample_id).strip("_") or "sample"
    if len(stem) > 80:
        stem = stem[:80]
    digest = hashlib.sha1(sample_id.encode("utf-8")).hexdigest()[:8]
    return f"{stem}_{digest}.diag.json"


@dataclass
class EvalRunnerConfig:
    """Configuration for `run_evaluation` and the `bintracer.eval.runner` CLI."""

    manifest: str
    out_dir: str
    dataset_root: Optional[str] = None
    idat_bin: Optional[str] = None
    gateway_url: Optional[str] = None
    workers: int = 1
    max_depth: int = 4
    max_sinks_per_func: int = 32
    max_traces_per_func: int = 32
    summaries_path: Optional[str] = None
    oracle_cmd: Optional[str] = None
    oracle_budget: int = 10
    dump_diagnostics: str = "failures"  # "failures" | "all" | "none"
    max_diag_boundary_funcs: int = 3
    resume: bool = False
    limit: Optional[int] = None
    filter_binary: Optional[str] = None
    filter_label: str = "all"  # "all" | "pos" | "neg"
    scorer: ScorerConfig = field(default_factory=ScorerConfig)


def _dump_func_safe(
    client: BinTracerClient,
    binary_id: str,
    func_spec: str,
) -> Optional[Dict[str, Any]]:
    try:
        if func_spec.lower().startswith("0x"):
            return client.dump_function_ir(func_ea=func_spec, binary_id=binary_id)
        return client.dump_function_ir(func=func_spec, binary_id=binary_id)
    except Exception as exc:
        return {"func": func_spec, "error": str(exc)}


def evaluate_sample_with_client(
    client: BinTracerClient,
    sample: EvalSample,
    binary_id: str,
    cfg: EvalRunnerConfig,
    diag_dir: Optional[Path] = None,
) -> SampleEvalResult:
    """Evaluate one labeled function against a live Gateway via `BinTracerClient`."""
    t0 = time.monotonic()
    sinks: List[Dict[str, Any]] = []
    traces_full: List[Dict[str, Any]] = []
    trace_markdowns: List[str] = []
    error_msg = ""

    func_arg = sample.func_query_arg()
    categories = [sample.category] if sample.category else None

    try:
        sink_resp = client.find_sinks(
            binary_id=binary_id,
            categories=categories,
            func=func_arg,
            max_findings=cfg.max_sinks_per_func,
        )
        sinks = list(sink_resp.get("findings") or [])

        if sample.sink:
            target_norm = normalize_symbol_name(sample.sink).lower()
            filtered = [
                f
                for f in sinks
                if normalize_symbol_name(str(f.get("canonical_name") or "")).lower() == target_norm
                or normalize_symbol_name(str(f.get("sink_name") or "")).lower() == target_norm
            ]
            if filtered:
                sinks = filtered

        queries: List[Dict[str, Any]] = []
        for finding in sinks:
            for q in finding.get("suggested_queries") or []:
                queries.append(dict(q))
                if len(queries) >= cfg.max_traces_per_func:
                    break
            if len(queries) >= cfg.max_traces_per_func:
                break

        use_oracle = bool(cfg.oracle_cmd)
        trace_errors: List[str] = []
        for q in queries:
            q.setdefault("max_depth", cfg.max_depth)
            q.setdefault("use_oracle", use_oracle)
            try:
                tresp = client.trace(
                    q,
                    binary_id=binary_id,
                    include_markdown=(cfg.dump_diagnostics != "none"),
                )
                tr_dict = tresp.get("trace")
                if isinstance(tr_dict, dict):
                    traces_full.append(tr_dict)
                    trace_markdowns.append(str(tresp.get("markdown") or ""))
            except Exception as exc:
                trace_errors.append(str(exc))

        if not traces_full and trace_errors:
            error_msg = "; ".join(trace_errors[:3])
    except Exception as exc:
        error_msg = str(exc)

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    result = score_function_traces(
        sample=sample,
        sinks=sinks,
        traces=traces_full,
        elapsed_ms=elapsed_ms,
        config=cfg.scorer,
        error=error_msg,
    )

    should_dump = diag_dir is not None and (
        cfg.dump_diagnostics == "all"
        or (
            cfg.dump_diagnostics == "failures"
            and result.outcome in ("FN", "FP", "ERROR")
        )
    )
    if should_dump and diag_dir is not None:
        diag_dir.mkdir(parents=True, exist_ok=True)
        dumps: Dict[str, Any] = {}
        if func_arg:
            d = _dump_func_safe(client, binary_id, func_arg)
            if d is not None:
                dumps[func_arg] = d
        extra_added = 0
        for bf in result.boundary_funcs:
            if extra_added >= cfg.max_diag_boundary_funcs:
                break
            if bf in dumps or bf == func_arg:
                continue
            d = _dump_func_safe(client, binary_id, bf)
            if d is not None:
                dumps[bf] = d
                extra_added += 1

        diag_path = diag_dir / _safe_diag_filename(sample.sample_id)
        diag_payload = {
            "sample": sample.to_dict(),
            "result": result.to_dict(),
            "sinks": sinks,
            "traces": [
                {
                    "graph": tr,
                    "markdown": trace_markdowns[i] if i < len(trace_markdowns) else "",
                }
                for i, tr in enumerate(traces_full)
            ],
            "function_dumps": dumps,
        }
        diag_path.write_text(
            json.dumps(diag_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        result.diagnostic_path = str(diag_path)

    return result


def _load_existing_results(results_path: Path) -> List[SampleEvalResult]:
    loaded: List[SampleEvalResult] = []
    if not results_path.exists():
        return loaded
    for line in results_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            loaded.append(SampleEvalResult.from_dict(json.loads(stripped)))
        except Exception:
            continue
    return loaded


def _filter_samples(
    samples: List[EvalSample], cfg: EvalRunnerConfig
) -> List[EvalSample]:
    filtered = list(samples)
    if cfg.filter_binary:
        needle = cfg.filter_binary.lower()
        filtered = [
            s
            for s in filtered
            if needle in s.binary_id.lower() or needle in s.binary_path.lower()
        ]
    if cfg.filter_label == "pos":
        filtered = [s for s in filtered if s.label]
    elif cfg.filter_label == "neg":
        filtered = [s for s in filtered if not s.label]
    if cfg.limit is not None and cfg.limit >= 0:
        filtered = filtered[: cfg.limit]
    return filtered


def run_evaluation(
    cfg: EvalRunnerConfig,
    client_override: Optional[BinTracerClient] = None,
    binary_id_override: Optional[str] = None,
) -> EvaluationReport:
    """Run batch evaluation over a labeled ELF manifest and write reports."""
    out_dir = Path(cfg.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    results_jsonl = out_dir / "results.jsonl"
    diag_dir = out_dir / "diagnostics" if cfg.dump_diagnostics != "none" else None

    all_samples = _filter_samples(
        load_dataset(cfg.manifest, dataset_root=cfg.dataset_root), cfg
    )

    completed_results: List[SampleEvalResult] = []
    done_ids: Set[str] = set()
    if cfg.resume and results_jsonl.exists():
        completed_results = _load_existing_results(results_jsonl)
        done_ids = {r.sample.sample_id for r in completed_results}
        pending_samples = [s for s in all_samples if s.sample_id not in done_ids]
    else:
        pending_samples = all_samples
        if results_jsonl.exists():
            results_jsonl.unlink()

    write_lock = threading.Lock()
    results_mode = "a" if (cfg.resume and results_jsonl.exists()) else "w"
    results_fh = results_jsonl.open(results_mode, encoding="utf-8")

    def _record(res: SampleEvalResult) -> None:
        with write_lock:
            completed_results.append(res)
            results_fh.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")
            results_fh.flush()

    def _run_group_with_client(
        client: BinTracerClient, bid: str, group: List[EvalSample]
    ) -> None:
        def _eval_one(s: EvalSample) -> SampleEvalResult:
            return evaluate_sample_with_client(
                client=client,
                sample=s,
                binary_id=bid,
                cfg=cfg,
                diag_dir=diag_dir,
            )

        if cfg.workers > 1 and len(group) > 1:
            with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
                for res in ex.map(_eval_one, group):
                    _record(res)
        else:
            for s in group:
                _record(_eval_one(s))

    try:
        if client_override is not None:
            for bid, _bpath, group in group_samples_by_binary(pending_samples):
                eff_bid = binary_id_override or bid
                _run_group_with_client(client_override, eff_bid, group)
        elif cfg.gateway_url:
            client = BinTracerClient(cfg.gateway_url)
            for bid, _bpath, group in group_samples_by_binary(pending_samples):
                eff_bid = binary_id_override or bid
                _run_group_with_client(client, eff_bid, group)
        else:
            oracle: OracleResolver = (
                SubprocessOracle(shlex.split(cfg.oracle_cmd))
                if cfg.oracle_cmd
                else NullOracle()
            )
            gw = BinTracerGateway(
                host="127.0.0.1",
                port=0,
                oracle=oracle,
                oracle_budget=cfg.oracle_budget,
            )
            host, port = gw.start(blocking=False)
            client = BinTracerClient(f"http://{host}:{port}")
            try:
                for bid, bpath, group in group_samples_by_binary(pending_samples):
                    try:
                        pool = BinaryWorkerPool(
                            binary_id=bid,
                            binary_path=bpath,
                            workers=cfg.workers,
                            idat_bin=cfg.idat_bin,
                            summaries_path=cfg.summaries_path,
                        )
                        gw.register_pool(pool)
                    except Exception as exc:
                        for s in group:
                            _record(
                                score_function_traces(
                                    sample=s,
                                    sinks=[],
                                    traces=[],
                                    error=f"Failed to launch idat_worker for {bpath}: {exc}",
                                )
                            )
                        continue
                    try:
                        _run_group_with_client(client, bid, group)
                    finally:
                        gw.unregister_pool(bid)
            finally:
                gw.shutdown()
    finally:
        results_fh.close()

    report = aggregate_results(completed_results)
    (out_dir / "report.json").write_text(report.to_json(indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(report.to_markdown(), encoding="utf-8")
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bintracer-eval",
        description="Run function-level ELF dataset evaluation and export IR failure diagnostics.",
    )
    parser.add_argument("--manifest", required=True, help="JSON/JSONL/CSV/TSV dataset manifest.")
    parser.add_argument("--dataset-root", default=None, help="Root directory for relative ELF paths.")
    parser.add_argument("--out-dir", required=True, help="Directory to write results/reports/diagnostics.")
    parser.add_argument("--idat", default=None, help="Path to idat (IDA 9.x) or idat64 (IDA 8.x).")
    parser.add_argument("--gateway-url", default=None, help="Reuse an already running BinTracerGateway URL.")
    parser.add_argument("--workers", type=int, default=1, help="Parallel idat_worker count per ELF.")
    parser.add_argument("--max-depth", type=int, default=4)
    parser.add_argument("--max-sinks-per-func", type=int, default=32)
    parser.add_argument("--max-traces-per-func", type=int, default=32)
    parser.add_argument("--summaries", default=None, help="Optional extra custom summaries JSON.")
    parser.add_argument("--oracle-cmd", default=None, help="Optional external Agent Oracle command.")
    parser.add_argument("--oracle-budget", type=int, default=10)
    parser.add_argument(
        "--dump-diagnostics",
        choices=("failures", "all", "none"),
        default="failures",
    )
    parser.add_argument("--max-diag-boundary-funcs", type=int, default=3)
    parser.add_argument("--resume", action="store_true", help="Skip samples already present in results.jsonl.")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--filter-binary", default=None)
    parser.add_argument("--filter-label", choices=("all", "pos", "neg"), default="all")
    parser.add_argument("--treat-entry-param-as-taint", action="store_true")
    parser.add_argument("--ignore-may-alias-only", action="store_true")
    parser.add_argument("--ignore-guarded-paths", action="store_true")
    args = parser.parse_args(argv)

    cfg = EvalRunnerConfig(
        manifest=args.manifest,
        out_dir=args.out_dir,
        dataset_root=args.dataset_root,
        idat_bin=args.idat,
        gateway_url=args.gateway_url,
        workers=args.workers,
        max_depth=args.max_depth,
        max_sinks_per_func=args.max_sinks_per_func,
        max_traces_per_func=args.max_traces_per_func,
        summaries_path=args.summaries,
        oracle_cmd=args.oracle_cmd,
        oracle_budget=args.oracle_budget,
        dump_diagnostics=args.dump_diagnostics,
        max_diag_boundary_funcs=args.max_diag_boundary_funcs,
        resume=args.resume,
        limit=args.limit,
        filter_binary=args.filter_binary,
        filter_label=args.filter_label,
        scorer=ScorerConfig(
            treat_entry_param_as_taint=args.treat_entry_param_as_taint,
            ignore_may_alias_only=args.ignore_may_alias_only,
            ignore_guarded_paths=args.ignore_guarded_paths,
        ),
    )

    report = run_evaluation(cfg)
    print(report.to_markdown())
    return 0


if __name__ == "__main__":
    sys.exit(main())
