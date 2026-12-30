"""Unit tests for the function-level ELF dataset evaluation and diagnostic framework."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any, Dict, List

import pytest

from bintracer.eval.dataset import (
    EvalSample,
    group_samples_by_binary,
    load_dataset,
    parse_bool_label,
)
from bintracer.eval.metrics import (
    FailureBucket,
    ScorerConfig,
    aggregate_results,
    score_function_traces,
)
from bintracer.eval.runner import EvalRunnerConfig, run_evaluation
from bintracer.runtime.client import BinTracerClient
from bintracer.runtime.gateway import BinTracerGateway, BinaryWorkerPool
from bintracer.runtime.rpc import NdjsonRpcServer, RpcError


def test_parse_bool_label_variants() -> None:
    assert parse_bool_label(True) is True
    assert parse_bool_label(False) is False
    assert parse_bool_label(1) is True
    assert parse_bool_label(0) is False
    assert parse_bool_label("vulnerable") is True
    assert parse_bool_label("benign") is False
    assert parse_bool_label("TP") is True
    assert parse_bool_label("safe") is False
    with pytest.raises(ValueError):
        parse_bool_label("maybe")


def test_load_dataset_json_jsonl_csv_and_aliases(tmp_path: Path) -> None:
    bin_root = tmp_path / "elves"
    bin_root.mkdir()
    elf_a = bin_root / "httpd"
    elf_a.write_bytes(b"ELF")

    # JSON list format with stripped hex address in `func`
    json_path = tmp_path / "ds.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "elf": "httpd",
                    "func": "0x401234",
                    "is_vuln": "vuln",
                    "cwe": "CWE-78",
                    "sink_category": "command_injection",
                },
                {
                    "binary": str(elf_a),
                    "symbol": "clean_fn",
                    "label": 0,
                    "cwe": "CWE-120",
                },
            ]
        ),
        encoding="utf-8",
    )
    js_samples = load_dataset(str(json_path), dataset_root=str(bin_root))
    assert len(js_samples) == 2
    assert js_samples[0].func is None
    assert js_samples[0].func_ea == "0x401234"
    assert js_samples[0].label is True
    assert js_samples[0].category == "command_injection"
    assert js_samples[1].func == "clean_fn"
    assert js_samples[1].label is False
    assert len(group_samples_by_binary(js_samples)) == 1

    # JSONL format
    jsonl_path = tmp_path / "ds.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps({"file": "httpd", "function": "f1", "y": 1}),
                json.dumps({"file": "httpd", "addr": "0x402000", "vulnerable": False}),
            ]
        ),
        encoding="utf-8",
    )
    jl_samples = load_dataset(str(jsonl_path), dataset_root=str(bin_root))
    assert [s.label for s in jl_samples] == [True, False]
    assert jl_samples[1].func_ea == "0x402000"

    # CSV format
    csv_path = tmp_path / "ds.csv"
    csv_path.write_text(
        "binary_path,func_name,label,cwe\nhttpd,parse_req,true,CWE-78\nhttpd,helper,safe,CWE-120\n",
        encoding="utf-8",
    )
    csv_samples = load_dataset(str(csv_path), dataset_root=str(bin_root))
    assert len(csv_samples) == 2
    assert csv_samples[0].func == "parse_req"
    assert csv_samples[0].label is True
    assert csv_samples[1].label is False


def test_load_blade_function_index_csv_with_bom(tmp_path: Path) -> None:
    ds_root = tmp_path / "dataset"
    elf_path = ds_root / "data" / "open_source" / "curl" / "curl-7_50_3_vs_curl-7_51_0" / "old" / "stripped_O1" / "curl"
    elf_path.parent.mkdir(parents=True)
    elf_path.write_bytes(b"ELF")

    csv_path = tmp_path / "function_index_O1.csv"
    header = "project,version_pair,binary,optimization_level,binary_path_old,function_name,function_name_old,address_old,source_location_old,label_status,cve_ids,cwe\n"
    rows = [
        'curl,curl-7_50_3_vs_curl-7_51_0,curl,O1,old/stripped_O1/curl,parse_args,parse_args,0x1188a,src/a.c:1,unknown,[],[]\n',
        'curl,curl-7_50_3_vs_curl-7_51_0,curl,O1,old/stripped_O1/curl,operate_do,operate_do,0x139F2,src/b.c:2,positive,[],"[{""id"":""CWE-120"",""name"":""Buffer Overflow""}]"\n',
        'curl,curl-7_50_3_vs_curl-7_51_0,curl,O1,old/stripped_O1/curl,hard_fn,hard_fn,0x14000,src/c.c:3,hardening,[],[]\n',
        'curl,curl-7_50_3_vs_curl-7_51_0,curl,O1,old/stripped_O1/curl,clean_fn,clean_fn,0x15000,src/d.c:4,negative,[],[]\n',
    ]
    csv_path.write_text("\ufeff" + header + "".join(rows), encoding="utf-8")

    samples = load_dataset(str(csv_path), dataset_root=str(ds_root))
    assert len(samples) == 2
    assert samples[0].label is True
    assert samples[0].func is None
    assert samples[0].func_ea == "0x139f2"
    assert samples[0].func_query_arg() == "0x139f2"
    assert samples[0].func_display() == "operate_do@0x139f2"
    assert samples[0].cwe == "CWE-120"
    assert Path(samples[0].binary_path) == elf_path.resolve()
    assert samples[1].label is False
    assert samples[1].func_ea == "0x15000"


def _mk_sample(sid: str, label: bool, func: str = "target_fn", cwe: str = "CWE-78") -> EvalSample:
    return EvalSample(
        sample_id=sid,
        binary_path="/tmp/fake.elf",
        binary_id="fake_elf",
        func=func,
        label=label,
        cwe=cwe,
        category="command_injection",
    )


def _mk_trace(
    leaf_kind: str,
    leaf_reason: str,
    guards: List[Dict[str, Any]] | None = None,
    provenance: str = "static_exact",
    func_name: str = "boundary_fn",
    callee: str = "",
) -> Dict[str, Any]:
    meta = {"callee": callee} if callee else {}
    return {
        "root_id": "n1",
        "leaves": ["n2"],
        "nodes": [
            {"node_id": "n1", "kind": "anchor", "func_name": "target_fn", "termination_reason": None},
            {
                "node_id": "n2",
                "kind": leaf_kind,
                "func_name": func_name,
                "termination_reason": leaf_reason,
                "metadata": meta,
            },
        ],
        "edges": [
            {
                "src_id": "n2",
                "dst_id": "n1",
                "relation": "data_dep",
                "provenance": provenance,
                "guards": guards or [],
            }
        ],
    }


def test_score_function_traces_buckets_and_ablation() -> None:
    sinks = [{"canonical_name": "system", "suggested_queries": [{}]}]

    # TP
    r_tp = score_function_traces(_mk_sample("tp", True), sinks, [_mk_trace("taint_source", "taint_source")])
    assert r_tp.outcome == "TP"
    assert r_tp.failure_bucket == FailureBucket.NONE

    # TN
    r_tn = score_function_traces(_mk_sample("tn", False), sinks, [_mk_trace("constant", "constant")])
    assert r_tn.outcome == "TN"

    # FN: no sink found
    r_nosink = score_function_traces(_mk_sample("fn_ns", True), [], [])
    assert r_nosink.outcome == "FN"
    assert r_nosink.failure_bucket == FailureBucket.NO_SINK_FOUND

    # FN: opaque call
    r_opq = score_function_traces(
        _mk_sample("fn_opq", True),
        sinks,
        [_mk_trace("opaque_call", "opaque_call", func_name="sub_402000", callee="nvram_get")],
    )
    assert r_opq.outcome == "FN"
    assert r_opq.failure_bucket == FailureBucket.BROKEN_BY_OPAQUE_CALL
    assert r_opq.opaque_callees == ["nvram_get"]
    assert "sub_402000" in r_opq.boundary_funcs

    # FN: no writer found
    r_nw = score_function_traces(
        _mk_sample("fn_nw", True), sinks, [_mk_trace("no_writer_found", "no_writer_found")]
    )
    assert r_nw.failure_bucket == FailureBucket.BROKEN_BY_NO_WRITER

    # FN: param only (strict default) vs treat_entry_param_as_taint
    r_param = score_function_traces(
        _mk_sample("fn_p", True), sinks, [_mk_trace("param", "param")]
    )
    assert r_param.outcome == "FN"
    assert r_param.failure_bucket == FailureBucket.ONLY_PARAM_NO_CALLER
    r_param_loose = score_function_traces(
        _mk_sample("fn_p2", True),
        sinks,
        [_mk_trace("param", "param")],
        config=ScorerConfig(treat_entry_param_as_taint=True),
    )
    assert r_param_loose.outcome == "TP"

    # FP: guarded path & ablation
    guard = [{"pseudocode": "if (len > 16) return;"}]
    r_fp_g = score_function_traces(
        _mk_sample("fp_g", False),
        sinks,
        [_mk_trace("taint_source", "taint_source", guards=guard)],
    )
    assert r_fp_g.outcome == "FP"
    assert r_fp_g.failure_bucket == FailureBucket.GUARDED_PATH
    r_tn_g = score_function_traces(
        _mk_sample("fp_g2", False),
        sinks,
        [_mk_trace("taint_source", "taint_source", guards=guard)],
        config=ScorerConfig(ignore_guarded_paths=True),
    )
    assert r_tn_g.outcome == "TN"

    # FP: may-alias only
    r_fp_ma = score_function_traces(
        _mk_sample("fp_ma", False),
        sinks,
        [_mk_trace("taint_source", "taint_source", provenance="static_may_alias")],
    )
    assert r_fp_ma.outcome == "FP"
    assert r_fp_ma.failure_bucket == FailureBucket.MAY_ALIAS_ONLY

    # ERROR: func not found
    r_err = score_function_traces(
        _mk_sample("err1", True), [], [], error="Could not resolve function: 'ghost'"
    )
    assert r_err.outcome == "ERROR"
    assert r_err.failure_bucket == FailureBucket.FUNC_NOT_FOUND

    report = aggregate_results([r_tp, r_tn, r_opq, r_fp_g, r_err])
    assert report.tp == 1
    assert report.tn == 1
    assert report.fn == 1
    assert report.fp == 1
    assert report.errors == 1
    assert report.precision == pytest.approx(0.5)
    assert report.recall == pytest.approx(0.5)
    assert report.top_opaque_callees == [("nvram_get", 1)]
    md = report.to_markdown()
    assert "nvram_get" in md
    assert "broken_by_opaque_call" in md


class _EvalMockWorker:
    """In-process NDJSON worker simulating sinks, traces, and dump_function_ir."""

    def __init__(self) -> None:
        self.calls: List[str] = []
        self.server = NdjsonRpcServer("127.0.0.1", 0, self.handle)
        self.host, self.port = self.server.bind()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def handle(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self.calls.append(method)
        if method == "find_sinks":
            func = str(params.get("func") or "")
            if func == "fn_tp":
                return {
                    "count": 1,
                    "findings": [
                        {
                            "sink_name": "system",
                            "canonical_name": "system",
                            "suggested_queries": [{"kind": "call_arg", "func": func, "arg_idx": 0}],
                        }
                    ],
                }
            if func == "fn_fn_opaque":
                return {
                    "count": 1,
                    "findings": [
                        {
                            "sink_name": "system",
                            "canonical_name": "system",
                            "suggested_queries": [{"kind": "call_arg", "func": func, "arg_idx": 0}],
                        }
                    ],
                }
            return {"count": 0, "findings": []}

        if method == "trace":
            q = params.get("query") or {}
            func = str(q.get("func") or "")
            if func == "fn_tp":
                return {
                    "trace_id": "t1",
                    "trace": _mk_trace("taint_source", "taint_source"),
                    "markdown": "- taint_source",
                    "obstacles": [],
                }
            if func == "fn_fn_opaque":
                return {
                    "trace_id": "t2",
                    "trace": _mk_trace(
                        "opaque_call",
                        "opaque_call",
                        func_name="sub_vendor",
                        callee="websGetVar",
                    ),
                    "markdown": "- opaque_call websGetVar",
                    "obstacles": [],
                }
            raise RpcError("InvalidParams", f"Unexpected func {func}")

        if method == "dump_function_ir":
            func = str(params.get("func") or params.get("func_ea") or "")
            return {
                "func_ea": "0x401000",
                "func_name": func,
                "pseudocode_lines": [f"void {func}() {{ system(v1); }}"],
                "pseudocode_text": f"   1: void {func}() {{ system(v1); }}",
                "lvars": [{"idx": 0, "name": "v1", "width": 8, "is_arg": True, "is_stk": False, "type": "char *"}],
                "address_taken_lvars": [],
                "blocks": [{"serial": 1, "preds": [0], "succs": [], "insns": [{"ea": "0x401010", "dstr": "call system"}], "truncated": False}],
                "blocks_truncated": False,
            }

        if method == "shutdown":
            self.server.request_stop()
            return {"shutting_down": True}
        raise RpcError("MethodNotFound", method)

    def stop(self) -> None:
        self.server.close()
        self.thread.join(timeout=2.0)


def test_run_evaluation_end_to_end_diagnostics_and_resume(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        "\n".join(
            [
                json.dumps({"id": "s_tp", "elf": "app.elf", "func": "fn_tp", "label": 1, "cwe": "CWE-78"}),
                json.dumps({"id": "s_fn", "elf": "app.elf", "func": "fn_fn_opaque", "label": 1, "cwe": "CWE-78"}),
                json.dumps({"id": "s_tn", "elf": "app.elf", "func": "fn_clean", "label": 0, "cwe": "CWE-120"}),
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    worker = _EvalMockWorker()
    gw = BinTracerGateway(host="127.0.0.1", port=0)
    try:
        gw.register_pool(BinaryWorkerPool(binary_id="app", endpoints=[(worker.host, worker.port)]))
        host, port = gw.start(blocking=False)
        client = BinTracerClient(f"http://{host}:{port}", default_binary_id="app")

        cfg = EvalRunnerConfig(
            manifest=str(manifest),
            out_dir=str(out_dir),
            dump_diagnostics="failures",
            resume=False,
        )
        report = run_evaluation(cfg, client_override=client, binary_id_override="app")
        assert report.tp == 1
        assert report.fn == 1
        assert report.tn == 1
        assert report.fp == 0
        assert (out_dir / "results.jsonl").exists()
        assert (out_dir / "report.json").exists()
        assert (out_dir / "report.md").exists()

        # Only the FN sample should have exported a diagnostic bundle containing IR for both target & boundary func!
        assert len(report.diagnostic_files) == 1
        diag_data = json.loads(Path(report.diagnostic_files[0]).read_text(encoding="utf-8"))
        assert diag_data["result"]["failure_bucket"] == "broken_by_opaque_call"
        assert "fn_fn_opaque" in diag_data["function_dumps"]
        assert "sub_vendor" in diag_data["function_dumps"]
        assert diag_data["function_dumps"]["fn_fn_opaque"]["blocks"][0]["insns"][0]["dstr"] == "call system"

        # Re-run with resume=True: should not invoke find_sinks again!
        calls_before = len(worker.calls)
        cfg_resume = EvalRunnerConfig(
            manifest=str(manifest),
            out_dir=str(out_dir),
            dump_diagnostics="failures",
            resume=True,
        )
        report2 = run_evaluation(cfg_resume, client_override=client, binary_id_override="app")
        assert report2.total == 3
        assert len(worker.calls) == calls_before
    finally:
        gw.shutdown()
        worker.stop()
