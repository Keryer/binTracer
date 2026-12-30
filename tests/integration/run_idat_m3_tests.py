#!/usr/bin/env python3
"""Compile M3 x64 C target and verify pure-static icall, vtable/ops, and callback resolution."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bintracer.runtime.client import BinTracerClient
from bintracer.runtime.gateway import BinTracerGateway, BinaryWorkerPool

INTEGRATION_DIR = Path(__file__).resolve().parent
TARGET_C = INTEGRATION_DIR / "targets" / "m3_icall_cases.c"
QUERIES_JSON = INTEGRATION_DIR / "queries_m3.json"
CLI_SCRIPT = REPO_ROOT / "bintracer" / "runtime" / "idat_cli.py"


def find_idat(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    for candidate in ("idat64", "idat"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "Could not find `idat` (IDA 9.x) or `idat64` (IDA 8.x) in PATH."
    )


def verify_m3(payload: Dict[str, Any]) -> bool:
    if not payload.get("ok"):
        print(f"[FAIL] Batch execution error: {payload.get('error')}")
        return False

    by_id = {r["id"]: r for r in payload.get("results", [])}
    all_ok = True

    def _check(qid: str, fn) -> None:
        nonlocal all_ok
        rec = by_id.get(qid)
        if rec is None or not rec.get("ok"):
            err = rec.get("error") if rec else "missing result"
            print(f"[FAIL] {qid}: {err}")
            all_ok = False
            return
        trace = rec["trace"]
        nodes = {n["node_id"]: n for n in trace["nodes"]}
        leaves = [nodes[lid] for lid in trace.get("leaves", []) if lid in nodes]
        edges = trace["edges"]
        ok, msg = fn(trace, nodes, leaves, edges)
        print(f"[{'PASS' if ok else 'FAIL'}] {qid}: {msg}")
        if not ok:
            all_ok = False

    def has_term(leaves, term: str) -> bool:
        return any(l.get("termination_reason") == term for l in leaves)

    _check(
        "case_local_branch_fp",
        lambda t, n, l, e: (
            has_term(l, "taint_source") and has_term(l, "constant"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        "case_higher_order_param_fp",
        lambda t, n, l, e: (
            has_term(l, "taint_source")
            and all(
                x["func_name"] not in ("noise_higher_order_caller", "fp_unrelated_noise")
                for x in n.values()
            ),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        "case_struct_ops_table",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        "case_simulated_vtable",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        "case_dispatch_array",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        "case_reverse_callback_caller",
        lambda t, n, l, e: (
            has_term(l, "taint_source")
            and any(x["func_name"] == "dispatch_route_request" for x in n.values()),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    return all_ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idat", default=None, help="Path to idat / idat64.")
    parser.add_argument("--opt", default="-O1", help="GCC optimization flag.")
    parser.add_argument("--workdir", default="/tmp/bintracer_m3_test")
    args = parser.parse_args()

    idat_bin = find_idat(args.idat)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    binary = workdir / "m3_icall_cases"
    out_json = workdir / "m3_static.json"
    out_md = workdir / "m3_static.md"
    ida_log = workdir / "ida_m3.log"

    gcc_cmd = ["gcc", args.opt, "-g", str(TARGET_C), "-o", str(binary)]
    print(f"[+] Compiling: {' '.join(gcc_cmd)}")
    subprocess.run(gcc_cmd, check=True)

    script_arg = (
        f'{CLI_SCRIPT} --mode inter --max-depth 5 --query "{QUERIES_JSON}" '
        f'--out "{out_json}" --markdown "{out_md}"'
    )
    cmd = [
        idat_bin,
        "-A",
        f"-L{ida_log}",
        f"-S{script_arg}",
        str(binary),
    ]
    print(f"[+] Running pure-static IDA M3 verification: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    print(f"[+] IDA version detected: {payload.get('ida_version')}")
    ok = verify_m3(payload)

    # Also verify indirect dangerous sink discovery (`runner = system; runner(cmd)`)
    idb_cand = workdir / "m3_icall_cases.i64"
    gw_target = idb_cand if idb_cand.exists() else binary
    gw = BinTracerGateway(host="127.0.0.1", port=0)
    try:
        pool = BinaryWorkerPool(
            binary_id="m3",
            binary_path=str(gw_target),
            workers=1,
            idat_bin=idat_bin,
        )
        gw.register_pool(pool)
        host, port = gw.start(blocking=False)
        client = BinTracerClient(f"http://{host}:{port}", default_binary_id="m3")
        sinks = client.find_sinks(categories=["command_injection"])
        hit = any(
            f.get("caller_func_name") == "case_indirect_sink"
            and f.get("canonical_name") == "system"
            for f in sinks.get("findings", [])
        )
        print(
            f"[{'PASS' if hit else 'FAIL'}] case_indirect_sink_scan: "
            f"findings={[(f.get('caller_func_name'), f.get('canonical_name')) for f in sinks.get('findings', [])]}"
        )
        if not hit:
            ok = False
    finally:
        gw.shutdown()

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
