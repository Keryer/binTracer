#!/usr/bin/env python3
"""Compile M2 x64 C target and run headless idat inter-procedural verification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
INTEGRATION_DIR = Path(__file__).resolve().parent
TARGET_C = INTEGRATION_DIR / "targets" / "m2_inter_cases.c"
QUERIES_JSON = INTEGRATION_DIR / "queries_m2.json"
MOCK_ORACLE = INTEGRATION_DIR / "mock_oracle_m2.py"
CLI_SCRIPT = REPO_ROOT / "bintracer" / "runtime" / "idat_cli.py"


def find_idat(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    for candidate in ("idat", "idat64"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "Could not find `idat` (IDA 9.x) or `idat64` (IDA 8.x) in PATH."
    )


def _run_idat(
    idat_bin: str,
    binary: Path,
    out_json: Path,
    out_md: Path,
    ida_log: Path,
    oracle_cmd: Optional[str] = None,
) -> Dict[str, Any]:
    extra = f'--oracle-cmd "{oracle_cmd}"' if oracle_cmd else ""
    script_arg = (
        f'{CLI_SCRIPT} --mode inter --max-depth 4 --query "{QUERIES_JSON}" '
        f'--out "{out_json}" --markdown "{out_md}" {extra}'.strip()
    )
    cmd = [
        idat_bin,
        "-A",
        f"-L{ida_log}",
        f"-S{script_arg}",
        str(binary),
    ]
    print(f"[+] Running IDA: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return json.loads(out_json.read_text(encoding="utf-8"))


def verify_m2(static_payload: Dict[str, Any], oracle_payload: Dict[str, Any]) -> bool:
    if not static_payload.get("ok") or not oracle_payload.get("ok"):
        print("[FAIL] Batch execution error")
        return False

    static_by_id = {r["id"]: r for r in static_payload.get("results", [])}
    oracle_by_id = {r["id"]: r for r in oracle_payload.get("results", [])}
    all_ok = True

    def _check(by_id: Dict[str, Any], qid: str, fn) -> None:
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
        static_by_id,
        "case_caller_chain",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        static_by_id,
        "case_callee_return",
        lambda t, n, l, e: (
            has_term(l, "taint_source")
            and all(x["func_name"] != "unrelated_caller_noise" for x in n.values()),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        static_by_id,
        "case_callee_outparam",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        static_by_id,
        "case_struct_ptr_cross_func",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        static_by_id,
        "case_global_cross_func",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    _check(
        static_by_id,
        "case_recursive_callee",
        lambda t, n, l, e: (
            has_term(l, "cycle"),
            f"leaves={[x.get('termination_reason') for x in l]}",
        ),
    )
    _check(
        static_by_id,
        "case_icall_with_oracle",
        lambda t, n, l, e: (
            has_term(l, "unresolved_indirect_call"),
            f"static leaves={[x.get('termination_reason') for x in l]}",
        ),
    )
    _check(
        oracle_by_id,
        "case_icall_with_oracle",
        lambda t, n, l, e: (
            has_term(l, "taint_source")
            and any(edge.get("provenance") == "agent_oracle" for edge in e),
            f"oracle funcs={sorted({x['func_name'] for x in n.values()})}",
        ),
    )
    return all_ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idat", default=None, help="Path to idat / idat64.")
    parser.add_argument("--opt", default="-O1", help="GCC optimization flag.")
    parser.add_argument("--workdir", default="/tmp/bintracer_m2_test")
    args = parser.parse_args()

    idat_bin = find_idat(args.idat)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    binary = workdir / "m2_inter_cases"

    gcc_cmd = ["gcc", args.opt, "-g", str(TARGET_C), "-o", str(binary)]
    print(f"[+] Compiling: {' '.join(gcc_cmd)}")
    subprocess.run(gcc_cmd, check=True)

    static_payload = _run_idat(
        idat_bin,
        binary,
        workdir / "m2_static.json",
        workdir / "m2_static.md",
        workdir / "ida_static.log",
        oracle_cmd=None,
    )
    oracle_cmd = f"{sys.executable} {MOCK_ORACLE}"
    oracle_payload = _run_idat(
        idat_bin,
        binary,
        workdir / "m2_oracle.json",
        workdir / "m2_oracle.md",
        workdir / "ida_oracle.log",
        oracle_cmd=oracle_cmd,
    )
    print(f"[+] IDA version detected: {static_payload.get('ida_version')}")
    return 0 if verify_m2(static_payload, oracle_payload) else 1


if __name__ == "__main__":
    sys.exit(main())
