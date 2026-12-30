#!/usr/bin/env python3
"""Compile M1 x64 C target and run headless idat integration verification on Linux."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
INTEGRATION_DIR = Path(__file__).resolve().parent
TARGET_C = INTEGRATION_DIR / "targets" / "m1_intra_cases.c"
QUERIES_JSON = INTEGRATION_DIR / "queries_m1.json"
CLI_SCRIPT = REPO_ROOT / "bintracer" / "runtime" / "idat_cli.py"


def find_idat(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    for candidate in ("idat64", "idat"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "Could not find `idat` (IDA 9.x) or `idat64` (IDA 8.x) in PATH. "
        "Pass --idat /path/to/idat."
    )


def verify_results(payload: Dict[str, Any]) -> bool:
    if not payload.get("ok"):
        print(f"[FAIL] Batch run failed: {payload.get('error')}")
        return False

    by_id: Dict[str, Dict[str, Any]] = {
        r["id"]: r for r in payload.get("results", [])
    }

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
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {qid}: {msg}")
        if not ok:
            all_ok = False

    def has_term(leaves, term: str) -> bool:
        return any(l.get("termination_reason") == term for l in leaves)

    def has_param(leaves, arg_idx: int) -> bool:
        return any(
            l.get("termination_reason") == "param"
            and l.get("metadata", {}).get("arg_idx") == arg_idx
            for l in leaves
        )

    _check(
        "case_arith_chain",
        lambda t, n, l, e: (
            has_param(l, 0) and has_param(l, 1),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_branch_merge",
        lambda t, n, l, e: (
            has_param(l, 1) and has_param(l, 2),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_guard_check",
        lambda t, n, l, e: (
            has_param(l, 0) and any(edge.get("guards") for edge in e),
            f"guards={sum(len(edge.get('guards', [])) for edge in e)}",
        ),
    )
    _check(
        "case_struct_fields",
        lambda t, n, l, e: (
            has_param(l, 1) and not has_param(l, 2),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_stack_memcpy_recv",
        lambda t, n, l, e: (
            has_term(l, "taint_source"),
            f"leaves={[x.get('kind') + ':' + x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_addr_taken_ptr",
        lambda t, n, l, e: (
            has_param(l, 0),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_loop_cycle",
        lambda t, n, l, e: (
            has_term(l, "cycle") and has_param(l, 0),
            f"leaves={[x.get('termination_reason') for x in l]}",
        ),
    )
    _check(
        "case_zero_const",
        lambda t, n, l, e: (
            any(
                x.get("termination_reason") == "constant"
                and x.get("metadata", {}).get("value") == 0
                for x in l
            ),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_rodata_table",
        lambda t, n, l, e: (
            any(
                x.get("termination_reason") == "constant"
                and x.get("metadata", {}).get("value") == 42
                for x in l
            ),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )
    _check(
        "case_indirect_call",
        lambda t, n, l, e: (
            has_term(l, "unresolved_indirect_call"),
            f"leaves={[x.get('termination_reason') for x in l]}",
        ),
    )
    _check(
        "case_static_rodata_icall",
        lambda t, n, l, e: (
            any(
                x.get("metadata", {}).get("callee") == "helper_double"
                for x in l
            ),
            f"leaves={[x.get('location') for x in l]}",
        ),
    )

    return all_ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idat", default=None, help="Path to idat / idat64.")
    parser.add_argument("--opt", default="-O1", help="GCC optimization flag.")
    parser.add_argument("--workdir", default="/tmp/bintracer_m1_test")
    args = parser.parse_args()

    idat_bin = find_idat(args.idat)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    binary = workdir / "m1_intra_cases"
    out_json = workdir / "m1_results.json"
    out_md = workdir / "m1_results.md"
    ida_log = workdir / "ida.log"

    gcc_cmd = ["gcc", args.opt, "-g", str(TARGET_C), "-o", str(binary)]
    print(f"[+] Compiling: {' '.join(gcc_cmd)}")
    subprocess.run(gcc_cmd, check=True)

    script_arg = (
        f'{CLI_SCRIPT} --mode intra --query "{QUERIES_JSON}" '
        f'--out "{out_json}" --markdown "{out_md}"'
    )
    idat_cmd = [
        idat_bin,
        "-A",
        f"-L{ida_log}",
        f"-S{script_arg}",
        str(binary),
    ]
    print(f"[+] Running IDA: {' '.join(idat_cmd)}")
    subprocess.run(idat_cmd, check=True)

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    print(f"[+] IDA version detected: {payload.get('ida_version')}")
    print(f"[+] Results JSON: {out_json}")
    print(f"[+] Markdown report: {out_md}")
    ok = verify_results(payload)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
