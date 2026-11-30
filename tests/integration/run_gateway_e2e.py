#!/usr/bin/env python3
"""End-to-end Linux idat Gateway + BinTracerClient concurrency verification."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
from typing import List


REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bintracer.core.oracle import SubprocessOracle
from bintracer.runtime.client import BinTracerClient
from bintracer.runtime.gateway import (
    BinTracerGateway,
    BinaryWorkerPool,
    find_idat_binary,
)


TARGET_C = REPO_ROOT / "tests" / "integration" / "targets" / "m2_inter_cases.c"
MOCK_ORACLE = REPO_ROOT / "tests" / "integration" / "mock_oracle_m2.py"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idat", default=None, help="Path to idat / idat64.")
    parser.add_argument("--opt", default="-O1")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--workdir", default="/tmp/bintracer_gateway_e2e")
    args = parser.parse_args()

    idat_bin = find_idat_binary(args.idat)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    binary = workdir / "m2_inter_cases"

    subprocess.run(
        ["gcc", args.opt, "-g", str(TARGET_C), "-o", str(binary)],
        check=True,
    )

    oracle = SubprocessOracle([sys.executable, str(MOCK_ORACLE)])
    gw = BinTracerGateway(host="127.0.0.1", port=0, oracle=oracle, oracle_budget=10)
    try:
        pool = BinaryWorkerPool(
            binary_id="m2",
            binary_path=str(binary),
            workers=args.workers,
            idat_bin=idat_bin,
        )
        gw.register_pool(pool)
        host, port = gw.start(blocking=False)
        client = BinTracerClient(f"http://{host}:{port}", default_binary_id="m2")

        print(f"[+] Gateway listening at http://{host}:{port}")
        print(f"[+] Health: {client.health()}")

        # 1. Fast whole-IDB sink scan
        sinks = client.find_sinks()
        print(f"[+] find_sinks count={sinks['count']}")
        assert sinks["count"] >= 0

        # 2. Concurrent multi-agent queries against the Gateway
        queries = [
            ("case_callee_return", "sink_consume_m2"),
            ("case_callee_outparam", "sink_consume_m2"),
            ("case_struct_ptr_cross_func", "sink_consume_m2"),
            ("case_global_cross_func", "sink_consume_m2"),
            ("case_icall_with_oracle", "sink_consume_m2"),
        ]

        def _run_one(item):
            fn, callee = item
            p = client.get_pseudocode(func=fn)
            assert p["lines"]
            tr = client.trace(
                {
                    "kind": "call_arg",
                    "func": fn,
                    "callee": callee,
                    "arg_idx": 0,
                }
            )
            nodes = {n["node_id"]: n for n in tr["trace"]["nodes"]}
            leaves = [nodes[lid] for lid in tr["trace"]["leaves"] if lid in nodes]
            return (fn, [l.get("termination_reason") for l in leaves])

        with ThreadPoolExecutor(max_workers=5) as ex:
            results: List = list(ex.map(_run_one, queries))

        for fn, leaf_terms in results:
            print(f"[PASS] {fn}: leaves={leaf_terms}")
            assert "taint_source" in leaf_terms, f"Expected taint_source for {fn}, got {leaf_terms}"

        print("[+] All Gateway E2E assertions passed!")
        return 0
    finally:
        gw.shutdown()


if __name__ == "__main__":
    sys.exit(main())
