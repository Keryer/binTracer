"""Concurrency, routing, caching, and non-blocking Oracle tests for Gateway & Client."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest

from bintracer.core.oracle import (
    CallbackOracle,
    IndirectCallResolution,
    ObstacleContext,
)
from bintracer.runtime.client import BinTracerClient, BinTracerClientError
from bintracer.runtime.gateway import BinTracerGateway, BinaryWorkerPool
from bintracer.runtime.rpc import NdjsonRpcServer, RpcError


class _MockIdatWorker:
    """In-process single-threaded NDJSON mock simulating an idat_worker."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.summaries: List[str] = []
        self.trace_counter = 0
        self.calls: List[str] = []
        self.server = NdjsonRpcServer("127.0.0.1", 0, self.handle)
        self.host, self.port = self.server.bind()
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def handle(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self.calls.append(method)
        if method == "ping":
            return {"pong": True, "worker": self.name}
        if method == "get_pseudocode":
            func = str(params.get("func") or "sub_0")
            return {
                "func_ea": "0x401000",
                "func_name": f"{self.name}:{func}",
                "lines": [f"void {func}() {{}}"],
                "text": f"   1: void {func}() {{}}",
            }
        if method == "find_sinks":
            return {
                "count": 1,
                "findings": [
                    {
                        "sink_name": "memcpy",
                        "canonical_name": "memcpy",
                        "caller_func_name": f"{self.name}:handler",
                    }
                ],
            }
        if method == "trace":
            self.trace_counter += 1
            tid = f"{self.name}_t{self.trace_counter}"
            q = params.get("query") or {}
            if q.get("simulate_icall"):
                return {
                    "trace_id": tid,
                    "trace": {"root_id": "n1", "leaves": ["n2"], "nodes": []},
                    "obstacles": [
                        {
                            "node_id": "n2",
                            "obstacle": {
                                "kind": "indirect_call",
                                "func_ea": "0x401000",
                                "func_name": "icall_fn",
                                "insn_ea": "0x401040",
                                "pseudocode_snippet": "cb(arg);",
                                "micro_op": "icall rbx",
                                "target_expr": "cb()",
                            },
                        }
                    ],
                }
            if q.get("raise_missing"):
                raise RpcError("InvalidParams", "Bad function specified")
            return {
                "trace_id": tid,
                "trace": {
                    "root_id": "n1",
                    "leaves": ["n2"],
                    "nodes": [{"node_id": "n2", "termination_reason": "max_depth"}],
                    "edges": [],
                },
                "obstacles": [],
            }
        if method == "expand_node":
            tid = str(params["trace_id"])
            return {
                "trace_id": tid,
                "trace": {
                    "root_id": "n1",
                    "leaves": ["n3"],
                    "nodes": [{"node_id": "n3", "termination_reason": "taint_source"}],
                    "edges": [],
                    "expanded_by": self.name,
                },
                "obstacles": [],
            }
        if method == "apply_oracle":
            tid = str(params["trace_id"])
            res = params.get("resolution") or {}
            return {
                "trace_id": tid,
                "trace": {
                    "root_id": "n1",
                    "leaves": ["n_src"],
                    "resolved_targets": res.get("target_names", []),
                    "nodes": [
                        {"node_id": "n_src", "termination_reason": "taint_source"}
                    ],
                    "edges": [{"provenance": "agent_oracle"}],
                },
                "obstacles": [],
                "oracle_warnings": [],
            }
        if method == "register_summary":
            s = params.get("summary") or {}
            self.summaries.append(str(s.get("name")))
            return {"registered": s.get("name")}
        if method == "shutdown":
            self.server.request_stop()
            return {"shutting_down": True}
        raise RpcError("MethodNotFound", f"Unknown: {method}")

    def stop(self) -> None:
        self.server.close()
        self.thread.join(timeout=2.0)


def test_concurrent_multi_binary_routing_caching_and_expand() -> None:
    w_a0 = _MockIdatWorker("a0")
    w_a1 = _MockIdatWorker("a1")
    w_b0 = _MockIdatWorker("b0")
    gw = BinTracerGateway(host="127.0.0.1", port=0)

    try:
        pool_a = BinaryWorkerPool(
            binary_id="bin_a",
            endpoints=[(w_a0.host, w_a0.port), (w_a1.host, w_a1.port)],
        )
        pool_b = BinaryWorkerPool(
            binary_id="bin_b",
            endpoints=[(w_b0.host, w_b0.port)],
        )
        gw.register_pool(pool_a)
        gw.register_pool(pool_b)
        host, port = gw.start(blocking=False)
        client = BinTracerClient(f"http://{host}:{port}", default_binary_id="bin_a")

        health = client.health()
        assert health["binaries"] == ["bin_a", "bin_b"]

        # 12 concurrent agents calling across both binaries simultaneously
        def _agent_task(i: int) -> Tuple[str, str]:
            bid = "bin_a" if i % 2 == 0 else "bin_b"
            p = client.get_pseudocode(func=f"fn_{i}", binary_id=bid, use_cache=False)
            t = client.trace(
                {"kind": "call_arg", "func": f"fn_{i}", "arg_idx": 0},
                binary_id=bid,
                use_cache=False,
            )
            exp = client.expand_node(
                trace_id=t["trace_id"], node_id="n2", extra_depth=1, binary_id=bid
            )
            return (p["func_name"], exp["trace"]["expanded_by"])

        with ThreadPoolExecutor(max_workers=12) as ex:
            results = list(ex.map(_agent_task, range(12)))

        for i, (fname, exp_worker) in enumerate(results):
            if i % 2 == 0:
                assert fname.startswith("a")
                assert exp_worker in ("a0", "a1")
            else:
                assert fname == f"b0:fn_{i}"
                assert exp_worker == "b0"

        # Cache hit test + register_summary broadcast & invalidation
        p1 = client.get_pseudocode(func="cached_fn", binary_id="bin_a")
        p2 = client.get_pseudocode(func="cached_fn", binary_id="bin_a")
        assert p1["cache_hit"] is False
        assert p2["cache_hit"] is True

        reg_res = client.register_summary(
            {"name": "custom_read", "ret_is_source": True}, binary_id="bin_a"
        )
        assert reg_res["workers_updated"] == 2
        assert "custom_read" in w_a0.summaries
        assert "custom_read" in w_a1.summaries

        p3 = client.get_pseudocode(func="cached_fn", binary_id="bin_a")
        assert p3["cache_hit"] is False

        # Error mapping check
        with pytest.raises(BinTracerClientError) as exc_info:
            client.trace({"raise_missing": True}, binary_id="bin_a", use_cache=False)
        assert exc_info.value.status_code == 400
        assert exc_info.value.error_code == "InvalidParams"
    finally:
        gw.shutdown()
        w_a0.stop()
        w_a1.stop()
        w_b0.stop()


def test_non_blocking_oracle_does_not_stall_single_worker() -> None:
    w = _MockIdatWorker("solo")
    oracle_started = threading.Event()
    allow_oracle_finish = threading.Event()

    def _slow_icall(ctx: ObstacleContext) -> IndirectCallResolution:
        oracle_started.set()
        allow_oracle_finish.wait(timeout=3.0)
        return IndirectCallResolution(
            target_names=["cb_impl"],
            confidence=0.92,
            reasoning="resolved outside worker lock",
        )

    gw = BinTracerGateway(
        host="127.0.0.1",
        port=0,
        oracle=CallbackOracle(on_indirect_call=_slow_icall),
    )
    try:
        gw.register_pool(
            BinaryWorkerPool(binary_id="solo", endpoints=[(w.host, w.port)])
        )
        host, port = gw.start(blocking=False)
        client = BinTracerClient(f"http://{host}:{port}", default_binary_id="solo")

        trace_holder: Dict[str, Any] = {}

        def _run_slow_oracle_trace() -> None:
            trace_holder["res"] = client.trace(
                {"simulate_icall": True}, use_cache=False
            )

        t1 = threading.Thread(target=_run_slow_oracle_trace)
        t1.start()

        assert oracle_started.wait(timeout=2.0)
        # While Agent 1 is waiting on the slow LLM Oracle, Agent 2 MUST still get
        # immediate service from the same single IDA worker!
        t0 = time.monotonic()
        p_res = client.get_pseudocode(func="fast_fn", use_cache=False)
        elapsed = time.monotonic() - t0
        assert p_res["func_name"] == "solo:fast_fn"
        assert elapsed < 1.0

        allow_oracle_finish.set()
        t1.join(timeout=3.0)

        res = trace_holder["res"]
        assert res["trace"]["resolved_targets"] == ["cb_impl"]
        assert res["trace"]["edges"][0]["provenance"] == "agent_oracle"
    finally:
        allow_oracle_finish.set()
        gw.shutdown()
        w.stop()
