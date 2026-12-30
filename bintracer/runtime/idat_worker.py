"""Single-main-thread persistent IDA backend worker serving NDJSON RPC."""

from __future__ import annotations

import argparse
from collections import OrderedDict
import json
import os
from pathlib import Path
import sys
import traceback
from typing import Any, Callable, Dict, List, Optional
import uuid

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from bintracer import compat
from bintracer.compat import BADADDR, IN_IDA, ida_auto, ida_nalt, ida_pro, idc
from bintracer.core.alias import AliasIndex
from bintracer.core.inter import InterProceduralTracer, InterTraceConfig
from bintracer.core.intra_backward import IntraBackwardTracer, TraceConfig
from bintracer.core.oracle import (
    CallbackOracle,
    GuardedOracle,
    IndirectCallResolution,
    NullOracle,
    ObstacleContext,
    ObstacleKind,
    SummaryResolution,
)
from bintracer.core.sinks import SinkRegistry, find_sinks
from bintracer.core.summaries import FunctionSummary, SummaryRegistry
from bintracer.ida_ctx import DecompileCache
from bintracer.model.graph import TerminationReason, TraceGraph
from bintracer.runtime.rpc import NdjsonRpcServer, RpcError


def _get_cli_argv() -> List[str]:
    if IN_IDA and idc is not None and hasattr(idc, "ARGV") and len(idc.ARGV) > 1:
        return [str(a) for a in idc.ARGV[1:]]
    return list(sys.argv[1:])


def _parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="idat_worker.py",
        description="Persistent single-thread IDA backend worker for binTracer.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--ready-file", default=None)
    parser.add_argument("--summaries", default=None)
    parser.add_argument("--max-cache", type=int, default=256)
    parser.add_argument("--max-traces", type=int, default=256)
    return parser.parse_args(argv)


class IdatWorkerApp:
    """Main-thread stateful dispatcher for IDA/Hex-Rays RPC requests."""

    def __init__(
        self,
        max_cache: int = 256,
        max_traces: int = 256,
        summaries_path: Optional[str] = None,
        stop_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        self.ctx = DecompileCache(max_size=max_cache)
        self.summaries = SummaryRegistry(load_defaults=True)
        if summaries_path:
            self.summaries.load_from_json(summaries_path)
        self.sink_registry = SinkRegistry(load_defaults=True)
        self.intra_tracer = IntraBackwardTracer(
            ctx=self.ctx,
            summaries=self.summaries,
            config=TraceConfig(),
        )
        self.inter_tracer = InterProceduralTracer(
            ctx=self.ctx,
            summaries=self.summaries,
            oracle=NullOracle(),
            config=InterTraceConfig(use_oracle=False),
            intra_tracer=self.intra_tracer,
        )
        self.max_traces = max(16, int(max_traces))
        self.traces: "OrderedDict[str, TraceGraph]" = OrderedDict()
        self._stop_cb = stop_cb

    def set_stop_callback(self, cb: Callable[[], None]) -> None:
        self._stop_cb = cb

    def _store_trace(self, graph: TraceGraph) -> str:
        tid = uuid.uuid4().hex[:12]
        self.traces[tid] = graph
        while len(self.traces) > self.max_traces:
            self.traces.popitem(last=False)
        return tid

    def _get_trace(self, trace_id: str) -> TraceGraph:
        graph = self.traces.get(trace_id)
        if graph is None:
            raise RpcError("TraceNotFound", f"Unknown trace_id: {trace_id!r}")
        self.traces.move_to_end(trace_id)
        return graph

    def _collect_obstacles(self, graph: TraceGraph) -> List[Dict[str, Any]]:
        obstacles: List[Dict[str, Any]] = []
        for leaf in graph.leaf_nodes():
            if leaf.termination_reason == TerminationReason.UNRESOLVED_INDIRECT_CALL:
                okind = ObstacleKind.INDIRECT_CALL
            elif leaf.termination_reason == TerminationReason.OPAQUE_CALL:
                okind = ObstacleKind.OPAQUE_CALL
            else:
                continue
            octx = self.inter_tracer._build_obstacle_context(leaf, okind)
            obstacles.append(
                {
                    "node_id": leaf.node_id,
                    "obstacle": octx.to_dict(),
                }
            )
        return obstacles

    def handle(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        if method == "ping":
            return {
                "pong": True,
                "pid": os.getpid(),
                "ida_version": ".".join(str(x) for x in compat.get_ida_version()),
            }

        if method == "info":
            bin_path = ""
            if IN_IDA and ida_nalt is not None:
                try:
                    bin_path = str(ida_nalt.get_input_file_path() or "")
                except Exception:
                    bin_path = ""
            return {
                "pid": os.getpid(),
                "ida_version": ".".join(str(x) for x in compat.get_ida_version()),
                "binary_path": bin_path,
                "cached_functions": len(self.ctx._cache),
                "stored_traces": len(self.traces),
            }

        if method == "trace":
            query = dict(params.get("query") or params)
            # Never block IDA main thread on network Oracle calls.
            query["use_oracle"] = False
            mode = str(query.get("mode", "inter")).strip().lower()
            if mode == "intra":
                intra_cfg = TraceConfig(
                    max_nodes=int(query.get("max_nodes", 200)),
                    max_steps=int(query.get("max_steps", 1500)),
                )
                tracer = IntraBackwardTracer(
                    ctx=self.ctx, summaries=self.summaries, config=intra_cfg
                )
                graph = tracer.trace(query)
            else:
                graph = self.inter_tracer.trace(query)
            tid = self._store_trace(graph)
            out: Dict[str, Any] = {
                "trace_id": tid,
                "trace": graph.to_dict(),
                "obstacles": self._collect_obstacles(graph),
            }
            if params.get("include_markdown"):
                out["markdown"] = graph.to_markdown()
            return out

        if method == "expand_node":
            trace_id = str(params["trace_id"])
            node_id = str(params["node_id"])
            extra_depth = int(params.get("extra_depth", 1))
            graph = self._get_trace(trace_id)
            self.inter_tracer.expand_node(graph, node_id, extra_depth=extra_depth)
            out = {
                "trace_id": trace_id,
                "trace": graph.to_dict(),
                "obstacles": self._collect_obstacles(graph),
            }
            if params.get("include_markdown"):
                out["markdown"] = graph.to_markdown()
            return out

        if method == "apply_oracle":
            return self._handle_apply_oracle(params)

        if method == "find_sinks":
            categories = params.get("categories")
            func_filter = params.get("func") or params.get("func_ea")
            max_findings = int(params.get("max_findings", 200))
            findings = find_sinks(
                ctx=self.ctx,
                registry=self.sink_registry,
                categories=categories,
                func_filter=func_filter,
                max_findings=max_findings,
            )
            return {
                "count": len(findings),
                "findings": [f.to_dict() for f in findings],
            }

        if method == "get_pseudocode":
            func_spec = params.get("func_ea")
            if func_spec is None:
                func_spec = params.get("func")
            if func_spec is None:
                raise RpcError("InvalidParams", "`func` or `func_ea` is required.")
            cf = self.ctx.get(func_spec)
            numbered = self.ctx.get_pseudocode_window(
                cf, center_line=1, radius=len(cf.pseudocode_lines), max_lines=10000
            )
            return {
                "func_ea": hex(cf.func_ea),
                "func_name": cf.func_name,
                "lines": list(cf.pseudocode_lines),
                "text": numbered,
            }

        if method == "dump_function_ir":
            return self._handle_dump_function_ir(params)

        if method == "compute_summary":
            func_spec = params.get("func_ea")
            if func_spec is None:
                func_spec = params.get("func")
            if func_spec is None:
                raise RpcError("InvalidParams", "`func` or `func_ea` is required.")
            summary = self.inter_tracer.compute_function_summary(func_spec)
            return {
                "summary": {
                    "name": summary.name,
                    "aliases": list(summary.aliases),
                    "ret_deps": list(summary.ret_deps),
                    "ret_is_source": summary.ret_is_source,
                    "ret_const": summary.ret_const,
                    "out_params": [
                        {
                            "dst_arg": r.dst_arg,
                            "src_args": list(r.src_args),
                            "size_arg": r.size_arg,
                            "is_source": r.is_source,
                            "const_value": r.const_value,
                            "note": r.note,
                        }
                        for r in summary.out_params
                    ],
                    "note": summary.note,
                }
            }

        if method == "register_summary":
            sdata = params.get("summary") or params
            summary = FunctionSummary.from_dict(sdata)
            self.summaries.register(summary)
            return {"registered": summary.name}

        if method == "shutdown":
            if self._stop_cb is not None:
                self._stop_cb()
            return {"shutting_down": True}

        raise RpcError("MethodNotFound", f"Unknown RPC method: {method!r}")

    def _handle_dump_function_ir(self, params: Dict[str, Any]) -> Dict[str, Any]:
        func_spec = params.get("func_ea")
        if func_spec is None:
            func_spec = params.get("func")
        if func_spec is None:
            raise RpcError("InvalidParams", "`func` or `func_ea` is required.")
        max_blocks = max(1, int(params.get("max_blocks", 128)))
        max_insns = max(1, int(params.get("max_insns_per_block", 128)))

        cf = self.ctx.get(func_spec)
        alias = AliasIndex(cf)
        numbered = self.ctx.get_pseudocode_window(
            cf, center_line=1, radius=len(cf.pseudocode_lines), max_lines=10000
        )

        lvars_out: List[Dict[str, Any]] = []
        for idx, lv in enumerate(cf.lvars):
            entry: Dict[str, Any] = {"idx": idx, "name": ""}
            try:
                entry["name"] = str(lv.name or "")
            except Exception:
                pass
            try:
                entry["width"] = int(lv.width)
            except Exception:
                entry["width"] = 0
            try:
                entry["is_arg"] = bool(lv.is_arg_var())
            except Exception:
                entry["is_arg"] = False
            try:
                entry["is_stk"] = bool(lv.is_stk_var())
            except Exception:
                entry["is_stk"] = False
            try:
                entry["type"] = str(lv.type())
            except Exception:
                entry["type"] = ""
            lvars_out.append(entry)

        blocks_out: List[Dict[str, Any]] = []
        total_blocks = int(cf.mba.qty) if cf.mba is not None else 0
        for i in range(min(total_blocks, max_blocks)):
            blk = cf.mba.get_mblock(i)
            if blk is None:
                continue
            try:
                preds = [int(p) for p in blk.predset]
            except Exception:
                preds = []
            try:
                succs = [int(s) for s in blk.succset]
            except Exception:
                succs = []
            insns_out: List[Dict[str, Any]] = []
            cur = blk.head
            count = 0
            while cur is not None and count < max_insns:
                try:
                    iea = int(cur.ea)
                    ea_str: Optional[str] = hex(iea) if iea != BADADDR else None
                except Exception:
                    ea_str = None
                try:
                    dstr = str(cur.dstr())
                except Exception:
                    dstr = ""
                insns_out.append({"ea": ea_str, "dstr": dstr})
                cur = cur.next
                count += 1
            blocks_out.append(
                {
                    "serial": int(blk.serial),
                    "preds": preds,
                    "succs": succs,
                    "insns": insns_out,
                    "truncated": cur is not None,
                }
            )

        return {
            "func_ea": hex(cf.func_ea),
            "func_name": cf.func_name,
            "pseudocode_lines": list(cf.pseudocode_lines),
            "pseudocode_text": numbered,
            "lvars": lvars_out,
            "address_taken_lvars": sorted(int(x) for x in alias.address_taken_lvars),
            "blocks": blocks_out,
            "blocks_truncated": total_blocks > max_blocks,
        }

    def _handle_apply_oracle(self, params: Dict[str, Any]) -> Dict[str, Any]:
        trace_id = str(params["trace_id"])
        node_id = str(params["node_id"])
        kind_str = str(params["obstacle_kind"])
        res_data = dict(params.get("resolution") or {})
        extra_depth = int(params.get("extra_depth", 2))

        graph = self._get_trace(trace_id)
        node = graph.nodes.get(node_id)
        if node is None:
            raise RpcError("NodeNotFound", f"Node {node_id!r} not in trace {trace_id!r}")

        target_kind = ObstacleKind(kind_str)
        expected_key = self.inter_tracer._build_obstacle_context(
            node, target_kind
        ).cache_key()

        def _on_icall(ctx: ObstacleContext) -> Optional[IndirectCallResolution]:
            if ctx.cache_key() != expected_key:
                return None
            return IndirectCallResolution(
                target_eas=[int(x) for x in res_data.get("target_eas", [])],
                target_names=[str(x) for x in res_data.get("target_names", [])],
                confidence=float(res_data.get("confidence", 0.0) or 0.0),
                reasoning=str(res_data.get("reasoning", "") or ""),
            )

        def _on_opaque(ctx: ObstacleContext) -> Optional[SummaryResolution]:
            if ctx.cache_key() != expected_key:
                return None
            sdict = res_data.get("summary")
            if not isinstance(sdict, dict):
                return None
            return SummaryResolution(
                summary=FunctionSummary.from_dict(sdict),
                confidence=float(res_data.get("confidence", 0.0) or 0.0),
                reasoning=str(res_data.get("reasoning", "") or ""),
            )

        validator = compat.resolve_func_ea if IN_IDA else None
        guarded = GuardedOracle(
            inner=CallbackOracle(
                on_indirect_call=_on_icall, on_opaque_call=_on_opaque
            ),
            max_calls=1,
            min_confidence=0.0,
            func_validator=validator,
        )
        oracle_tracer = InterProceduralTracer(
            ctx=self.ctx,
            summaries=self.summaries,
            oracle=guarded,
            config=InterTraceConfig(use_oracle=True),
            intra_tracer=self.intra_tracer,
        )
        oracle_tracer.expand_node(graph, node_id, extra_depth=extra_depth)
        out: Dict[str, Any] = {
            "trace_id": trace_id,
            "trace": graph.to_dict(),
            "obstacles": self._collect_obstacles(graph),
            "oracle_warnings": list(guarded.warnings),
        }
        if params.get("include_markdown"):
            out["markdown"] = graph.to_markdown()
        return out


def _write_ready_file(path_str: Optional[str], host: str, port: int) -> None:
    if not path_str:
        return
    ready_path = Path(path_str)
    ready_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ready_path.with_suffix(ready_path.suffix + ".tmp")
    payload = {
        "host": host,
        "port": port,
        "pid": os.getpid(),
        "ida_version": ".".join(str(x) for x in compat.get_ida_version()),
    }
    tmp_path.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(str(tmp_path), str(ready_path))


def main() -> int:
    try:
        args = _parse_args(_get_cli_argv())
        compat.require_ida()
        ida_auto.auto_wait()
        if not compat.init_hexrays():
            raise RuntimeError("Hex-Rays decompiler plugin is not available.")

        app = IdatWorkerApp(
            max_cache=args.max_cache,
            max_traces=args.max_traces,
            summaries_path=args.summaries,
        )
        server = NdjsonRpcServer(args.host, args.port, app.handle)
        app.set_stop_callback(server.request_stop)
        server.serve_forever(
            on_ready=lambda h, p: _write_ready_file(args.ready_file, h, p)
        )
        return 0
    except Exception:
        sys.stderr.write(traceback.format_exc() + "\n")
        return 1


if __name__ == "__main__":
    exit_code = main()
    if IN_IDA and ida_pro is not None:
        ida_pro.qexit(exit_code)
    sys.exit(exit_code)
