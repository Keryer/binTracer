"""Pure-Python unit tests for M3 static indirect-call, vtable/ops-table, and callback resolution."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from bintracer.core.icall import (
    FunctionTable,
    FunctionTableIndex,
    IndirectCallerSite,
    _demangle_or_clean_table_hint,
)
from bintracer.core.inter import InterProceduralTracer, InterTraceConfig
from bintracer.core.oracle import (
    CallbackOracle,
    IndirectCallResolution,
    ObstacleContext,
)
from bintracer.model.graph import (
    EdgeRelation,
    NodeKind,
    Provenance,
    TerminationReason,
    TraceGraph,
    TraceNode,
)


def _link(
    graph: TraceGraph,
    node: TraceNode,
    parent_node_id: Optional[str],
    parent_relation: EdgeRelation,
    parent_provenance: Provenance,
    parent_confidence: float,
) -> None:
    if parent_node_id is not None:
        graph.add_edge(
            node.node_id,
            parent_node_id,
            parent_relation,
            provenance=parent_provenance,
            confidence=parent_confidence,
        )


def test_demangle_vtable_and_function_table_index() -> None:
    assert _demangle_or_clean_table_hint("_ZTV7Derived") == (True, "Derived")
    assert _demangle_or_clean_table_hint("_ZTVN3net10HttpParserE") == (
        True,
        "net::HttpParser",
    )
    assert _demangle_or_clean_table_hint("??_7PacketDecoder@@6B@") == (
        True,
        "PacketDecoder",
    )
    assert _demangle_or_clean_table_hint("g_uart_ops") == (False, "g_uart_ops")

    idx = FunctionTableIndex()
    idx.register_table(
        FunctionTable(
            base_ea=0x500010,
            symbol_ea=0x500000,
            name="_ZTV7Derived",
            slots={
                0x00: (0x402000, "Derived_init", False),
                0x08: (0x402100, "Derived_parse", False),
            },
            is_vtable=True,
            type_hint="Derived",
        )
    )
    idx.register_table(
        FunctionTable(
            base_ea=0x501000,
            symbol_ea=0x501000,
            name="g_route_table",
            slots={
                0x08: (0x403000, "route_login", False),
                0x18: (0x403100, "route_upload", False),
                0x28: (0x403200, "route_logout", False),
            },
            is_vtable=False,
            type_hint="RouteEntry",
        )
    )

    # Exact base + slot resolution (including symbol_ea offset translation)
    assert idx.resolve_table_slot(0x500010, 0x08) == (0x402100, "Derived_parse", False)
    assert idx.resolve_table_slot(0x500000, 0x18) == (0x402100, "Derived_parse", False)

    # Type-hinted slot matching
    hits = idx.match_tables_by_slot(slot_offset=0x08, type_hint="Derived")
    assert len(hits) == 1
    assert hits[0].target_ea == 0x402100
    assert hits[0].resolution_kind == "vtable_heuristic"

    # Struct-array dispatch enumeration: stride=0x10, handler at field_offset=0x08
    disp = idx.enumerate_dispatch_table(
        base_ea=0x501000, stride=0x10, field_offset=0x08
    )
    assert [c.target_name for c in disp] == [
        "route_login",
        "route_upload",
        "route_logout",
    ]
    assert [c.table_index for c in disp] == [0, 1, 2]


def test_self_bootstrapping_context_sensitive_higher_order_callback() -> None:
    """`good_caller -> run_cb(cb_pass, tainted)` resolves `cb(arg)` without leaking `bad_caller`."""

    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        kind = query["kind"]
        fea = int(query.get("func_ea", 0))
        cea = int(query.get("call_ea", 0) or 0)

        # 1. Start in good_caller (0x1000): `r = run_cb(cb_pass, x); sink(r);`
        if kind == "call_arg" and fea == 0x1000 and query.get("callee") == "sink":
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="good_caller",
                insn_ea=0x1040,
                pseudocode_line=5,
                pseudocode="sink(r);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            call_wrap = graph.add_node(
                kind=NodeKind.CALL_RET,
                func_ea=0x1000,
                func_name="good_caller",
                insn_ea=0x1020,
                pseudocode_line=4,
                pseudocode="r = run_cb(cb_pass, x);",
                micro_op="call run_cb",
                location="run_cb()",
                termination_reason=TerminationReason.CALL_BOUNDARY,
                metadata={
                    "callee": "run_cb",
                    "callee_ea": "0x2000",
                    "call_ea": "0x1020",
                    "call_kind": "ret",
                },
            )
            graph.add_edge(call_wrap.node_id, root.node_id, EdgeRelation.CALL_RET)
            return [call_wrap]

        # 2. Inside run_cb (0x2000): `return cb(arg);` at 0x2018
        if kind == "return" and fea == 0x2000:
            ic = graph.add_node(
                kind=NodeKind.INDIRECT_CALL,
                func_ea=0x2000,
                func_name="run_cb",
                insn_ea=0x2018,
                pseudocode_line=2,
                pseudocode="return cb(arg);",
                micro_op="icall rdi",
                location="cb()",
                termination_reason=TerminationReason.UNRESOLVED_INDIRECT_CALL,
                metadata={"call_ea": "0x2018", "call_kind": "ret"},
            )
            _link(graph, ic, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [ic]

        # 3. Stage 1 `call_target` inside run_cb (0x2000) -> `cb` is PARAM(0)!
        if kind == "call_target" and fea == 0x2000 and not query.get("peel_outer_load"):
            root_ct = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x2000,
                func_name="run_cb",
                insn_ea=0x2018,
                pseudocode_line=2,
                pseudocode="return cb(arg);",
                micro_op="icall rdi",
                location="icall_target(cb)",
            )
            p_cb = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x2000,
                func_name="run_cb",
                insn_ea=0x2000,
                pseudocode_line=1,
                pseudocode="int run_cb(fn_t cb, int arg)",
                micro_op="param",
                location="cb",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "cb"},
            )
            graph.add_edge(p_cb.node_id, root_ct.node_id, EdgeRelation.DATA_DEP)
            return [p_cb]

        # 4. Context-sensitive caller argument lookups in good_caller (0x1000 @ 0x1020)
        if kind == "call_arg" and fea == 0x1000 and cea == 0x1020:
            aidx = int(query["arg_idx"])
            if aidx == 0:
                fp_leaf = graph.add_node(
                    kind=NodeKind.CONSTANT,
                    func_ea=0x1000,
                    func_name="good_caller",
                    insn_ea=0x1020,
                    pseudocode_line=4,
                    pseudocode="r = run_cb(cb_pass, x);",
                    micro_op="&cb_pass",
                    location="&cb_pass",
                    termination_reason=TerminationReason.CONSTANT,
                    metadata={
                        "value": "cb_pass",
                        "func_ptr_ea": "0x3000",
                        "func_ptr_name": "cb_pass",
                    },
                )
                _link(graph, fp_leaf, parent_node_id, parent_relation, parent_provenance, parent_confidence)
                return [fp_leaf]
            if aidx == 1:
                src = graph.add_node(
                    kind=NodeKind.TAINT_SOURCE,
                    func_ea=0x1000,
                    func_name="good_caller",
                    insn_ea=0x1010,
                    pseudocode_line=3,
                    pseudocode="x = atoi(getenv('IN'));",
                    micro_op="call getenv",
                    location="getenv()",
                    termination_reason=TerminationReason.TAINT_SOURCE,
                )
                _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
                return [src]

        # 5. Inside `run_cb` at icall 0x2018: arg[0] is `arg` -> PARAM(1) of `run_cb`!
        if kind == "call_arg" and fea == 0x2000 and cea == 0x2018:
            p_arg = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x2000,
                func_name="run_cb",
                insn_ea=0x2000,
                pseudocode_line=1,
                pseudocode="int run_cb(fn_t cb, int arg)",
                micro_op="param",
                location="arg",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 1, "param_name": "arg"},
            )
            _link(graph, p_arg, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [p_arg]

        # 6. Target callback `cb_pass` (0x3000) returns its PARAM(0)
        if kind == "return" and fea == 0x3000:
            p0 = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x3000,
                func_name="cb_pass",
                insn_ea=0x3000,
                pseudocode_line=1,
                pseudocode="int cb_pass(int v)",
                micro_op="param",
                location="v",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "v"},
            )
            _link(graph, p0, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [p0]

        if fea in (0x9000, 0x9999):
            raise AssertionError("Leaked into unrelated caller/callback!")
        return []

    tracer = InterProceduralTracer(
        intra_runner=runner,
        caller_finder=lambda fea: [(0x1000, 0x1020), (0x9000, 0x9020)] if fea == 0x2000 else [],
        config=InterTraceConfig(max_depth=5, use_oracle=False),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "callee": "sink", "arg_idx": 0})
    leaves = graph.leaf_nodes()
    assert len(leaves) == 1
    assert leaves[0].termination_reason == TerminationReason.TAINT_SOURCE
    assert any(
        e.relation == EdgeRelation.ICALL_TARGET and e.provenance == Provenance.STATIC_EXACT
        for e in graph.edges
    )
    assert graph.stats["oracle"]["calls_made"] == 0


def test_two_level_vtable_dataflow_resolution() -> None:
    """`obj->vptr->parse(buf)` peels outer `+0x08` load, traces `obj->vptr` to `_ZTV7Derived+0x10`."""
    tbl_idx = FunctionTableIndex()
    tbl_idx.register_table(
        FunctionTable(
            base_ea=0x600010,
            symbol_ea=0x600000,
            name="_ZTV7Derived",
            slots={0x08: (0x405000, "Derived_parse", False)},
            is_vtable=True,
            type_hint="Derived",
        )
    )

    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        kind = query["kind"]
        fea = int(query.get("func_ea", 0))

        if kind == "call_arg" and fea == 0x1000:
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="handle",
                insn_ea=0x1060,
                pseudocode_line=6,
                pseudocode="sink(res);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            ic = graph.add_node(
                kind=NodeKind.INDIRECT_CALL,
                func_ea=0x1000,
                func_name="handle",
                insn_ea=0x1040,
                pseudocode_line=5,
                pseudocode="res = (*(*obj + 8))(obj);",
                micro_op="icall rax",
                location="vfunc()",
                termination_reason=TerminationReason.UNRESOLVED_INDIRECT_CALL,
                metadata={"call_ea": "0x1040", "call_kind": "ret"},
            )
            graph.add_edge(ic.node_id, root.node_id, EdgeRelation.DATA_DEP)
            return [ic]

        # Stage 1 direct `call_target` cannot find writer for 2-level `*(*(obj)+8)`
        if kind == "call_target" and fea == 0x1000 and not query.get("peel_outer_load"):
            root_ct = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="handle",
                insn_ea=0x1040,
                pseudocode_line=5,
                pseudocode="res = (*(*obj + 8))(obj);",
                micro_op="icall rax",
                location="icall_target",
            )
            nw = graph.add_node(
                kind=NodeKind.NO_WRITER_FOUND,
                func_ea=0x1000,
                func_name="handle",
                insn_ea=0x1000,
                pseudocode_line=None,
                pseudocode="",
                micro_op="entry",
                location="*(*(obj)+8)",
                termination_reason=TerminationReason.NO_WRITER_FOUND,
            )
            graph.add_edge(nw.node_id, root_ct.node_id, EdgeRelation.MEM_LOAD)
            return [nw]

        # Stage 2 peeled `call_target` traces `*(obj + 0)` back to constructor store `&_ZTV7Derived + 0x10`
        if kind == "call_target" and fea == 0x1000 and query.get("peel_outer_load"):
            root_p = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="handle",
                insn_ea=0x1038,
                pseudocode_line=5,
                pseudocode="res = (*(*obj + 8))(obj);",
                micro_op="ldx",
                location="table_ptr(*obj)+0x8",
                metadata={"slot_offset": 8, "udt_hint": "Base"},
            )
            vt_const = graph.add_node(
                kind=NodeKind.CONSTANT,
                func_ea=0x0F00,
                func_name="Derived_ctor",
                insn_ea=0x0F10,
                pseudocode_line=2,
                pseudocode="*this = &_ZTV7Derived + 2;",
                micro_op="stx",
                location="&_ZTV7Derived+0x10",
                termination_reason=TerminationReason.CONSTANT,
                metadata={"value": "0x600010", "global_ptr_ea": "0x600010"},
            )
            graph.add_edge(vt_const.node_id, root_p.node_id, EdgeRelation.MEM_STORE)
            return [vt_const]

        if kind == "return" and fea == 0x405000:
            src = graph.add_node(
                kind=NodeKind.TAINT_SOURCE,
                func_ea=0x405000,
                func_name="Derived_parse",
                insn_ea=0x405020,
                pseudocode_line=3,
                pseudocode="return recv_byte();",
                micro_op="call recv",
                location="recv()",
                termination_reason=TerminationReason.TAINT_SOURCE,
            )
            _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [src]

        return []

    tracer = InterProceduralTracer(
        intra_runner=runner,
        table_index=tbl_idx,
        config=InterTraceConfig(max_depth=4, use_oracle=False),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "arg_idx": 0})
    leaves = graph.leaf_nodes()
    assert len(leaves) == 1
    assert leaves[0].termination_reason == TerminationReason.TAINT_SOURCE
    assert any(
        n.metadata.get("icall_resolution") == "vtable_dataflow"
        for n in graph.nodes.values()
    )


def test_dispatch_table_enumeration_and_overflow_to_oracle_hints() -> None:
    """Oversized dispatch table delegates verified IDB candidates to GuardedOracle hints."""
    tbl_idx = FunctionTableIndex()
    tbl_idx.register_table(
        FunctionTable(
            base_ea=0x700000,
            symbol_ea=0x700000,
            name="g_cmd_table",
            slots={
                0x00: (0x4100, "cmd_nop", False),
                0x08: (0x4200, "cmd_echo", False),
                0x10: (0x4300, "cmd_exec_taint", False),
            },
        )
    )

    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        kind = query["kind"]
        fea = int(query.get("func_ea", 0))
        if kind == "call_arg" and fea == 0x1000:
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="dispatch",
                insn_ea=0x1050,
                pseudocode_line=5,
                pseudocode="sink(r);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            ic = graph.add_node(
                kind=NodeKind.INDIRECT_CALL,
                func_ea=0x1000,
                func_name="dispatch",
                insn_ea=0x1030,
                pseudocode_line=4,
                pseudocode="r = g_cmd_table[id](pkt);",
                micro_op="icall rax",
                location="g_cmd_table[id]()",
                termination_reason=TerminationReason.UNRESOLVED_INDIRECT_CALL,
                metadata={"call_ea": "0x1030", "call_kind": "ret"},
            )
            graph.add_edge(ic.node_id, root.node_id, EdgeRelation.DATA_DEP)
            return [ic]
        if kind == "return" and fea == 0x4300:
            src = graph.add_node(
                kind=NodeKind.TAINT_SOURCE,
                func_ea=0x4300,
                func_name="cmd_exec_taint",
                insn_ea=0x4310,
                pseudocode_line=2,
                pseudocode="return getenv('CMD');",
                micro_op="call getenv",
                location="getenv()",
                termination_reason=TerminationReason.TAINT_SOURCE,
            )
            _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [src]
        if kind == "return" and fea in (0x4100, 0x4200):
            c = graph.add_node(
                kind=NodeKind.CONSTANT,
                func_ea=fea,
                func_name=f"cmd_{fea:x}",
                insn_ea=fea,
                pseudocode_line=2,
                pseudocode="return 0;",
                micro_op="mov 0",
                location="0",
                termination_reason=TerminationReason.CONSTANT,
                metadata={"value": 0},
            )
            _link(graph, c, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [c]
        return []

    # 1. Pure static within budget (max_icall_targets=4 >= 3) -> expands all 3 entries statically
    static_tracer = InterProceduralTracer(
        intra_runner=runner,
        table_index=tbl_idx,
        dispatch_inspector=lambda _fea, _cea: (0x700000, 8, 0),
        config=InterTraceConfig(max_depth=3, max_icall_targets=4, use_oracle=False),
    )
    g_static = static_tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "arg_idx": 0})
    terms = {l.termination_reason for l in g_static.leaf_nodes()}
    assert TerminationReason.TAINT_SOURCE in terms
    assert TerminationReason.CONSTANT in terms

    # 2. Overflow (max_icall_targets=2 < 3) with Oracle -> passes verified static_candidates in hints!
    seen_hints: List[Dict[str, Any]] = []

    def _on_icall(octx: ObstacleContext) -> IndirectCallResolution:
        seen_hints.extend(octx.hints.get("static_candidates", []))
        return IndirectCallResolution(
            target_eas=[0x4300],
            target_names=["cmd_exec_taint"],
            confidence=0.92,
            reasoning="picked cmd_exec_taint from static_candidates",
        )

    oracle_tracer = InterProceduralTracer(
        intra_runner=runner,
        table_index=tbl_idx,
        dispatch_inspector=lambda _fea, _cea: (0x700000, 8, 0),
        oracle=CallbackOracle(on_indirect_call=_on_icall),
        config=InterTraceConfig(max_depth=3, max_icall_targets=2, use_oracle=True),
    )
    g_oracle = oracle_tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "arg_idx": 0})
    assert len(seen_hints) == 3
    assert {h["name"] for h in seen_hints} == {
        "cmd_nop",
        "cmd_echo",
        "cmd_exec_taint",
    }
    leaves_o = g_oracle.leaf_nodes()
    assert len(leaves_o) == 1
    assert leaves_o[0].termination_reason == TerminationReason.TAINT_SOURCE


def test_reverse_callback_caller_discovery_with_wrapper_frame() -> None:
    """Tracing upward from callback `on_msg(buf)` PARAM traverses wrapper ONLY back to registering caller."""

    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        kind = query["kind"]
        fea = int(query.get("func_ea", 0))
        cea = int(query.get("call_ea", 0) or 0)

        # Start inside callback `on_msg` (0x5000): `sink(buf)` -> `buf` is PARAM(0)
        if kind == "call_arg" and fea == 0x5000:
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x5000,
                func_name="on_msg",
                insn_ea=0x5020,
                pseudocode_line=3,
                pseudocode="sink(buf);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            p = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x5000,
                func_name="on_msg",
                insn_ea=0x5000,
                pseudocode_line=1,
                pseudocode="void on_msg(char *buf)",
                micro_op="param",
                location="buf",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "buf"},
            )
            graph.add_edge(p.node_id, root.node_id, EdgeRelation.CALL_ARG)
            return [p]

        # Wrapper `dispatch_wrapper(cb, payload)` (0x4000) calls `cb(payload)` at 0x4018
        if kind == "call_arg" and fea == 0x4000 and cea == 0x4018:
            p_pay = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x4000,
                func_name="dispatch_wrapper",
                insn_ea=0x4000,
                pseudocode_line=1,
                pseudocode="void dispatch_wrapper(cb_t cb, char *payload)",
                micro_op="param",
                location="payload",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 1, "param_name": "payload"},
            )
            _link(graph, p_pay, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [p_pay]

        # Outer caller `good_entry` (0x1000) calls `dispatch_wrapper(on_msg, getenv('BODY'))` at 0x1030
        if kind == "call_arg" and fea == 0x1000 and cea == 0x1030 and int(query["arg_idx"]) == 1:
            src = graph.add_node(
                kind=NodeKind.TAINT_SOURCE,
                func_ea=0x1000,
                func_name="good_entry",
                insn_ea=0x1015,
                pseudocode_line=2,
                pseudocode="body = getenv('BODY');",
                micro_op="call getenv",
                location="getenv()",
                termination_reason=TerminationReason.TAINT_SOURCE,
            )
            _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [src]

        if fea == 0x8888:
            raise AssertionError("Leaked into unrelated wrapper caller 0x8888!")
        return []

    cb_site = IndirectCallerSite(
        caller_func_ea=0x4000,
        call_ea=0x4018,
        wrapper_frame=(0x1000, 0x1030, 0x4000),
        provenance=Provenance.STATIC_EXACT,
        confidence=0.95,
        resolution_kind="callback_wrapper_arg",
    )

    tracer = InterProceduralTracer(
        intra_runner=runner,
        caller_finder=lambda fea: [(0x1000, 0x1030), (0x8888, 0x8830)] if fea == 0x4000 else [],
        callback_finder=lambda fea: [cb_site] if fea == 0x5000 else [],
        config=InterTraceConfig(max_depth=4, use_oracle=False),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x5000, "arg_idx": 0})
    leaves = graph.leaf_nodes()
    assert len(leaves) == 1
    assert leaves[0].termination_reason == TerminationReason.TAINT_SOURCE
