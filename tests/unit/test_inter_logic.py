"""Pure-Python unit tests for CallStack and InterProceduralTracer scheduling."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from bintracer.core.inter import (
    CallFrame,
    CallStack,
    InterProceduralTracer,
    InterTraceConfig,
)
from bintracer.core.oracle import (
    CallbackOracle,
    IndirectCallResolution,
    ObstacleContext,
    ObstacleKind,
    SummaryResolution,
)
from bintracer.core.summaries import FunctionSummary
from bintracer.model.graph import (
    EdgeRelation,
    NodeKind,
    Provenance,
    TerminationReason,
    TraceGraph,
    TraceNode,
)


def test_callstack_push_pop_and_recursion() -> None:
    s0 = CallStack()
    assert s0.depth == 0
    assert s0.top is None

    f1 = CallFrame(caller_ea=0x1000, call_ea=0x1020, call_node_id="n1", callee_ea=0x2000)
    f2 = CallFrame(caller_ea=0x2000, call_ea=0x2040, call_node_id="n2", callee_ea=0x3000)
    s1 = s0.push(f1)
    s2 = s1.push(f2)

    assert s2.depth == 2
    assert s2.top == f2
    assert s2.contains_callee(0x2000)
    assert s2.contains_callee(0x3000)
    assert not s2.contains_callee(0x4000)

    popped, rem = s2.pop()
    assert popped == f2
    assert rem == s1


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


def test_context_sensitivity_does_not_leak_unrelated_callers() -> None:
    """good_caller -> helper -> sink MUST return ONLY to good_caller, NOT bad_caller."""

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

        # Initial query in good_caller (0x1000) calls helper (0x2000)
        if kind == "call_arg" and fea == 0x1000 and query.get("callee") == "sink":
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="good_caller",
                insn_ea=0x1050,
                pseudocode_line=5,
                pseudocode="sink(v);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            cret = graph.add_node(
                kind=NodeKind.CALL_RET,
                func_ea=0x1000,
                func_name="good_caller",
                insn_ea=0x1030,
                pseudocode_line=4,
                pseudocode="v = helper(x);",
                micro_op="call helper",
                location="helper()",
                termination_reason=TerminationReason.CALL_BOUNDARY,
                metadata={
                    "callee": "helper",
                    "callee_ea": "0x2000",
                    "call_ea": "0x1030",
                    "call_kind": "ret",
                },
            )
            graph.add_edge(cret.node_id, root.node_id, EdgeRelation.CALL_RET)
            return [cret]

        # Helper (0x2000) returns arg0
        if kind == "return" and fea == 0x2000:
            p = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x2000,
                func_name="helper",
                insn_ea=0x2000,
                pseudocode_line=1,
                pseudocode="int helper(int a1)",
                micro_op="param",
                location="a1",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "a1"},
            )
            _link(graph, p, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [p]

        # Context-sensitive pop back into good_caller (0x1000) at 0x1030 -> recv taint
        if kind == "call_arg" and fea == 0x1000 and int(query.get("call_ea", 0)) == 0x1030:
            src = graph.add_node(
                kind=NodeKind.TAINT_SOURCE,
                func_ea=0x1000,
                func_name="good_caller",
                insn_ea=0x1010,
                pseudocode_line=2,
                pseudocode="x = recv_int();",
                micro_op="call recv",
                location="recv()",
                termination_reason=TerminationReason.TAINT_SOURCE,
            )
            _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [src]

        # Unrelated caller (0x9000) must NEVER be visited!
        if fea == 0x9000:
            raise AssertionError("Context-insensitive leakage into unrelated bad_caller 0x9000!")

        return []

    tracer = InterProceduralTracer(
        intra_runner=runner,
        caller_finder=lambda fea: [(0x1000, 0x1030), (0x9000, 0x9030)] if fea == 0x2000 else [],
        config=InterTraceConfig(max_depth=4),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "callee": "sink", "arg_idx": 0})
    leaves = graph.leaf_nodes()
    assert len(leaves) == 1
    assert leaves[0].termination_reason == TerminationReason.TAINT_SOURCE
    assert all(n.func_ea != 0x9000 for n in graph.nodes.values())


def test_upward_caller_fanout_and_max_depth_expand_node() -> None:
    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        fea = int(query.get("func_ea", 0))
        if fea == 0x3000:
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x3000,
                func_name="leaf_sink",
                insn_ea=0x3020,
                pseudocode_line=3,
                pseudocode="sink(a1);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            p = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x3000,
                func_name="leaf_sink",
                insn_ea=0x3000,
                pseudocode_line=1,
                pseudocode="void leaf_sink(int a1)",
                micro_op="param",
                location="a1",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "a1"},
            )
            graph.add_edge(p.node_id, root.node_id, EdgeRelation.CALL_ARG)
            return [p]
        if fea == 0x2000:
            p = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=0x2000,
                func_name="mid_fn",
                insn_ea=0x2000,
                pseudocode_line=1,
                pseudocode="void mid_fn(int a1)",
                micro_op="param",
                location="a1",
                termination_reason=TerminationReason.PARAM,
                metadata={"arg_idx": 0, "param_name": "a1"},
            )
            _link(graph, p, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [p]
        if fea == 0x1000:
            c = graph.add_node(
                kind=NodeKind.CONSTANT,
                func_ea=0x1000,
                func_name="top_fn",
                insn_ea=0x1010,
                pseudocode_line=2,
                pseudocode="mid_fn(42);",
                micro_op="mov 42",
                location="42",
                termination_reason=TerminationReason.CONSTANT,
                metadata={"value": 42},
            )
            _link(graph, c, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [c]
        return []

    callers = {0x3000: [(0x2000, 0x2020)], 0x2000: [(0x1000, 0x1020)]}
    tracer = InterProceduralTracer(
        intra_runner=runner,
        caller_finder=lambda fea: callers.get(fea, []),
        config=InterTraceConfig(max_depth=1),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x3000, "arg_idx": 0})
    leaves = graph.leaf_nodes()
    assert len(leaves) == 1
    assert leaves[0].termination_reason == TerminationReason.MAX_DEPTH
    assert leaves[0].func_ea == 0x2000
    assert leaves[0].metadata.get("expandable") is True

    # Incrementally expand the MAX_DEPTH node by 1 more hop -> reaches CONSTANT 42!
    tracer.expand_node(graph, leaves[0].node_id, extra_depth=1)
    leaves2 = graph.leaf_nodes()
    assert len(leaves2) == 1
    assert leaves2[0].termination_reason == TerminationReason.CONSTANT
    assert leaves2[0].metadata["value"] == 42


def test_recursion_cycle_and_oracle_icall_and_opaque() -> None:
    def runner(
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        node_budget: int,
    ) -> List[TraceNode]:
        fea = int(query.get("func_ea", 0))
        kind = query["kind"]

        # Start: 0x1000 calls icall + self-recursive callee + opaque call
        if fea == 0x1000 and kind == "call_arg":
            root = graph.add_node(
                kind=NodeKind.ANCHOR,
                func_ea=0x1000,
                func_name="entry",
                insn_ea=0x1090,
                pseudocode_line=9,
                pseudocode="sink(x);",
                micro_op="call sink",
                location="sink.arg[0]",
            )
            ic = graph.add_node(
                kind=NodeKind.INDIRECT_CALL,
                func_ea=0x1000,
                func_name="entry",
                insn_ea=0x1040,
                pseudocode_line=4,
                pseudocode="v = cb(y);",
                micro_op="icall rbx",
                location="cb()",
                termination_reason=TerminationReason.UNRESOLVED_INDIRECT_CALL,
                metadata={"call_ea": "0x1040", "call_kind": "ret"},
            )
            rec = graph.add_node(
                kind=NodeKind.CALL_RET,
                func_ea=0x1000,
                func_name="entry",
                insn_ea=0x1050,
                pseudocode_line=5,
                pseudocode="r = rec_fn(n);",
                micro_op="call rec_fn",
                location="rec_fn()",
                termination_reason=TerminationReason.CALL_BOUNDARY,
                metadata={"callee": "rec_fn", "callee_ea": "0x5000", "call_ea": "0x1050", "call_kind": "ret"},
            )
            opq = graph.add_node(
                kind=NodeKind.OPAQUE_CALL,
                func_ea=0x1000,
                func_name="entry",
                insn_ea=0x1060,
                pseudocode_line=6,
                pseudocode="z = custom_src();",
                micro_op="call custom_src",
                location="custom_src()",
                termination_reason=TerminationReason.OPAQUE_CALL,
                metadata={"callee": "custom_src", "callee_ea": "0x6000", "call_ea": "0x1060", "call_kind": "ret"},
            )
            graph.add_edge(ic.node_id, root.node_id, EdgeRelation.DATA_DEP)
            graph.add_edge(rec.node_id, root.node_id, EdgeRelation.DATA_DEP)
            graph.add_edge(opq.node_id, root.node_id, EdgeRelation.DATA_DEP)
            return [ic, rec, opq]

        # Oracle resolved icall target 0x4000 -> TAINT_SOURCE
        if fea == 0x4000 and kind == "return":
            src = graph.add_node(
                kind=NodeKind.TAINT_SOURCE,
                func_ea=0x4000,
                func_name="cb_impl",
                insn_ea=0x4010,
                pseudocode_line=2,
                pseudocode="return getenv('USER');",
                micro_op="call getenv",
                location="getenv()",
                provenance=Provenance.STATIC_SUMMARY,
                termination_reason=TerminationReason.TAINT_SOURCE,
            )
            _link(graph, src, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [src]

        # Self-recursive function 0x5000
        if fea == 0x5000 and kind == "return":
            r = graph.add_node(
                kind=NodeKind.CALL_RET,
                func_ea=0x5000,
                func_name="rec_fn",
                insn_ea=0x5010,
                pseudocode_line=2,
                pseudocode="return rec_fn(n - 1);",
                micro_op="call rec_fn",
                location="rec_fn()",
                termination_reason=TerminationReason.CALL_BOUNDARY,
                metadata={"callee": "rec_fn", "callee_ea": "0x5000", "call_ea": "0x5010", "call_kind": "ret"},
            )
            _link(graph, r, parent_node_id, parent_relation, parent_provenance, parent_confidence)
            return [r]

        return []

    oracle = CallbackOracle(
        on_indirect_call=lambda _c: IndirectCallResolution(
            target_eas=[0x4000], target_names=["cb_impl"], confidence=0.9, reasoning="vtable"
        ),
        on_opaque_call=lambda c: SummaryResolution(
            summary=FunctionSummary(name=c.callee_name, ret_is_source=True),
            confidence=0.95,
            reasoning="reads external input",
        ),
    )

    tracer = InterProceduralTracer(
        oracle=oracle,
        intra_runner=runner,
        context_builder=lambda n, k: ObstacleContext(
            kind=k,
            func_ea=n.func_ea,
            func_name=n.func_name,
            insn_ea=n.insn_ea,
            pseudocode_snippet=n.pseudocode,
            micro_op=n.micro_op,
            target_expr=n.location,
            callee_name=str(n.metadata.get("callee") or ""),
        ),
        config=InterTraceConfig(max_depth=4),
    )
    graph = tracer.trace({"kind": "call_arg", "func_ea": 0x1000, "arg_idx": 0})
    terms = {n.termination_reason for n in graph.leaf_nodes()}
    assert TerminationReason.TAINT_SOURCE in terms
    assert TerminationReason.CYCLE in terms
    assert any(e.provenance == Provenance.AGENT_ORACLE for e in graph.edges)
