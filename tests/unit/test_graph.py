"""Unit tests for TraceGraph schema, deduplication, and rendering."""

from __future__ import annotations

import json

from bintracer.model.graph import (
    EdgeRelation,
    GuardCondition,
    NodeKind,
    Provenance,
    TerminationReason,
    TraceGraph,
)


def test_trace_graph_build_dedup_and_serialization() -> None:
    g = TraceGraph(query={"kind": "call_arg", "func": "foo", "arg_idx": 0})
    anchor = g.add_node(
        kind=NodeKind.ANCHOR,
        func_ea=0x401000,
        func_name="foo",
        insn_ea=0x401050,
        pseudocode_line=12,
        pseudocode="sink_consume(v3);",
        micro_op="call sink_consume",
        location="sink_consume.arg[0] (v3)",
    )
    assert g.root_id == anchor.node_id

    param = g.add_node(
        kind=NodeKind.PARAM,
        func_ea=0x401000,
        func_name="foo",
        insn_ea=0x401000,
        pseudocode_line=1,
        pseudocode="void foo(int a1)",
        micro_op="param",
        location="a1",
        termination_reason=TerminationReason.PARAM,
        metadata={"arg_idx": 0, "param_name": "a1"},
    )

    guard1 = GuardCondition(
        ea=0x401020,
        pseudocode_line=5,
        pseudocode="if ( a1 <= 256 )",
        opcode="jle a1, 0x100",
        taken=True,
    )
    guard2 = GuardCondition(
        ea=0x401020,
        pseudocode_line=5,
        pseudocode="if ( a1 <= 256 )",
        opcode="jle a1, 0x100",
        taken=True,
    )

    e1 = g.add_edge(
        param.node_id,
        anchor.node_id,
        EdgeRelation.DATA_DEP,
        provenance=Provenance.STATIC_EXACT,
        confidence=0.8,
        guards=[guard1],
    )
    e2 = g.add_edge(
        param.node_id,
        anchor.node_id,
        EdgeRelation.DATA_DEP,
        provenance=Provenance.STATIC_EXACT,
        confidence=1.0,
        guards=[guard2],
    )
    assert e1 is e2
    assert len(g.edges) == 1
    assert len(e1.guards) == 1
    assert e1.confidence == 1.0

    leaves = g.leaf_nodes()
    assert [n.node_id for n in leaves] == [param.node_id]

    payload = json.loads(g.to_json())
    assert payload["root_id"] == anchor.node_id
    assert payload["leaves"] == [param.node_id]
    assert payload["nodes"][0]["func_ea"] == "0x401000"
    assert payload["edges"][0]["guards"][0]["ea"] == "0x401020"

    md = g.to_markdown()
    assert "foo:0x401050" in md
    assert "[TERM:param]" in md
    assert "if ( a1 <= 256 )" in md
