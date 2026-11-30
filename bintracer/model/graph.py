"""Pure-Python trace graph schema and serialization for binTracer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, List, Optional, Tuple


class Provenance(str, Enum):
    """How a trace node or edge was derived."""

    STATIC_EXACT = "static_exact"
    STATIC_MAY_ALIAS = "static_may_alias"
    STATIC_SUMMARY = "static_summary"
    STATIC_RODATA = "static_rodata"
    AGENT_ORACLE = "agent_oracle"


class NodeKind(str, Enum):
    """Semantic classification of a node in a backward/forward trace graph."""

    ANCHOR = "anchor"
    ASSIGN = "assign"
    CAST = "cast"
    ARITH = "arith"
    MEM_LOAD = "mem_load"
    MEM_WRITE = "mem_write"
    CALL_RET = "call_ret"
    CALL_OUTPARAM = "call_outparam"
    SUMMARY_PROPAGATION = "summary_propagation"
    PARAM = "param"
    GLOBAL_READ = "global_read"
    GLOBAL_WRITE = "global_write"
    CONSTANT = "constant"
    TAINT_SOURCE = "taint_source"
    INDIRECT_CALL = "indirect_call"
    OPAQUE_CALL = "opaque_call"
    NO_WRITER_FOUND = "no_writer_found"
    CYCLE = "cycle"
    TRUNCATED = "truncated"


class EdgeRelation(str, Enum):
    """Relationship between an upstream source node and downstream consumer node."""

    DATA_DEP = "data_dep"
    MEM_STORE = "mem_store"
    MEM_LOAD = "mem_load"
    CALL_ARG = "call_arg"
    CALL_RET = "call_ret"
    OUT_PARAM = "out_param"
    SUMMARY = "summary"
    PHI = "phi"
    ICALL_TARGET = "icall_target"


class TerminationReason(str, Enum):
    """Explicit reason why tracing stopped at a leaf node."""

    TAINT_SOURCE = "taint_source"
    CONSTANT = "constant"
    PARAM = "param"
    GLOBAL_ENTRY = "global_entry"
    CALL_BOUNDARY = "call_boundary"
    OPAQUE_CALL = "opaque_call"
    UNRESOLVED_INDIRECT_CALL = "unresolved_indirect_call"
    NO_WRITER_FOUND = "no_writer_found"
    CYCLE = "cycle"
    MAX_NODES = "max_nodes"
    MAX_DEPTH = "max_depth"


def _fmt_ea(ea: Optional[int]) -> Optional[str]:
    if ea is None:
        return None
    return hex(int(ea))


@dataclass
class GuardCondition:
    """Path constraint / branch check guarding a traced edge."""

    ea: Optional[int]
    pseudocode_line: Optional[int]
    pseudocode: str
    opcode: str
    taken: bool
    description: str = ""

    def key(self) -> Tuple[Optional[int], str, bool]:
        return (self.ea, self.opcode, self.taken)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ea": _fmt_ea(self.ea),
            "pseudocode_line": self.pseudocode_line,
            "pseudocode": self.pseudocode,
            "opcode": self.opcode,
            "taken": self.taken,
            "description": self.description,
        }


@dataclass
class TraceNode:
    """Single data-flow step, source, or boundary in the trace graph."""

    node_id: str
    kind: NodeKind
    func_ea: int
    func_name: str
    insn_ea: Optional[int]
    pseudocode_line: Optional[int]
    pseudocode: str
    micro_op: str
    location: str
    provenance: Provenance = Provenance.STATIC_EXACT
    confidence: float = 1.0
    termination_reason: Optional[TerminationReason] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind.value,
            "func_ea": _fmt_ea(self.func_ea),
            "func_name": self.func_name,
            "insn_ea": _fmt_ea(self.insn_ea),
            "pseudocode_line": self.pseudocode_line,
            "pseudocode": self.pseudocode,
            "micro_op": self.micro_op,
            "location": self.location,
            "provenance": self.provenance.value,
            "confidence": round(float(self.confidence), 4),
            "termination_reason": (
                self.termination_reason.value
                if self.termination_reason is not None
                else None
            ),
            "metadata": self.metadata,
        }


@dataclass
class TraceEdge:
    """Directed edge from upstream `src_id` to downstream `dst_id`."""

    src_id: str
    dst_id: str
    relation: EdgeRelation
    provenance: Provenance = Provenance.STATIC_EXACT
    confidence: float = 1.0
    guards: List[GuardCondition] = field(default_factory=list)

    def merge_guards(self, new_guards: List[GuardCondition]) -> None:
        seen = {g.key() for g in self.guards}
        for guard in new_guards:
            gk = guard.key()
            if gk not in seen:
                seen.add(gk)
                self.guards.append(guard)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_id": self.src_id,
            "dst_id": self.dst_id,
            "relation": self.relation.value,
            "provenance": self.provenance.value,
            "confidence": round(float(self.confidence), 4),
            "guards": [g.to_dict() for g in self.guards],
        }


@dataclass
class TraceGraph:
    """Complete data-flow trace DAG rooted at the queried anchor node."""

    query: Dict[str, Any] = field(default_factory=dict)
    root_id: Optional[str] = None
    nodes: Dict[str, TraceNode] = field(default_factory=dict)
    edges: List[TraceEdge] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    _next_id: int = field(default=1, init=False, repr=False)
    _edge_index: Dict[Tuple[str, str, EdgeRelation], TraceEdge] = field(
        default_factory=dict, init=False, repr=False
    )

    def alloc_id(self, prefix: str = "n") -> str:
        nid = f"{prefix}{self._next_id}"
        self._next_id += 1
        return nid

    def add_node(
        self,
        kind: NodeKind,
        func_ea: int,
        func_name: str,
        insn_ea: Optional[int],
        pseudocode_line: Optional[int],
        pseudocode: str,
        micro_op: str,
        location: str,
        provenance: Provenance = Provenance.STATIC_EXACT,
        confidence: float = 1.0,
        termination_reason: Optional[TerminationReason] = None,
        metadata: Optional[Dict[str, Any]] = None,
        node_id: Optional[str] = None,
    ) -> TraceNode:
        nid = node_id or self.alloc_id()
        node = TraceNode(
            node_id=nid,
            kind=kind,
            func_ea=func_ea,
            func_name=func_name,
            insn_ea=insn_ea,
            pseudocode_line=pseudocode_line,
            pseudocode=pseudocode,
            micro_op=micro_op,
            location=location,
            provenance=provenance,
            confidence=confidence,
            termination_reason=termination_reason,
            metadata=dict(metadata) if metadata else {},
        )
        self.nodes[nid] = node
        if self.root_id is None and kind == NodeKind.ANCHOR:
            self.root_id = nid
        return node

    def add_edge(
        self,
        src_id: str,
        dst_id: str,
        relation: EdgeRelation,
        provenance: Provenance = Provenance.STATIC_EXACT,
        confidence: float = 1.0,
        guards: Optional[List[GuardCondition]] = None,
    ) -> TraceEdge:
        key = (src_id, dst_id, relation)
        existing = self._edge_index.get(key)
        if existing is not None:
            if guards:
                existing.merge_guards(guards)
            if confidence > existing.confidence:
                existing.confidence = confidence
            return existing
        edge = TraceEdge(
            src_id=src_id,
            dst_id=dst_id,
            relation=relation,
            provenance=provenance,
            confidence=confidence,
            guards=list(guards) if guards else [],
        )
        self.edges.append(edge)
        self._edge_index[key] = edge
        return edge

    def leaf_nodes(self) -> List[TraceNode]:
        """Return nodes that have no incoming upstream edges (sources/boundaries)."""
        has_upstream = {e.dst_id for e in self.edges}
        result: List[TraceNode] = []
        for nid, node in self.nodes.items():
            if node.termination_reason is not None or nid not in has_upstream:
                result.append(node)
        return result

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query": self.query,
            "root_id": self.root_id,
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
            "leaves": [n.node_id for n in self.leaf_nodes()],
            "warnings": list(self.warnings),
            "stats": dict(self.stats),
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        """Render a compact backward tree view suitable for Agent context."""
        if not self.nodes:
            return "_Empty trace graph_"

        incoming: Dict[str, List[TraceEdge]] = {nid: [] for nid in self.nodes}
        for edge in self.edges:
            incoming.setdefault(edge.dst_id, []).append(edge)

        root = self.root_id or next(iter(self.nodes))
        lines: List[str] = []
        visited_path: set = set()

        def _render(nid: str, depth: int, edge: Optional[TraceEdge]) -> None:
            node = self.nodes.get(nid)
            if node is None:
                return
            indent = "  " * depth
            ea_str = _fmt_ea(node.insn_ea) or "?"
            term = (
                f" [TERM:{node.termination_reason.value}]"
                if node.termination_reason is not None
                else ""
            )
            rel = f"<-({edge.relation.value})- " if edge is not None else ""
            code = f" | `{node.pseudocode}`" if node.pseudocode else ""
            lines.append(
                f"{indent}- {rel}**{node.node_id}** `{node.kind.value}` "
                f"`{node.location}` @ {node.func_name}:{ea_str}{term}{code}"
            )
            if edge and edge.guards:
                for g in edge.guards:
                    lines.append(
                        f"{indent}  - guard ({'taken' if g.taken else 'not_taken'}): "
                        f"`{g.pseudocode or g.description}`"
                    )
            if nid in visited_path:
                lines.append(f"{indent}  - _(cycle reference)_")
                return
            visited_path.add(nid)
            for up_edge in incoming.get(nid, []):
                _render(up_edge.src_id, depth + 1, up_edge)
            visited_path.discard(nid)

        _render(root, 0, None)
        return "\n".join(lines)
