"""Intra-procedural backward data-flow slicing engine on Hex-Rays mba_t."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from bintracer import compat
from bintracer.anchor import (
    AnchorPoint,
    describe_callee_mop,
    find_calls_in_insn,
    get_call_target_mop,
    resolve_anchor,
)
from bintracer.compat import BADADDR, IN_IDA, ida_funcs, ida_hexrays
from bintracer.core.alias import AddressExpr, AliasIndex, _signed_const, iter_insn_mops
from bintracer.core.state import (
    BaseExpr,
    BaseKind,
    GlobalTarget,
    MemPathTarget,
    MlistTarget,
    OverlapKind,
    TraceTarget,
)
from bintracer.core.summaries import FunctionSummary, OutParamRule, SummaryRegistry
from bintracer.ida_ctx import CachedFunction, DecompileCache
from bintracer.model.graph import (
    EdgeRelation,
    GuardCondition,
    NodeKind,
    Provenance,
    TerminationReason,
    TraceGraph,
    TraceNode,
)


_COND_JUMP_OPS: Set[int] = set()
_SET_CMP_OPS: Set[int] = set()
_ARITH_OPS: Set[int] = set()
_CAST_OPS: Set[int] = set()
_COPY_OPS: Set[int] = set()

if IN_IDA:
    _COND_JUMP_OPS = {
        ida_hexrays.m_jcnd,
        ida_hexrays.m_jz,
        ida_hexrays.m_jnz,
        ida_hexrays.m_ja,
        ida_hexrays.m_jae,
        ida_hexrays.m_jb,
        ida_hexrays.m_jbe,
        ida_hexrays.m_jg,
        ida_hexrays.m_jge,
        ida_hexrays.m_jl,
        ida_hexrays.m_jle,
    }
    _SET_CMP_OPS = {
        ida_hexrays.m_setz,
        ida_hexrays.m_setnz,
        ida_hexrays.m_seta,
        ida_hexrays.m_setae,
        ida_hexrays.m_setb,
        ida_hexrays.m_setbe,
        ida_hexrays.m_setg,
        ida_hexrays.m_setge,
        ida_hexrays.m_setl,
        ida_hexrays.m_setle,
        ida_hexrays.m_sets,
        ida_hexrays.m_seto,
        ida_hexrays.m_setp,
    }
    _COPY_OPS = {
        ida_hexrays.m_mov,
    }
    _CAST_OPS = {
        ida_hexrays.m_xds,
        ida_hexrays.m_xdu,
        ida_hexrays.m_low,
        ida_hexrays.m_high,
        ida_hexrays.m_f2i,
        ida_hexrays.m_f2u,
        ida_hexrays.m_i2f,
        ida_hexrays.m_u2f,
        ida_hexrays.m_f2f,
    }
    _ARITH_OPS = {
        ida_hexrays.m_add,
        ida_hexrays.m_sub,
        ida_hexrays.m_mul,
        ida_hexrays.m_udiv,
        ida_hexrays.m_sdiv,
        ida_hexrays.m_umod,
        ida_hexrays.m_smod,
        ida_hexrays.m_or,
        ida_hexrays.m_and,
        ida_hexrays.m_xor,
        ida_hexrays.m_shl,
        ida_hexrays.m_shr,
        ida_hexrays.m_sar,
        ida_hexrays.m_neg,
        ida_hexrays.m_lnot,
        ida_hexrays.m_bnot,
        ida_hexrays.m_cfadd,
        ida_hexrays.m_ofadd,
        ida_hexrays.m_cfshl,
    }


@dataclass
class TraceConfig:
    """Configuration limits and analysis options for `IntraBackwardTracer`."""

    max_nodes: int = 200
    max_steps: int = 1500
    extract_guards: bool = True
    track_address_deps: bool = False
    include_constants: bool = True


@dataclass
class _WorkItem:
    blk_serial: int
    insn_idx: int  # -1 means at block entry (ready to cross to predecessors)
    target: TraceTarget
    downstream_id: str
    relation: EdgeRelation
    guards: List[GuardCondition] = field(default_factory=list)


def _safe_dstr(obj: Any, fallback: str = "") -> str:
    if obj is None:
        return fallback
    try:
        return str(obj.dstr())
    except Exception:
        return fallback


def _mops_equal(m1: Any, m2: Any) -> bool:
    if m1 is None or m2 is None:
        return False
    if m1.t != m2.t or m1.size != m2.size:
        return False
    try:
        return bool(m1.equal_mops(m2, ida_hexrays.EQ_IGNSIZE))
    except Exception:
        return _safe_dstr(m1) == _safe_dstr(m2) and bool(_safe_dstr(m1))


def _insn_ea(insn: Any) -> Optional[int]:
    if insn is None:
        return None
    ea = int(insn.ea)
    return None if ea == BADADDR else ea


class IntraBackwardTracer:
    """Precise intra-procedural backward slicer over Hex-Rays `mba_t`."""

    def __init__(
        self,
        ctx: Optional[DecompileCache] = None,
        summaries: Optional[SummaryRegistry] = None,
        config: Optional[TraceConfig] = None,
    ) -> None:
        self.ctx = ctx or DecompileCache()
        self.summaries = summaries or SummaryRegistry()
        self.config = config or TraceConfig()
        self._resolving_icall_depth: int = 0

    def _try_resolve_func_ptr(
        self, cand_ea: Optional[int]
    ) -> Optional[Tuple[int, str, bool]]:
        if cand_ea is None:
            return None
        code_ea = compat.resolve_code_ptr_ea(int(cand_ea))
        if code_ea is None:
            return None
        return self.ctx.resolve_callee(code_ea)

    def _func_ptr_meta(
        self, cand_ea: Optional[int]
    ) -> Optional[Dict[str, Any]]:
        fp = self._try_resolve_func_ptr(cand_ea)
        if fp is None:
            return None
        rea, rname, is_ext = fp
        return {
            "func_ptr_ea": hex(rea),
            "func_ptr_name": rname,
            "is_external": is_ext,
        }

    @staticmethod
    def _try_const_global_add_sub(op: int, lhs: Any, rhs: Any) -> Optional[int]:
        """Match `&global_sym +/- const_off` (e.g. `&_ZTV7Derived + 0x10`)."""
        if not IN_IDA or lhs is None or rhs is None:
            return None
        if op not in (ida_hexrays.m_add, ida_hexrays.m_sub):
            return None
        is_sub = op == ida_hexrays.m_sub
        if (
            lhs.t == ida_hexrays.mop_a
            and lhs.a is not None
            and lhs.a.t == ida_hexrays.mop_v
            and rhs.t == ida_hexrays.mop_n
        ):
            delta = _signed_const(int(rhs.nnn.value), int(getattr(rhs, "size", 0) or 0))
            return int(lhs.a.g) + (-delta if is_sub else delta)
        if (
            not is_sub
            and rhs.t == ida_hexrays.mop_a
            and rhs.a is not None
            and rhs.a.t == ida_hexrays.mop_v
            and lhs.t == ida_hexrays.mop_n
        ):
            delta = _signed_const(int(lhs.nnn.value), int(getattr(lhs, "size", 0) or 0))
            return int(rhs.a.g) + delta
        return None

    def trace(self, query: Dict[str, Any]) -> TraceGraph:
        """Execute an intra-procedural backward trace for `query`."""
        compat.require_ida()
        anchors = resolve_anchor(query, self.ctx)
        graph = TraceGraph(query=dict(query))
        if not anchors:
            return graph
        self.trace_into_graph(anchors=anchors, graph=graph)
        return graph

    def trace_into_graph(
        self,
        anchors: List[AnchorPoint],
        graph: TraceGraph,
        parent_node_id: Optional[str] = None,
        parent_relation: EdgeRelation = EdgeRelation.DATA_DEP,
        parent_provenance: Provenance = Provenance.STATIC_EXACT,
        parent_confidence: float = 1.0,
        parent_guards: Optional[List[GuardCondition]] = None,
        node_budget: Optional[int] = None,
    ) -> List[TraceNode]:
        """Trace `anchors` intra-procedurally and stitch results into `graph`.

        Returns the list of newly emitted boundary/leaf `TraceNode`s.
        """
        compat.require_ida()
        if not anchors:
            return []

        existing_ids: Set[str] = set(graph.nodes.keys())
        cf = anchors[0].cached_func
        alias = AliasIndex(cf)
        block_insns = self._index_blocks(cf.mba)

        max_total_nodes = (
            node_budget if node_budget is not None else self.config.max_nodes
        )
        start_node_count = len(graph.nodes)

        worklist: List[_WorkItem] = []
        if parent_node_id is None:
            if len(anchors) == 1:
                anchor = anchors[0]
                root_node = graph.add_node(
                    kind=NodeKind.ANCHOR,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=anchor.insn_ea,
                    pseudocode_line=anchor.pseudocode_line,
                    pseudocode=anchor.pseudocode,
                    micro_op=_safe_dstr(anchor.top_insn, "anchor"),
                    location=anchor.location_desc,
                    metadata=anchor.metadata or {},
                )
                worklist = self._seed_from_anchor(
                    anchor, root_node.node_id, cf, alias, block_insns, graph
                )
            else:
                root_node = graph.add_node(
                    kind=NodeKind.ANCHOR,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=cf.func_ea,
                    pseudocode_line=None,
                    pseudocode="",
                    micro_op="multi_anchor",
                    location=anchors[0].location_desc,
                    metadata={"anchor_count": len(anchors)},
                )
                for idx, anchor in enumerate(anchors):
                    sub_node = graph.add_node(
                        kind=NodeKind.ASSIGN,
                        func_ea=cf.func_ea,
                        func_name=cf.func_name,
                        insn_ea=anchor.insn_ea,
                        pseudocode_line=anchor.pseudocode_line,
                        pseudocode=anchor.pseudocode,
                        micro_op=_safe_dstr(anchor.top_insn),
                        location=f"{anchor.location_desc}#{idx}",
                    )
                    graph.add_edge(
                        sub_node.node_id, root_node.node_id, EdgeRelation.DATA_DEP
                    )
                    worklist.extend(
                        self._seed_from_anchor(
                            anchor, sub_node.node_id, cf, alias, block_insns, graph
                        )
                    )
        else:
            if len(anchors) == 1:
                worklist = self._seed_from_anchor(
                    anchors[0],
                    parent_node_id,
                    cf,
                    alias,
                    block_insns,
                    graph,
                    seed_relation=parent_relation,
                    seed_guards=parent_guards or [],
                )
            else:
                for idx, anchor in enumerate(anchors):
                    sub_node = graph.add_node(
                        kind=NodeKind.ASSIGN,
                        func_ea=cf.func_ea,
                        func_name=cf.func_name,
                        insn_ea=anchor.insn_ea,
                        pseudocode_line=anchor.pseudocode_line,
                        pseudocode=anchor.pseudocode,
                        micro_op=_safe_dstr(anchor.top_insn),
                        location=f"{anchor.location_desc}#{idx}",
                    )
                    graph.add_edge(
                        sub_node.node_id,
                        parent_node_id,
                        parent_relation,
                        provenance=parent_provenance,
                        confidence=parent_confidence,
                        guards=parent_guards,
                    )
                    worklist.extend(
                        self._seed_from_anchor(
                            anchor, sub_node.node_id, cf, alias, block_insns, graph
                        )
                    )

        visited: Set[Tuple[int, int, str]] = set()
        steps = 0
        truncated = False

        def _budget_exceeded() -> bool:
            return (
                len(graph.nodes) >= max_total_nodes
                or (len(graph.nodes) - start_node_count) >= self.config.max_nodes
                or steps >= self.config.max_steps
            )

        while worklist:
            if _budget_exceeded():
                truncated = True
                break
            item = worklist.pop(0)
            steps += 1

            state_key = (item.blk_serial, item.insn_idx, item.target.key())
            if state_key in visited:
                cyc = graph.add_node(
                    kind=NodeKind.CYCLE,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=self._ea_at(block_insns, item.blk_serial, item.insn_idx),
                    pseudocode_line=None,
                    pseudocode="",
                    micro_op="cycle",
                    location=item.target.describe(),
                    termination_reason=TerminationReason.CYCLE,
                )
                graph.add_edge(
                    cyc.node_id,
                    item.downstream_id,
                    item.relation,
                    guards=item.guards,
                )
                continue
            visited.add(state_key)

            blk = cf.mba.get_mblock(item.blk_serial)
            if blk is None:
                continue
            insns = block_insns.get(item.blk_serial, [])

            idx = item.insn_idx
            cur_target: Optional[TraceTarget] = item.target
            cur_downstream = item.downstream_id
            cur_rel = item.relation
            cur_guards = list(item.guards)

            while idx >= 0 and cur_target is not None:
                if _budget_exceeded():
                    truncated = True
                    break
                steps += 1
                insn = insns[idx]
                handled_next, cur_target, cur_downstream, cur_rel, cur_guards = (
                    self._process_insn(
                        cf=cf,
                        alias=alias,
                        blk=blk,
                        bserial=item.blk_serial,
                        insn=insn,
                        idx=idx,
                        target=cur_target,
                        downstream_id=cur_downstream,
                        relation=cur_rel,
                        guards=cur_guards,
                        worklist=worklist,
                        graph=graph,
                    )
                )
                if not handled_next:
                    break
                idx -= 1

            if truncated:
                break

            # Reached entry of block with remaining `cur_target`.
            if idx < 0 and cur_target is not None:
                self._handle_block_entry(
                    cf=cf,
                    blk=blk,
                    block_insns=block_insns,
                    target=cur_target,
                    downstream_id=cur_downstream,
                    relation=cur_rel,
                    guards=cur_guards,
                    worklist=worklist,
                    graph=graph,
                )

        if truncated:
            graph.warnings.append(
                f"Trace truncated in {cf.func_name} at steps={steps}, nodes={len(graph.nodes)}"
            )
        if parent_node_id is None:
            graph.stats = {
                "steps": steps,
                "node_count": len(graph.nodes),
                "edge_count": len(graph.edges),
                "truncated": truncated,
                "ida_version": ".".join(str(x) for x in compat.get_ida_version()),
            }

        return [
            node
            for nid, node in graph.nodes.items()
            if nid not in existing_ids and node.termination_reason is not None
        ]

    @staticmethod
    def _index_blocks(mba: Any) -> Dict[int, List[Any]]:
        result: Dict[int, List[Any]] = {}
        for i in range(int(mba.qty)):
            blk = mba.get_mblock(i)
            if blk is None:
                continue
            insns: List[Any] = []
            cur = blk.head
            while cur is not None:
                insns.append(cur)
                cur = cur.next
            result[int(blk.serial)] = insns
        return result

    @staticmethod
    def _find_insn_idx(
        block_insns: Dict[int, List[Any]], bserial: int, target_insn: Any
    ) -> int:
        insns = block_insns.get(bserial, [])
        tea = _insn_ea(target_insn)
        tdstr = _safe_dstr(target_insn)
        for idx, cand in enumerate(insns):
            if cand is target_insn:
                return idx
        for idx, cand in enumerate(insns):
            if _insn_ea(cand) == tea and _safe_dstr(cand) == tdstr:
                return idx
        return len(insns) - 1

    @staticmethod
    def _ea_at(
        block_insns: Dict[int, List[Any]], bserial: int, idx: int
    ) -> Optional[int]:
        insns = block_insns.get(bserial, [])
        if 0 <= idx < len(insns):
            return _insn_ea(insns[idx])
        return None

    def _seed_from_anchor(
        self,
        anchor: AnchorPoint,
        root_id: str,
        cf: CachedFunction,
        alias: AliasIndex,
        block_insns: Dict[int, List[Any]],
        graph: TraceGraph,
        seed_relation: Optional[EdgeRelation] = None,
        seed_guards: Optional[List[GuardCondition]] = None,
    ) -> List[_WorkItem]:
        bserial = int(anchor.blk.serial)
        top_idx = self._find_insn_idx(block_insns, bserial, anchor.top_insn)
        prev_idx = top_idx - 1
        guards = list(seed_guards) if seed_guards else []

        if anchor.initial_target is not None:
            start_idx = prev_idx if anchor.step_before_top else top_idx
            return [
                _WorkItem(
                    blk_serial=bserial,
                    insn_idx=start_idx,
                    target=anchor.initial_target,
                    downstream_id=root_id,
                    relation=seed_relation or EdgeRelation.DATA_DEP,
                    guards=guards,
                )
            ]

        work: List[_WorkItem] = []
        if anchor.initial_mop is not None:
            allow_deref = bool(
                (anchor.metadata or {}).get("allow_addrof_deref", True)
            )
            self._enqueue_mop_sources(
                cf=cf,
                alias=alias,
                blk=anchor.blk,
                bserial=bserial,
                insn_ea=anchor.insn_ea,
                mop=anchor.initial_mop,
                prev_idx=prev_idx,
                downstream_id=root_id,
                relation=seed_relation or EdgeRelation.CALL_ARG,
                guards=guards,
                worklist=work,
                graph=graph,
                allow_addrof_deref=allow_deref,
            )
        return work

    def _process_insn(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn: Any,
        idx: int,
        target: TraceTarget,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> Tuple[bool, Optional[TraceTarget], str, EdgeRelation, List[GuardCondition]]:
        """Process one microinstruction backward.

        Returns `(continue_in_block, remaining_target, downstream_id, relation, guards)`.
        """
        iea = _insn_ea(insn)
        calls = find_calls_in_insn(insn)

        # 1. Check return-value definition on MlistTarget from calls or regular insn.
        if isinstance(target, MlistTarget):
            def_ml = blk.build_def_list(insn, ida_hexrays.MUST_ACCESS)
            if not def_ml.empty() and target.has_common(def_ml):
                if calls and (
                    insn.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall)
                    or self._insn_rhs_is_call(insn)
                ):
                    self._handle_call_return_def(
                        cf=cf,
                        alias=alias,
                        blk=blk,
                        bserial=bserial,
                        top_insn=insn,
                        call_insn=calls[0],
                        prev_idx=idx - 1,
                        target=target,
                        downstream_id=downstream_id,
                        relation=relation,
                        guards=guards,
                        worklist=worklist,
                        graph=graph,
                    )
                else:
                    self._handle_regular_def(
                        cf=cf,
                        alias=alias,
                        blk=blk,
                        bserial=bserial,
                        insn=insn,
                        prev_idx=idx - 1,
                        target=target,
                        downstream_id=downstream_id,
                        relation=relation,
                        guards=guards,
                        worklist=worklist,
                        graph=graph,
                    )
                remaining = target.subtract(def_ml)
                if remaining is None:
                    return (False, None, downstream_id, relation, guards)
                return (True, remaining, downstream_id, relation, guards)

        # 2. Check direct global write (`top_insn.d` is `mop_v`).
        if isinstance(target, GlobalTarget) and insn.d is not None:
            if insn.d.t == ida_hexrays.mop_v:
                dst_ea = int(insn.d.g)
                dst_sz = int(getattr(insn.d, "size", 0) or 0)
                ov = target.overlap_range(dst_ea, dst_sz)
                if ov != OverlapKind.NONE:
                    prov = (
                        Provenance.STATIC_EXACT
                        if ov == OverlapKind.EXACT
                        else Provenance.STATIC_MAY_ALIAS
                    )
                    self._emit_assign_from_insn(
                        cf=cf,
                        alias=alias,
                        blk=blk,
                        bserial=bserial,
                        insn=insn,
                        prev_idx=idx - 1,
                        node_kind=NodeKind.GLOBAL_WRITE,
                        location_desc=target.describe(),
                        downstream_id=downstream_id,
                        relation=EdgeRelation.MEM_STORE,
                        provenance=prov,
                        guards=guards,
                        worklist=worklist,
                        graph=graph,
                    )
                    if ov == OverlapKind.EXACT:
                        return (False, None, downstream_id, relation, guards)

        # 3. Check memory store (`m_stx`: l = val, r = seg, d = dest_ptr).
        if insn.opcode == ida_hexrays.m_stx:
            matched, overlap = self._match_store_target(
                bserial, insn, target, alias
            )
            if matched:
                prov = (
                    Provenance.STATIC_EXACT
                    if overlap == OverlapKind.EXACT
                    else Provenance.STATIC_MAY_ALIAS
                )
                conf = 1.0 if overlap == OverlapKind.EXACT else 0.7
                self._emit_store_write(
                    cf=cf,
                    alias=alias,
                    blk=blk,
                    bserial=bserial,
                    insn=insn,
                    prev_idx=idx - 1,
                    location_desc=target.describe(),
                    downstream_id=downstream_id,
                    provenance=prov,
                    confidence=conf,
                    guards=guards,
                    worklist=worklist,
                    graph=graph,
                )
                if overlap == OverlapKind.EXACT:
                    return (False, None, downstream_id, relation, guards)

        # 4. Check out-parameter writes through call pointer arguments.
        if calls and self._target_can_receive_outparam(target, alias):
            for cinsn in calls:
                strong_killed = self._handle_call_outparams(
                    cf=cf,
                    alias=alias,
                    blk=blk,
                    bserial=bserial,
                    top_insn=insn,
                    call_insn=cinsn,
                    prev_idx=idx - 1,
                    target=target,
                    downstream_id=downstream_id,
                    guards=guards,
                    worklist=worklist,
                    graph=graph,
                )
                if strong_killed:
                    return (False, None, downstream_id, relation, guards)

        # 5. Track address dependencies if enabled and target is MemPathTarget.
        return (True, target, downstream_id, relation, guards)

    @staticmethod
    def _insn_rhs_is_call(insn: Any) -> bool:
        if insn.l is not None and insn.l.t == ida_hexrays.mop_d and insn.l.d is not None:
            if insn.l.d.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
                return True
        return False

    @staticmethod
    def _target_can_receive_outparam(
        target: TraceTarget, alias: AliasIndex
    ) -> bool:
        if isinstance(target, (MemPathTarget, GlobalTarget)):
            return True
        if isinstance(target, MlistTarget) and target.lvar_idx is not None:
            return target.lvar_idx in alias.address_taken_lvars
        return False

    def _match_store_target(
        self, bserial: int, stx_insn: Any, target: TraceTarget, alias: AliasIndex
    ) -> Tuple[bool, OverlapKind]:
        """Match `m_stx` destination `stx_insn.d` against `target`."""
        dst_addr = alias.resolve_pointer_mop(bserial, stx_insn.d)
        if dst_addr is None:
            return (False, OverlapKind.NONE)
        val_size = int(getattr(stx_insn.l, "size", 0) or 0)

        if isinstance(target, MlistTarget):
            if (
                target.lvar_idx is not None
                and target.lvar_idx in alias.address_taken_lvars
                and dst_addr.is_addr_of_local
                and dst_addr.lvar_idx == target.lvar_idx
            ):
                if target.size > 0 and val_size > 0:
                    if (
                        dst_addr.lvar_off == target.lvar_off
                        and val_size >= target.size
                    ):
                        return (True, OverlapKind.EXACT)
                    end1 = dst_addr.lvar_off + val_size
                    end2 = target.lvar_off + target.size
                    if dst_addr.lvar_off < end2 and target.lvar_off < end1:
                        return (True, OverlapKind.PARTIAL)
                    return (False, OverlapKind.NONE)
                return (
                    True,
                    OverlapKind.EXACT
                    if dst_addr.lvar_off == target.lvar_off
                    else OverlapKind.MAY_ALIAS,
                )
            return (False, OverlapKind.NONE)

        if isinstance(target, GlobalTarget):
            if dst_addr.base.kind == BaseKind.GLOBAL and isinstance(
                dst_addr.base.ident, int
            ):
                if dst_addr.offset is None:
                    return (True, OverlapKind.MAY_ALIAS)
                ov = target.overlap_range(
                    dst_addr.base.ident + dst_addr.offset, val_size
                )
                return (ov != OverlapKind.NONE, ov)
            return (False, OverlapKind.NONE)

        if isinstance(target, MemPathTarget):
            store_mp = alias.to_mempath(dst_addr, size=val_size)
            ov = target.overlap(store_mp)
            return (ov != OverlapKind.NONE, ov)

        return (False, OverlapKind.NONE)

    def _emit_store_write(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn: Any,
        prev_idx: int,
        location_desc: str,
        downstream_id: str,
        provenance: Provenance,
        confidence: float,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        iea = _insn_ea(insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        node = graph.add_node(
            kind=NodeKind.MEM_WRITE,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=_safe_dstr(insn),
            location=location_desc,
            provenance=provenance,
            confidence=confidence,
        )
        graph.add_edge(
            node.node_id,
            downstream_id,
            EdgeRelation.MEM_STORE,
            provenance=provenance,
            confidence=confidence,
            guards=guards,
        )
        self._enqueue_mop_sources(
            cf=cf,
            alias=alias,
            blk=blk,
            bserial=bserial,
            insn_ea=iea,
            mop=insn.l,
            prev_idx=prev_idx,
            downstream_id=node.node_id,
            relation=EdgeRelation.DATA_DEP,
            guards=[],
            worklist=worklist,
            graph=graph,
            allow_addrof_deref=False,
        )

    def _handle_regular_def(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn: Any,
        prev_idx: int,
        target: MlistTarget,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        iea = _insn_ea(insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        op = insn.opcode

        # Idiom: xor x, x  or  sub x, x  => 0
        if op in (ida_hexrays.m_xor, ida_hexrays.m_sub) and _mops_equal(
            insn.l, insn.r
        ):
            self._emit_constant_leaf(
                cf,
                iea,
                pline,
                pcode,
                _safe_dstr(insn),
                target.describe(),
                0,
                downstream_id,
                relation,
                guards,
                graph,
                note="self-canceling idiom",
            )
            return

        # Idiom: and x, 0  or  mul x, 0  => 0
        if op in (ida_hexrays.m_and, ida_hexrays.m_mul):
            if (insn.l and insn.l.t == ida_hexrays.mop_n and int(insn.l.nnn.value) == 0) or (
                insn.r and insn.r.t == ida_hexrays.mop_n and int(insn.r.nnn.value) == 0
            ):
                self._emit_constant_leaf(
                    cf,
                    iea,
                    pline,
                    pcode,
                    _safe_dstr(insn),
                    target.describe(),
                    0,
                    downstream_id,
                    relation,
                    guards,
                    graph,
                    note="zero annihilator",
                )
                return

        # Memory load: ldx seg, ptr, dst
        if op == ida_hexrays.m_ldx:
            self._handle_load_rhs(
                cf=cf,
                alias=alias,
                blk=blk,
                bserial=bserial,
                insn_ea=iea,
                ldx_insn=insn,
                load_size=int(getattr(insn.d, "size", 0) or target.size),
                prev_idx=prev_idx,
                dst_label=target.describe(),
                downstream_id=downstream_id,
                relation=relation,
                guards=guards,
                worklist=worklist,
                graph=graph,
            )
            return

        # Simple copy / cast / arithmetic / setcc.
        if op in _CAST_OPS:
            nkind = NodeKind.CAST
        elif op in _ARITH_OPS or op in _SET_CMP_OPS:
            nkind = NodeKind.ARITH
        else:
            nkind = NodeKind.ASSIGN

        # Direct constant RHS
        if op in _COPY_OPS and insn.l is not None and insn.l.t in (
            ida_hexrays.mop_n,
            ida_hexrays.mop_str,
        ):
            val = (
                int(insn.l.nnn.value)
                if insn.l.t == ida_hexrays.mop_n
                else str(insn.l.cstr)
            )
            extra_meta: Optional[Dict[str, Any]] = None
            if (
                insn.l.t == ida_hexrays.mop_n
                and isinstance(val, int)
                and val >= 0x100
                and int(getattr(insn.l, "size", 0) or 0) == compat.get_ptr_size()
            ):
                extra_meta = self._func_ptr_meta(val)
                if (
                    extra_meta is None
                    and val >= 0x1000
                    and IN_IDA
                    and compat.ida_segment is not None
                    and compat.ida_segment.getseg(val) is not None
                ):
                    extra_meta = {"global_ptr_ea": hex(val)}
            self._emit_constant_leaf(
                cf,
                iea,
                pline,
                pcode,
                _safe_dstr(insn),
                target.describe(),
                val,
                downstream_id,
                relation,
                guards,
                graph,
                extra_meta=extra_meta,
            )
            return

        # Function pointer address assignment `p = &func`
        if (
            op in _COPY_OPS
            and insn.l is not None
            and insn.l.t == ida_hexrays.mop_a
            and insn.l.a is not None
            and insn.l.a.t == ida_hexrays.mop_v
        ):
            fp_meta = self._func_ptr_meta(int(insn.l.a.g))
            if fp_meta is not None:
                self._emit_constant_leaf(
                    cf,
                    iea,
                    pline,
                    pcode,
                    _safe_dstr(insn),
                    target.describe(),
                    fp_meta["func_ptr_name"] or fp_meta["func_ptr_ea"],
                    downstream_id,
                    relation,
                    guards,
                    graph,
                    note="function pointer",
                    extra_meta=fp_meta,
                )
                return

        # Constant global address shift `p = &global_table + 0x10` (e.g. Itanium C++ vtable)
        shifted_gea = self._try_const_global_add_sub(op, insn.l, insn.r)
        if shifted_gea is not None:
            fp_meta = self._func_ptr_meta(shifted_gea)
            extra = fp_meta if fp_meta is not None else {"global_ptr_ea": hex(shifted_gea)}
            self._emit_constant_leaf(
                cf,
                iea,
                pline,
                pcode,
                _safe_dstr(insn),
                target.describe(),
                hex(shifted_gea),
                downstream_id,
                relation,
                guards,
                graph,
                note="global pointer offset",
                extra_meta=extra,
            )
            return

        # Pointer assignment `p = &buf`: if `buf` is address-taken local, bridge to buf.
        if (
            op in _COPY_OPS
            and insn.l is not None
            and insn.l.t == ida_hexrays.mop_a
            and insn.l.a is not None
        ):
            addr = alias.resolve_pointer_mop(bserial, insn.l)
            if (
                addr is not None
                and addr.is_addr_of_local
                and addr.lvar_idx is not None
                and addr.lvar_idx in alias.address_taken_lvars
            ):
                buf_target = MlistTarget.from_lvar(
                    cf.mba, addr.lvar_idx, addr.lvar_off
                )
                if buf_target is not None:
                    node = graph.add_node(
                        kind=NodeKind.ASSIGN,
                        func_ea=cf.func_ea,
                        func_name=cf.func_name,
                        insn_ea=iea,
                        pseudocode_line=pline,
                        pseudocode=pcode,
                        micro_op=_safe_dstr(insn),
                        location=target.describe(),
                        metadata={"bridged_addrof": buf_target.describe()},
                    )
                    graph.add_edge(
                        node.node_id,
                        downstream_id,
                        relation,
                        guards=guards,
                    )
                    worklist.append(
                        _WorkItem(
                            blk_serial=bserial,
                            insn_idx=prev_idx,
                            target=buf_target,
                            downstream_id=node.node_id,
                            relation=EdgeRelation.DATA_DEP,
                        )
                    )
                    return

        self._emit_assign_from_insn(
            cf=cf,
            alias=alias,
            blk=blk,
            bserial=bserial,
            insn=insn,
            prev_idx=prev_idx,
            node_kind=nkind,
            location_desc=target.describe(),
            downstream_id=downstream_id,
            relation=relation,
            provenance=Provenance.STATIC_EXACT,
            guards=guards,
            worklist=worklist,
            graph=graph,
        )

    def _emit_assign_from_insn(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn: Any,
        prev_idx: int,
        node_kind: NodeKind,
        location_desc: str,
        downstream_id: str,
        relation: EdgeRelation,
        provenance: Provenance,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        iea = _insn_ea(insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        node = graph.add_node(
            kind=node_kind,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=_safe_dstr(insn),
            location=location_desc,
            provenance=provenance,
        )
        graph.add_edge(
            node.node_id,
            downstream_id,
            relation,
            provenance=provenance,
            guards=guards,
        )
        for src_mop in (insn.l, insn.r):
            if src_mop is not None and src_mop.t != ida_hexrays.mop_z:
                self._enqueue_mop_sources(
                    cf=cf,
                    alias=alias,
                    blk=blk,
                    bserial=bserial,
                    insn_ea=iea,
                    mop=src_mop,
                    prev_idx=prev_idx,
                    downstream_id=node.node_id,
                    relation=EdgeRelation.DATA_DEP,
                    guards=[],
                    worklist=worklist,
                    graph=graph,
                    allow_addrof_deref=False,
                )

    def _handle_load_rhs(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn_ea: Optional[int],
        ldx_insn: Any,
        load_size: int,
        prev_idx: int,
        dst_label: str,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        """Handle `ldx seg, ptr, dst`: trace memory source at `ldx_insn.r`."""
        pline, pcode = cf.get_pseudocode_for_ea(insn_ea)
        addr = alias.resolve_pointer_mop(bserial, ldx_insn.r)
        if addr is None:
            leaf = graph.add_node(
                kind=NodeKind.NO_WRITER_FOUND,
                func_ea=cf.func_ea,
                func_name=cf.func_name,
                insn_ea=insn_ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                micro_op=_safe_dstr(ldx_insn),
                location=dst_label,
                termination_reason=TerminationReason.NO_WRITER_FOUND,
                metadata={"reason": "unresolved_load_pointer"},
            )
            graph.add_edge(leaf.node_id, downstream_id, EdgeRelation.MEM_LOAD, guards=guards)
            return

        # Constant read-only global load (.rodata / .rdata / .data.rel.ro)
        if (
            addr.base.kind == BaseKind.GLOBAL
            and isinstance(addr.base.ident, int)
            and addr.offset is not None
        ):
            eff_ea = addr.base.ident + addr.offset
            if compat.is_readonly_ea(eff_ea) and not compat.is_executable_ea(eff_ea):
                eff_sz = (
                    load_size
                    if load_size in (1, 2, 4, 8)
                    else compat.get_ptr_size()
                )
                val = compat.read_uint(eff_ea, eff_sz)
                cstr = compat.read_cstring(eff_ea) if val is None else None
                if val is not None or cstr is not None:
                    const_val: Any = val if val is not None else cstr
                    fp_meta = (
                        self._func_ptr_meta(val)
                        if (val is not None and eff_sz == compat.get_ptr_size())
                        else None
                    )
                    self._emit_constant_leaf(
                        cf=cf,
                        iea=insn_ea,
                        pline=pline,
                        pcode=pcode,
                        micro_op=_safe_dstr(ldx_insn),
                        location=f"rodata:0x{eff_ea:x}",
                        value=const_val,
                        downstream_id=downstream_id,
                        relation=EdgeRelation.MEM_LOAD,
                        guards=guards,
                        graph=graph,
                        provenance=Provenance.STATIC_RODATA,
                        note="read-only segment constant",
                        extra_meta=fp_meta,
                    )
                    return

        # Load from address-taken local variable `&x` -> trace `x` directly!
        if addr.is_addr_of_local and addr.lvar_idx is not None:
            local_t = MlistTarget.from_lvar(
                cf.mba, addr.lvar_idx, addr.lvar_off, load_size
            )
            if local_t is not None:
                node = graph.add_node(
                    kind=NodeKind.MEM_LOAD,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=insn_ea,
                    pseudocode_line=pline,
                    pseudocode=pcode,
                    micro_op=_safe_dstr(ldx_insn),
                    location=local_t.describe(),
                )
                graph.add_edge(
                    node.node_id,
                    downstream_id,
                    EdgeRelation.MEM_LOAD,
                    guards=guards,
                )
                worklist.append(
                    _WorkItem(
                        blk_serial=bserial,
                        insn_idx=prev_idx,
                        target=local_t,
                        downstream_id=node.node_id,
                        relation=EdgeRelation.DATA_DEP,
                    )
                )
                return

        if (
            addr.base.kind == BaseKind.GLOBAL
            and isinstance(addr.base.ident, int)
            and addr.offset == 0
        ):
            mem_target: TraceTarget = GlobalTarget(
                ea=addr.base.ident, size=load_size, name=addr.base.name
            )
        else:
            mem_target = alias.to_mempath(addr, size=load_size)

        node = graph.add_node(
            kind=NodeKind.MEM_LOAD,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=insn_ea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=_safe_dstr(ldx_insn),
            location=mem_target.describe(),
        )
        graph.add_edge(
            node.node_id,
            downstream_id,
            EdgeRelation.MEM_LOAD,
            guards=guards,
        )
        worklist.append(
            _WorkItem(
                blk_serial=bserial,
                insn_idx=prev_idx,
                target=mem_target,
                downstream_id=node.node_id,
                relation=EdgeRelation.MEM_STORE,
            )
        )

    def _enqueue_mop_sources(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn_ea: Optional[int],
        mop: Any,
        prev_idx: int,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
        allow_addrof_deref: bool = False,
    ) -> None:
        """Decompose an arbitrary `mop_t` expression into backward work items/leaves."""
        if mop is None or mop.t == ida_hexrays.mop_z:
            return
        mt = mop.t
        pline, pcode = cf.get_pseudocode_for_ea(insn_ea)

        if mt in (ida_hexrays.mop_n, ida_hexrays.mop_str):
            if not self.config.include_constants:
                return
            val: Any = int(mop.nnn.value) if mt == ida_hexrays.mop_n else str(mop.cstr)
            extra_meta: Optional[Dict[str, Any]] = None
            if (
                mt == ida_hexrays.mop_n
                and isinstance(val, int)
                and val >= 0x100
                and int(getattr(mop, "size", 0) or 0) == compat.get_ptr_size()
            ):
                extra_meta = self._func_ptr_meta(val)
                if (
                    extra_meta is None
                    and val >= 0x1000
                    and IN_IDA
                    and compat.ida_segment is not None
                    and compat.ida_segment.getseg(val) is not None
                ):
                    extra_meta = {"global_ptr_ea": hex(val)}
            self._emit_constant_leaf(
                cf,
                insn_ea,
                pline,
                pcode,
                _safe_dstr(mop),
                _safe_dstr(mop),
                val,
                downstream_id,
                relation,
                guards,
                graph,
                extra_meta=extra_meta,
            )
            return

        if mt == ida_hexrays.mop_v:
            gea = int(mop.g)
            gname = compat.get_name_safe(gea) or f"0x{gea:x}"
            gsize = int(getattr(mop, "size", 0) or 0)
            fp_meta = self._func_ptr_meta(gea)
            if fp_meta is not None:
                self._emit_constant_leaf(
                    cf,
                    insn_ea,
                    pline,
                    pcode,
                    _safe_dstr(mop),
                    gname,
                    fp_meta["func_ptr_name"] or fp_meta["func_ptr_ea"],
                    downstream_id,
                    relation,
                    guards,
                    graph,
                    note="function pointer",
                    extra_meta=fp_meta,
                )
                return
            if compat.is_readonly_ea(gea) and not compat.is_executable_ea(gea):
                eff_sz = gsize if gsize in (1, 2, 4, 8) else compat.get_ptr_size()
                cval = compat.read_uint(gea, eff_sz)
                cstr = compat.read_cstring(gea) if cval is None else None
                if cval is not None or cstr is not None:
                    ro_fp_meta = (
                        self._func_ptr_meta(cval)
                        if (cval is not None and eff_sz == compat.get_ptr_size())
                        else None
                    )
                    self._emit_constant_leaf(
                        cf,
                        insn_ea,
                        pline,
                        pcode,
                        _safe_dstr(mop),
                        gname,
                        cval if cval is not None else cstr,
                        downstream_id,
                        relation,
                        guards,
                        graph,
                        provenance=Provenance.STATIC_RODATA,
                        extra_meta=ro_fp_meta,
                    )
                    return
            worklist.append(
                _WorkItem(
                    blk_serial=bserial,
                    insn_idx=prev_idx,
                    target=GlobalTarget(ea=gea, size=gsize, name=gname),
                    downstream_id=downstream_id,
                    relation=relation,
                    guards=guards,
                )
            )
            return

        if mt == ida_hexrays.mop_a and mop.a is not None:
            if mop.a.t == ida_hexrays.mop_v:
                fp_meta = self._func_ptr_meta(int(mop.a.g))
                if fp_meta is not None:
                    self._emit_constant_leaf(
                        cf,
                        insn_ea,
                        pline,
                        pcode,
                        _safe_dstr(mop),
                        _safe_dstr(mop),
                        fp_meta["func_ptr_name"] or fp_meta["func_ptr_ea"],
                        downstream_id,
                        relation,
                        guards,
                        graph,
                        note="function pointer",
                        extra_meta=fp_meta,
                    )
                    return
            addr = alias.resolve_pointer_mop(bserial, mop)
            if allow_addrof_deref and addr is not None:
                if addr.is_addr_of_local and addr.lvar_idx is not None:
                    lt = MlistTarget.from_lvar(cf.mba, addr.lvar_idx, addr.lvar_off)
                    if lt is not None:
                        worklist.append(
                            _WorkItem(
                                blk_serial=bserial,
                                insn_idx=prev_idx,
                                target=lt,
                                downstream_id=downstream_id,
                                relation=relation,
                                guards=guards,
                            )
                        )
                        return
                if addr.base.kind == BaseKind.GLOBAL and isinstance(
                    addr.base.ident, int
                ):
                    cstr = compat.read_cstring(addr.base.ident + (addr.offset or 0))
                    if cstr is not None and compat.is_readonly_ea(
                        addr.base.ident + (addr.offset or 0)
                    ):
                        self._emit_constant_leaf(
                            cf,
                            insn_ea,
                            pline,
                            pcode,
                            _safe_dstr(mop),
                            addr.base.name or _safe_dstr(mop),
                            cstr,
                            downstream_id,
                            relation,
                            guards,
                            graph,
                            provenance=Provenance.STATIC_RODATA,
                        )
                        return
                    worklist.append(
                        _WorkItem(
                            blk_serial=bserial,
                            insn_idx=prev_idx,
                            target=GlobalTarget(
                                ea=addr.base.ident + (addr.offset or 0),
                                name=addr.base.name,
                            ),
                            downstream_id=downstream_id,
                            relation=relation,
                            guards=guards,
                        )
                    )
                    return
            # Non-deref address-of expression (pointer arithmetic constant/local addr)
            addr_meta: Optional[Dict[str, Any]] = None
            if (
                addr is not None
                and addr.base.kind == BaseKind.GLOBAL
                and isinstance(addr.base.ident, int)
                and addr.offset is not None
            ):
                addr_meta = {"global_ptr_ea": hex(addr.base.ident + addr.offset)}
            self._emit_constant_leaf(
                cf,
                insn_ea,
                pline,
                pcode,
                _safe_dstr(mop),
                _safe_dstr(mop),
                _safe_dstr(mop),
                downstream_id,
                relation,
                guards,
                graph,
                note="address-of expression",
                extra_meta=addr_meta,
            )
            return

        if mt in (
            ida_hexrays.mop_l,
            ida_hexrays.mop_r,
            ida_hexrays.mop_S,
            ida_hexrays.mop_p,
        ):
            t = MlistTarget.from_mop(blk, mop, cf.mba)
            if t is not None:
                worklist.append(
                    _WorkItem(
                        blk_serial=bserial,
                        insn_idx=prev_idx,
                        target=t,
                        downstream_id=downstream_id,
                        relation=relation,
                        guards=guards,
                    )
                )
            return

        if mt == ida_hexrays.mop_d and mop.d is not None:
            sub = mop.d
            if sub.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
                self._handle_call_return_def(
                    cf=cf,
                    alias=alias,
                    blk=blk,
                    bserial=bserial,
                    top_insn=sub,
                    call_insn=sub,
                    prev_idx=prev_idx,
                    target=None,
                    downstream_id=downstream_id,
                    relation=relation,
                    guards=guards,
                    worklist=worklist,
                    graph=graph,
                )
                return
            if sub.opcode == ida_hexrays.m_ldx:
                self._handle_load_rhs(
                    cf=cf,
                    alias=alias,
                    blk=blk,
                    bserial=bserial,
                    insn_ea=insn_ea,
                    ldx_insn=sub,
                    load_size=int(getattr(mop, "size", 0) or 0),
                    prev_idx=prev_idx,
                    dst_label=_safe_dstr(mop),
                    downstream_id=downstream_id,
                    relation=relation,
                    guards=guards,
                    worklist=worklist,
                    graph=graph,
                )
                return
            shifted_sub_gea = self._try_const_global_add_sub(
                sub.opcode, sub.l, sub.r
            )
            if shifted_sub_gea is not None:
                fp_meta = self._func_ptr_meta(shifted_sub_gea)
                extra = (
                    fp_meta
                    if fp_meta is not None
                    else {"global_ptr_ea": hex(shifted_sub_gea)}
                )
                self._emit_constant_leaf(
                    cf,
                    insn_ea,
                    pline,
                    pcode,
                    _safe_dstr(sub),
                    _safe_dstr(mop),
                    hex(shifted_sub_gea),
                    downstream_id,
                    relation,
                    guards,
                    graph,
                    note="global pointer offset",
                    extra_meta=extra,
                )
                return
            if (
                sub.opcode in (ida_hexrays.m_xor, ida_hexrays.m_sub)
                and _mops_equal(sub.l, sub.r)
            ):
                self._emit_constant_leaf(
                    cf,
                    insn_ea,
                    pline,
                    pcode,
                    _safe_dstr(sub),
                    _safe_dstr(mop),
                    0,
                    downstream_id,
                    relation,
                    guards,
                    graph,
                )
                return
            nkind = (
                NodeKind.CAST if sub.opcode in _CAST_OPS else NodeKind.ARITH
            )
            node = graph.add_node(
                kind=nkind,
                func_ea=cf.func_ea,
                func_name=cf.func_name,
                insn_ea=insn_ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                micro_op=_safe_dstr(sub),
                location=_safe_dstr(mop),
            )
            graph.add_edge(node.node_id, downstream_id, relation, guards=guards)
            for child in (sub.l, sub.r):
                if child is not None and child.t != ida_hexrays.mop_z:
                    self._enqueue_mop_sources(
                        cf=cf,
                        alias=alias,
                        blk=blk,
                        bserial=bserial,
                        insn_ea=insn_ea,
                        mop=child,
                        prev_idx=prev_idx,
                        downstream_id=node.node_id,
                        relation=EdgeRelation.DATA_DEP,
                        guards=[],
                        worklist=worklist,
                        graph=graph,
                        allow_addrof_deref=allow_addrof_deref,
                    )

    def _emit_constant_leaf(
        self,
        cf: CachedFunction,
        iea: Optional[int],
        pline: Optional[int],
        pcode: str,
        micro_op: str,
        location: str,
        value: Any,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        graph: TraceGraph,
        provenance: Provenance = Provenance.STATIC_EXACT,
        note: str = "",
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not self.config.include_constants:
            return
        meta: Dict[str, Any] = {"value": value}
        if isinstance(value, int):
            meta["hex"] = hex(value)
        if note:
            meta["note"] = note
        if extra_meta:
            meta.update(extra_meta)
        leaf = graph.add_node(
            kind=NodeKind.CONSTANT,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=micro_op,
            location=f"{location} = {meta.get('hex', value)}",
            provenance=provenance,
            termination_reason=TerminationReason.CONSTANT,
            metadata=meta,
        )
        graph.add_edge(
            leaf.node_id,
            downstream_id,
            relation,
            provenance=provenance,
            guards=guards,
        )

    def _eval_rodata_mempath(
        self, mp: MemPathTarget, depth: int = 0
    ) -> Optional[int]:
        """Recursively read a pointer chain stored across read-only/RELRO tables."""
        if depth > 3 or mp.offset is None:
            return None
        if mp.base.kind == BaseKind.GLOBAL and isinstance(mp.base.ident, int):
            slot_ea = mp.base.ident + mp.offset
            if not compat.is_readonly_ea(slot_ea) or compat.is_executable_ea(slot_ea):
                return None
            return compat.read_ptr(slot_ea)
        if mp.base.kind == BaseKind.DEREF and isinstance(
            mp.base.ident, MemPathTarget
        ):
            base_ptr = self._eval_rodata_mempath(mp.base.ident, depth + 1)
            if base_ptr is None or base_ptr == 0 or base_ptr == BADADDR:
                return None
            slot_ea = base_ptr + mp.offset
            if not compat.is_readonly_ea(slot_ea) or compat.is_executable_ea(slot_ea):
                return None
            return compat.read_ptr(slot_ea)
        return None

    def _try_resolve_rodata_icall(
        self, addr: Optional[AddressExpr]
    ) -> Optional[Tuple[int, str, bool]]:
        if addr is None:
            return None
        if (
            addr.base.kind == BaseKind.GLOBAL
            and isinstance(addr.base.ident, int)
            and addr.offset is not None
        ):
            slot_ea = addr.base.ident + addr.offset
            # Direct function symbol or read-only pointer slot
            fp = self._try_resolve_func_ptr(slot_ea)
            if fp is not None:
                return fp
            return self.ctx.try_resolve_static_icall_target(slot_ea)
        if (
            addr.base.kind == BaseKind.DEREF
            and isinstance(addr.base.ident, MemPathTarget)
            and addr.offset == 0
        ):
            val = self._eval_rodata_mempath(addr.base.ident)
            return self._try_resolve_func_ptr(val)
        return None

    def _try_intra_slice_icall(
        self,
        cf: CachedFunction,
        blk: Any,
        top_insn: Any,
        call_insn: Any,
    ) -> Tuple[List[Tuple[int, str, bool]], bool]:
        """Slice `get_call_target_mop(call_insn)` intra-procedurally.

        Returns `(unique_func_targets, has_open_non_func_leaves)`.
        """
        tmop = get_call_target_mop(call_insn)
        if (
            self._resolving_icall_depth > 0
            or tmop is None
            or tmop.t == ida_hexrays.mop_z
        ):
            return ([], True)

        iea = _insn_ea(call_insn) or _insn_ea(top_insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        anchor = AnchorPoint(
            cached_func=cf,
            blk=blk,
            top_insn=top_insn,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            location_desc="icall_target",
            initial_mop=tmop,
            step_before_top=True,
            metadata={"allow_addrof_deref": False},
        )
        sub_graph = TraceGraph()
        saved_cfg = self.config
        self._resolving_icall_depth += 1
        try:
            self.config = TraceConfig(
                max_nodes=32,
                max_steps=160,
                extract_guards=False,
                include_constants=True,
            )
            self.trace_into_graph(anchors=[anchor], graph=sub_graph, node_budget=32)
        except Exception:
            return ([], True)
        finally:
            self._resolving_icall_depth -= 1
            self.config = saved_cfg

        targets: List[Tuple[int, str, bool]] = []
        seen_eas: Set[int] = set()
        has_open = bool(sub_graph.stats.get("truncated"))
        for leaf in sub_graph.leaf_nodes():
            fp_hex = leaf.metadata.get("func_ptr_ea")
            if isinstance(fp_hex, str) and fp_hex.startswith("0x"):
                fea = int(fp_hex, 16)
                if fea not in seen_eas:
                    seen_eas.add(fea)
                    targets.append(
                        (
                            fea,
                            str(leaf.metadata.get("func_ptr_name") or f"sub_{fea:x}"),
                            bool(leaf.metadata.get("is_external", False)),
                        )
                    )
            else:
                # Ignore NULL constant in `cb = NULL; if (...) cb = fn;`? Still open/nullable,
                # only non-NULL open leaves mean unknown target.
                if (
                    leaf.termination_reason == TerminationReason.CONSTANT
                    and leaf.metadata.get("value") == 0
                ):
                    continue
                has_open = True
        return (targets, has_open)

    def _resolve_call_semantics(
        self,
        call_insn: Any,
        bserial: int,
        alias: AliasIndex,
        cf: Optional[CachedFunction] = None,
        blk: Optional[Any] = None,
        top_insn: Optional[Any] = None,
    ) -> Tuple[
        Optional[int],
        str,
        bool,
        bool,
        Optional[FunctionSummary],
        Optional[str],
        List[Dict[str, Any]],
    ]:
        """Return `(callee_ea, name, is_ext, is_unres_icall, summary, res_kind, candidates)`."""
        if call_insn.opcode == ida_hexrays.m_icall:
            tmop = get_call_target_mop(call_insn)
            addr = alias.resolve_pointer_mop(bserial, tmop)
            ro_tgt = self._try_resolve_rodata_icall(addr)
            if ro_tgt is not None:
                rea, rname, is_ext = ro_tgt
                return (
                    rea,
                    rname,
                    is_ext,
                    False,
                    self.summaries.lookup(rname),
                    "rodata_slot",
                    [],
                )

            candidates: List[Dict[str, Any]] = []
            if cf is not None and blk is not None and top_insn is not None:
                intra_tgts, has_open = self._try_intra_slice_icall(
                    cf, blk, top_insn, call_insn
                )
                if len(intra_tgts) == 1 and not has_open:
                    rea, rname, is_ext = intra_tgts[0]
                    return (
                        rea,
                        rname,
                        is_ext,
                        False,
                        self.summaries.lookup(rname),
                        "intra_slice",
                        [],
                    )
                for tea, tname, t_ext in intra_tgts:
                    candidates.append(
                        {"ea": hex(tea), "name": tname, "is_external": t_ext}
                    )

            return (
                None,
                _safe_dstr(tmop, "<icall>"),
                False,
                True,
                None,
                None,
                candidates,
            )

        rea, rname, is_ext = describe_callee_mop(call_insn, self.ctx)
        summary = self.summaries.lookup(rname)
        return (rea, rname, is_ext, False, summary, None, [])

    def _handle_call_return_def(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        top_insn: Any,
        call_insn: Any,
        prev_idx: int,
        target: Optional[TraceTarget],
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        iea = _insn_ea(call_insn) or _insn_ea(top_insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        (
            rea,
            rname,
            is_ext,
            is_icall_unres,
            summary,
            icall_res_kind,
            icall_cands,
        ) = self._resolve_call_semantics(
            call_insn, bserial, alias, cf=cf, blk=blk, top_insn=top_insn
        )
        args = list(call_insn.d.f.args) if (call_insn.d and call_insn.d.f) else []
        loc = target.describe() if target is not None else f"{rname}()"
        meta: Dict[str, Any] = {
            "callee": rname,
            "callee_ea": hex(rea) if rea is not None else None,
            "call_ea": hex(iea) if iea is not None else None,
            "call_kind": "ret",
            "args": [_safe_dstr(a) for a in args],
        }
        if icall_res_kind:
            meta["icall_resolution"] = icall_res_kind
        if icall_cands:
            meta["static_candidates"] = icall_cands

        if is_icall_unres:
            leaf = graph.add_node(
                kind=NodeKind.INDIRECT_CALL,
                func_ea=cf.func_ea,
                func_name=cf.func_name,
                insn_ea=iea,
                pseudocode_line=pline,
                pseudocode=pcode,
                micro_op=_safe_dstr(call_insn),
                location=loc,
                termination_reason=TerminationReason.UNRESOLVED_INDIRECT_CALL,
                metadata=meta,
            )
            graph.add_edge(leaf.node_id, downstream_id, relation, guards=guards)
            return

        if summary is not None:
            if summary.ret_is_source:
                leaf = graph.add_node(
                    kind=NodeKind.TAINT_SOURCE,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=iea,
                    pseudocode_line=pline,
                    pseudocode=pcode,
                    micro_op=_safe_dstr(call_insn),
                    location=f"{rname}()",
                    provenance=Provenance.STATIC_SUMMARY,
                    termination_reason=TerminationReason.TAINT_SOURCE,
                    metadata=meta,
                )
                graph.add_edge(
                    leaf.node_id,
                    downstream_id,
                    EdgeRelation.CALL_RET,
                    provenance=Provenance.STATIC_SUMMARY,
                    guards=guards,
                )
                return

            if summary.ret_const is not None:
                self._emit_constant_leaf(
                    cf,
                    iea,
                    pline,
                    pcode,
                    _safe_dstr(call_insn),
                    f"{rname}()",
                    summary.ret_const,
                    downstream_id,
                    EdgeRelation.CALL_RET,
                    guards,
                    graph,
                    provenance=Provenance.STATIC_SUMMARY,
                    note=summary.note,
                )
                return

            if summary.ret_deps:
                node = graph.add_node(
                    kind=NodeKind.SUMMARY_PROPAGATION,
                    func_ea=cf.func_ea,
                    func_name=cf.func_name,
                    insn_ea=iea,
                    pseudocode_line=pline,
                    pseudocode=pcode,
                    micro_op=_safe_dstr(call_insn),
                    location=f"{rname}() -> {loc}",
                    provenance=Provenance.STATIC_SUMMARY,
                    metadata=meta,
                )
                graph.add_edge(
                    node.node_id,
                    downstream_id,
                    EdgeRelation.SUMMARY,
                    provenance=Provenance.STATIC_SUMMARY,
                    guards=guards,
                )
                for dep_idx in summary.ret_deps:
                    if 0 <= dep_idx < len(args):
                        self._enqueue_mop_sources(
                            cf=cf,
                            alias=alias,
                            blk=blk,
                            bserial=bserial,
                            insn_ea=iea,
                            mop=args[dep_idx],
                            prev_idx=prev_idx,
                            downstream_id=node.node_id,
                            relation=EdgeRelation.CALL_ARG,
                            guards=[],
                            worklist=worklist,
                            graph=graph,
                            allow_addrof_deref=True,
                        )
                return

        nkind = NodeKind.OPAQUE_CALL if is_ext else NodeKind.CALL_RET
        term = (
            TerminationReason.OPAQUE_CALL
            if is_ext
            else TerminationReason.CALL_BOUNDARY
        )
        leaf = graph.add_node(
            kind=nkind,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=_safe_dstr(call_insn),
            location=f"{rname}()",
            termination_reason=term,
            metadata=meta,
        )
        graph.add_edge(leaf.node_id, downstream_id, EdgeRelation.CALL_RET, guards=guards)

    def _handle_call_outparams(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        top_insn: Any,
        call_insn: Any,
        prev_idx: int,
        target: TraceTarget,
        downstream_id: str,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> bool:
        """Check if `call_insn` writes to `target` via a pointer argument.

        Returns True when a summary rule performs a strong overwrite of `target`.
        """
        if call_insn.d is None or call_insn.d.f is None:
            return False
        args = list(call_insn.d.f.args)
        matched_args: List[Tuple[int, OverlapKind]] = []
        for idx, arg_mop in enumerate(args):
            ov = self._match_arg_to_target(bserial, arg_mop, target, alias)
            if ov != OverlapKind.NONE:
                matched_args.append((idx, ov))
        if not matched_args:
            return False

        iea = _insn_ea(call_insn) or _insn_ea(top_insn)
        pline, pcode = cf.get_pseudocode_for_ea(iea)
        (
            rea,
            rname,
            is_ext,
            is_icall_unres,
            summary,
            icall_res_kind,
            icall_cands,
        ) = self._resolve_call_semantics(
            call_insn, bserial, alias, cf=cf, blk=blk, top_insn=top_insn
        )
        out_offset: Optional[int] = 0
        out_size = int(getattr(target, "size", 0) or 0)
        if isinstance(target, MemPathTarget):
            out_offset = target.offset
            out_size = target.size
        elif isinstance(target, MlistTarget):
            first_addr = alias.resolve_pointer_mop(bserial, args[matched_args[0][0]])
            if first_addr is not None and first_addr.is_addr_of_local:
                out_offset = target.lvar_off - first_addr.lvar_off
        meta: Dict[str, Any] = {
            "callee": rname,
            "callee_ea": hex(rea) if rea is not None else None,
            "call_ea": hex(iea) if iea is not None else None,
            "call_kind": "outparam",
            "matched_args": [m[0] for m in matched_args],
            "out_offset": out_offset,
            "out_size": out_size,
            "args": [_safe_dstr(a) for a in args],
        }
        if icall_res_kind:
            meta["icall_resolution"] = icall_res_kind
        if icall_cands:
            meta["static_candidates"] = icall_cands

        if summary is not None:
            rule_map: Dict[int, OutParamRule] = {
                r.dst_arg: r for r in summary.out_params
            }
            for arg_idx, ov in matched_args:
                rule = rule_map.get(arg_idx)
                if rule is None:
                    continue
                if rule.is_source:
                    leaf = graph.add_node(
                        kind=NodeKind.TAINT_SOURCE,
                        func_ea=cf.func_ea,
                        func_name=cf.func_name,
                        insn_ea=iea,
                        pseudocode_line=pline,
                        pseudocode=pcode,
                        micro_op=_safe_dstr(call_insn),
                        location=f"{rname}.arg[{arg_idx}] -> {target.describe()}",
                        provenance=Provenance.STATIC_SUMMARY,
                        termination_reason=TerminationReason.TAINT_SOURCE,
                        metadata=meta,
                    )
                    graph.add_edge(
                        leaf.node_id,
                        downstream_id,
                        EdgeRelation.OUT_PARAM,
                        provenance=Provenance.STATIC_SUMMARY,
                        guards=guards,
                    )
                    return ov == OverlapKind.EXACT

                if rule.const_value is not None:
                    self._emit_constant_leaf(
                        cf,
                        iea,
                        pline,
                        pcode,
                        _safe_dstr(call_insn),
                        f"{rname}.arg[{arg_idx}]",
                        rule.const_value,
                        downstream_id,
                        EdgeRelation.OUT_PARAM,
                        guards,
                        graph,
                        provenance=Provenance.STATIC_SUMMARY,
                        note=rule.note,
                    )
                    return ov == OverlapKind.EXACT

                if rule.src_args:
                    node = graph.add_node(
                        kind=NodeKind.SUMMARY_PROPAGATION,
                        func_ea=cf.func_ea,
                        func_name=cf.func_name,
                        insn_ea=iea,
                        pseudocode_line=pline,
                        pseudocode=pcode,
                        micro_op=_safe_dstr(call_insn),
                        location=f"{rname}.arg[{arg_idx}] -> {target.describe()}",
                        provenance=Provenance.STATIC_SUMMARY,
                        metadata=meta,
                    )
                    graph.add_edge(
                        node.node_id,
                        downstream_id,
                        EdgeRelation.SUMMARY,
                        provenance=Provenance.STATIC_SUMMARY,
                        guards=guards,
                    )
                    for sidx in rule.src_args:
                        if 0 <= sidx < len(args):
                            self._enqueue_summary_src_arg(
                                cf=cf,
                                alias=alias,
                                blk=blk,
                                bserial=bserial,
                                insn_ea=iea,
                                src_mop=args[sidx],
                                src_is_deref=rule.src_is_deref,
                                prev_idx=prev_idx,
                                downstream_id=node.node_id,
                                worklist=worklist,
                                graph=graph,
                            )
                    return ov == OverlapKind.EXACT

        # No matching summary: record potential out-param / icall and keep weak-updating.
        if is_icall_unres:
            nkind = NodeKind.INDIRECT_CALL
            term = TerminationReason.UNRESOLVED_INDIRECT_CALL
        elif is_ext:
            nkind = NodeKind.CALL_OUTPARAM
            term = TerminationReason.OPAQUE_CALL
        else:
            nkind = NodeKind.CALL_OUTPARAM
            term = TerminationReason.CALL_BOUNDARY

        node = graph.add_node(
            kind=nkind,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=iea,
            pseudocode_line=pline,
            pseudocode=pcode,
            micro_op=_safe_dstr(call_insn),
            location=f"{rname}(&{target.describe()})",
            provenance=Provenance.STATIC_MAY_ALIAS,
            confidence=0.6,
            termination_reason=term,
            metadata=meta,
        )
        graph.add_edge(
            node.node_id,
            downstream_id,
            EdgeRelation.OUT_PARAM,
            provenance=Provenance.STATIC_MAY_ALIAS,
            confidence=0.6,
            guards=guards,
        )
        return False

    def _enqueue_summary_src_arg(
        self,
        cf: CachedFunction,
        alias: AliasIndex,
        blk: Any,
        bserial: int,
        insn_ea: Optional[int],
        src_mop: Any,
        src_is_deref: bool,
        prev_idx: int,
        downstream_id: str,
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        if not src_is_deref:
            self._enqueue_mop_sources(
                cf=cf,
                alias=alias,
                blk=blk,
                bserial=bserial,
                insn_ea=insn_ea,
                mop=src_mop,
                prev_idx=prev_idx,
                downstream_id=downstream_id,
                relation=EdgeRelation.CALL_ARG,
                guards=[],
                worklist=worklist,
                graph=graph,
                allow_addrof_deref=False,
            )
            return

        addr = alias.resolve_pointer_mop(bserial, src_mop)
        if addr is not None:
            if addr.is_addr_of_local and addr.lvar_idx is not None:
                lt = MlistTarget.from_lvar(cf.mba, addr.lvar_idx, addr.lvar_off)
                if lt is not None:
                    worklist.append(
                        _WorkItem(
                            blk_serial=bserial,
                            insn_idx=prev_idx,
                            target=lt,
                            downstream_id=downstream_id,
                            relation=EdgeRelation.CALL_ARG,
                        )
                    )
                    return
            if (
                addr.base.kind == BaseKind.GLOBAL
                and isinstance(addr.base.ident, int)
                and addr.offset is not None
            ):
                eff_ea = addr.base.ident + addr.offset
                if compat.is_readonly_ea(eff_ea):
                    cstr = compat.read_cstring(eff_ea)
                    if cstr is not None:
                        pline, pcode = cf.get_pseudocode_for_ea(insn_ea)
                        self._emit_constant_leaf(
                            cf,
                            insn_ea,
                            pline,
                            pcode,
                            _safe_dstr(src_mop),
                            f"rodata:0x{eff_ea:x}",
                            cstr,
                            downstream_id,
                            EdgeRelation.CALL_ARG,
                            [],
                            graph,
                            provenance=Provenance.STATIC_RODATA,
                        )
                        return
                worklist.append(
                    _WorkItem(
                        blk_serial=bserial,
                        insn_idx=prev_idx,
                        target=GlobalTarget(ea=eff_ea, name=addr.base.name),
                        downstream_id=downstream_id,
                        relation=EdgeRelation.CALL_ARG,
                    )
                )
                return
            if addr.base.kind != BaseKind.REG:
                mp = alias.to_mempath(addr, size=0)
                worklist.append(
                    _WorkItem(
                        blk_serial=bserial,
                        insn_idx=prev_idx,
                        target=mp,
                        downstream_id=downstream_id,
                        relation=EdgeRelation.CALL_ARG,
                    )
                )
                return

        self._enqueue_mop_sources(
            cf=cf,
            alias=alias,
            blk=blk,
            bserial=bserial,
            insn_ea=insn_ea,
            mop=src_mop,
            prev_idx=prev_idx,
            downstream_id=downstream_id,
            relation=EdgeRelation.CALL_ARG,
            guards=[],
            worklist=worklist,
            graph=graph,
            allow_addrof_deref=True,
        )

    @staticmethod
    def _match_arg_to_target(
        bserial: int, arg_mop: Any, target: TraceTarget, alias: AliasIndex
    ) -> OverlapKind:
        addr = alias.resolve_pointer_mop(bserial, arg_mop)
        if addr is None:
            return OverlapKind.NONE
        if isinstance(target, MlistTarget):
            if (
                target.lvar_idx is not None
                and addr.is_addr_of_local
                and addr.lvar_idx == target.lvar_idx
            ):
                if addr.lvar_off == 0 and target.lvar_off == 0:
                    return OverlapKind.EXACT
                return OverlapKind.MAY_ALIAS
            return OverlapKind.NONE
        if isinstance(target, GlobalTarget):
            if (
                addr.base.kind == BaseKind.GLOBAL
                and isinstance(addr.base.ident, int)
                and addr.offset is not None
            ):
                return target.overlap_range(addr.base.ident + addr.offset, 0)
            return OverlapKind.NONE
        if isinstance(target, MemPathTarget):
            arg_mp = alias.to_mempath(addr, size=0)
            return target.overlap(arg_mp)
        return OverlapKind.NONE

    def _handle_block_entry(
        self,
        cf: CachedFunction,
        blk: Any,
        block_insns: Dict[int, List[Any]],
        target: TraceTarget,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        worklist: List[_WorkItem],
        graph: TraceGraph,
    ) -> None:
        preds = [int(p) for p in blk.predset]
        # Exclude virtual entry block 0 if it has no instructions and no preds.
        if not preds or (int(blk.serial) == 0):
            self._emit_entry_leaf(
                cf, target, downstream_id, relation, guards, graph
            )
            return

        real_preds_pushed = False
        for pred_serial in preds:
            pred_blk = cf.mba.get_mblock(pred_serial)
            if pred_blk is None:
                continue
            pred_insns = block_insns.get(pred_serial, [])
            if pred_serial == 0 and not pred_insns and not list(pred_blk.predset):
                continue
            real_preds_pushed = True
            edge_guards = list(guards)
            if self.config.extract_guards and pred_insns:
                g = self._extract_branch_guard(
                    cf, pred_blk, pred_insns, int(blk.serial), target
                )
                if g is not None:
                    edge_guards.append(g)
            worklist.append(
                _WorkItem(
                    blk_serial=pred_serial,
                    insn_idx=len(pred_insns) - 1,
                    target=target,
                    downstream_id=downstream_id,
                    relation=relation,
                    guards=edge_guards,
                )
            )

        if not real_preds_pushed:
            self._emit_entry_leaf(
                cf, target, downstream_id, relation, guards, graph
            )

    def _emit_entry_leaf(
        self,
        cf: CachedFunction,
        target: TraceTarget,
        downstream_id: str,
        relation: EdgeRelation,
        guards: List[GuardCondition],
        graph: TraceGraph,
    ) -> None:
        if isinstance(target, GlobalTarget) or (
            isinstance(target, MemPathTarget)
            and target.base.kind == BaseKind.GLOBAL
        ):
            if isinstance(target, GlobalTarget):
                gea = target.ea
                gsize = target.size
                gname = target.name or target.describe()
            else:
                gea = (
                    int(target.base.ident) + (target.offset or 0)
                    if isinstance(target.base.ident, int)
                    else None
                )
                gsize = target.size
                gname = target.base.name or target.describe()
            leaf = graph.add_node(
                kind=NodeKind.GLOBAL_READ,
                func_ea=cf.func_ea,
                func_name=cf.func_name,
                insn_ea=cf.func_ea,
                pseudocode_line=None,
                pseudocode="",
                micro_op="entry",
                location=target.describe(),
                termination_reason=TerminationReason.GLOBAL_ENTRY,
                metadata={
                    "global_ea": hex(gea) if gea is not None else None,
                    "global_size": gsize,
                    "global_name": gname,
                },
            )
            graph.add_edge(leaf.node_id, downstream_id, relation, guards=guards)
            return

        param_idx: Optional[int] = None
        param_name = ""
        is_mem_deref = False
        field_offset: Optional[int] = None
        field_size = 0
        field_name = ""
        if isinstance(target, MlistTarget) and target.lvar_idx is not None:
            if 0 <= target.lvar_idx < len(cf.lvars):
                lv = cf.lvars[target.lvar_idx]
                if compat.is_arg_lvar(lv):
                    param_idx = target.lvar_idx
                    param_name = str(lv.name or f"a{param_idx}")
        elif (
            isinstance(target, MemPathTarget)
            and target.base.kind == BaseKind.VAR
            and isinstance(target.base.ident, int)
        ):
            idx = target.base.ident
            if 0 <= idx < len(cf.lvars) and compat.is_arg_lvar(cf.lvars[idx]):
                param_idx = idx
                param_name = str(cf.lvars[idx].name or f"a{idx}")
                is_mem_deref = True
                field_offset = target.offset
                field_size = target.size
                field_name = target.field_name

        if param_idx is not None:
            # Compute ordinal argument index among arg lvars.
            arg_ord = sum(
                1
                for i, lv in enumerate(cf.lvars)
                if i < param_idx and compat.is_arg_lvar(lv)
            )
            leaf = graph.add_node(
                kind=NodeKind.PARAM,
                func_ea=cf.func_ea,
                func_name=cf.func_name,
                insn_ea=cf.func_ea,
                pseudocode_line=1 if cf.pseudocode_lines else None,
                pseudocode=cf.pseudocode_lines[0].strip()
                if cf.pseudocode_lines
                else "",
                micro_op="param",
                location=target.describe(),
                termination_reason=TerminationReason.PARAM,
                metadata={
                    "arg_idx": arg_ord,
                    "param_name": param_name,
                    "is_mem_deref": is_mem_deref,
                    "field_offset": field_offset,
                    "field_size": field_size,
                    "field_name": field_name,
                },
            )
            graph.add_edge(leaf.node_id, downstream_id, relation, guards=guards)
            return

        leaf = graph.add_node(
            kind=NodeKind.NO_WRITER_FOUND,
            func_ea=cf.func_ea,
            func_name=cf.func_name,
            insn_ea=cf.func_ea,
            pseudocode_line=None,
            pseudocode="",
            micro_op="entry",
            location=target.describe(),
            termination_reason=TerminationReason.NO_WRITER_FOUND,
        )
        graph.add_edge(leaf.node_id, downstream_id, relation, guards=guards)

    def _extract_branch_guard(
        self,
        cf: CachedFunction,
        pred_blk: Any,
        pred_insns: List[Any],
        succ_serial: int,
        target: TraceTarget,
    ) -> Optional[GuardCondition]:
        tail = pred_insns[-1]
        if tail.opcode not in _COND_JUMP_OPS:
            return None

        # Identify whether succ_serial is the taken branch.
        taken = False
        if tail.d is not None and tail.d.t == ida_hexrays.mop_b:
            taken = int(tail.d.b) == succ_serial

        relates = False
        use_ml = pred_blk.build_use_list(tail, ida_hexrays.MAY_ACCESS)
        if isinstance(target, MlistTarget):
            if target.has_common(use_ml):
                relates = True
            elif target.lvar_idx is not None:
                for mop in iter_insn_mops(tail):
                    if mop.t == ida_hexrays.mop_l and int(mop.l.idx) == target.lvar_idx:
                        relates = True
                        break
        elif (
            isinstance(target, MemPathTarget)
            and target.base.kind == BaseKind.VAR
            and isinstance(target.base.ident, int)
        ):
            for mop in iter_insn_mops(tail):
                if mop.t == ida_hexrays.mop_l and int(mop.l.idx) == target.base.ident:
                    relates = True
                    break

        # Also inspect preceding m_set* if `tail` is `jcnd` testing a flag/temp.
        cmp_insn = tail
        if not relates and tail.opcode == ida_hexrays.m_jcnd and len(pred_insns) >= 2:
            prev_i = pred_insns[-2]
            if prev_i.opcode in _SET_CMP_OPS:
                cmp_ml = pred_blk.build_use_list(prev_i, ida_hexrays.MAY_ACCESS)
                if isinstance(target, MlistTarget) and target.has_common(cmp_ml):
                    relates = True
                    cmp_insn = prev_i
                elif isinstance(target, MlistTarget) and target.lvar_idx is not None:
                    for mop in iter_insn_mops(prev_i):
                        if (
                            mop.t == ida_hexrays.mop_l
                            and int(mop.l.idx) == target.lvar_idx
                        ):
                            relates = True
                            cmp_insn = prev_i
                            break

        if not relates:
            return None

        gea = _insn_ea(cmp_insn) or _insn_ea(tail)
        pline, pcode = cf.get_pseudocode_for_ea(gea)
        op_name = _safe_dstr(cmp_insn) or str(cmp_insn.opcode)
        return GuardCondition(
            ea=gea,
            pseudocode_line=pline,
            pseudocode=pcode,
            opcode=op_name,
            taken=taken,
            description=f"{'taken' if taken else 'fallthrough'} branch on {op_name}",
        )
