"""Context-sensitive inter-procedural backward data-flow tracing engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from bintracer import compat
from bintracer.anchor import parse_ea, resolve_anchor
from bintracer.compat import IN_IDA
from bintracer.core.intra_backward import IntraBackwardTracer, TraceConfig
from bintracer.core.oracle import (
    GuardedOracle,
    NullOracle,
    ObstacleContext,
    ObstacleKind,
    OracleResolver,
)
from bintracer.core.summaries import FunctionSummary, OutParamRule, SummaryRegistry
from bintracer.ida_ctx import DecompileCache
from bintracer.model.graph import (
    EdgeRelation,
    NodeKind,
    Provenance,
    TerminationReason,
    TraceGraph,
    TraceNode,
)


@dataclass(frozen=True)
class CallFrame:
    """Single call-site frame on a Call-String context stack."""

    caller_ea: int
    call_ea: int
    call_node_id: str
    callee_ea: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "caller_ea": hex(self.caller_ea),
            "call_ea": hex(self.call_ea),
            "call_node_id": self.call_node_id,
            "callee_ea": hex(self.callee_ea),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CallFrame":
        return cls(
            caller_ea=int(parse_ea(data["caller_ea"]) or 0),
            call_ea=int(parse_ea(data["call_ea"]) or 0),
            call_node_id=str(data["call_node_id"]),
            callee_ea=int(parse_ea(data["callee_ea"]) or 0),
        )


@dataclass(frozen=True)
class CallStack:
    """Immutable Call-String context for context-sensitive inter-procedural slicing."""

    frames: Tuple[CallFrame, ...] = ()

    @property
    def depth(self) -> int:
        return len(self.frames)

    @property
    def top(self) -> Optional[CallFrame]:
        return self.frames[-1] if self.frames else None

    def push(self, frame: CallFrame) -> "CallStack":
        return CallStack(self.frames + (frame,))

    def pop(self) -> Tuple[CallFrame, "CallStack"]:
        if not self.frames:
            raise IndexError("Cannot pop from empty CallStack")
        return (self.frames[-1], CallStack(self.frames[:-1]))

    def contains_callee(self, callee_ea: int) -> bool:
        return any(f.callee_ea == callee_ea for f in self.frames)

    def key(self) -> Tuple[Tuple[int, int, int], ...]:
        return tuple((f.caller_ea, f.call_ea, f.callee_ea) for f in self.frames)

    def to_list(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.frames]

    @classmethod
    def from_list(cls, items: List[Dict[str, Any]]) -> "CallStack":
        return cls(tuple(CallFrame.from_dict(x) for x in items))


@dataclass
class InterTraceConfig:
    """Configuration limits and expansion policies for `InterProceduralTracer`."""

    max_depth: int = 3
    max_callers_per_func: int = 8
    max_global_writers: int = 6
    max_total_nodes: int = 500
    intra_config: TraceConfig = field(default_factory=TraceConfig)
    expand_callers: bool = True
    expand_callees: bool = True
    expand_outparams: bool = True
    expand_globals: bool = True
    use_oracle: bool = True


_RESTORE_TERM_BY_KIND: Dict[NodeKind, TerminationReason] = {
    NodeKind.PARAM: TerminationReason.PARAM,
    NodeKind.CALL_RET: TerminationReason.CALL_BOUNDARY,
    NodeKind.CALL_OUTPARAM: TerminationReason.CALL_BOUNDARY,
    NodeKind.GLOBAL_READ: TerminationReason.GLOBAL_ENTRY,
    NodeKind.INDIRECT_CALL: TerminationReason.UNRESOLVED_INDIRECT_CALL,
    NodeKind.OPAQUE_CALL: TerminationReason.OPAQUE_CALL,
}


class InterProceduralTracer:
    """Context-sensitive inter-procedural backward slicer with Oracle fallback."""

    def __init__(
        self,
        ctx: Optional[DecompileCache] = None,
        summaries: Optional[SummaryRegistry] = None,
        oracle: Optional[OracleResolver] = None,
        config: Optional[InterTraceConfig] = None,
        intra_tracer: Optional[IntraBackwardTracer] = None,
        intra_runner: Optional[Callable[..., List[TraceNode]]] = None,
        caller_finder: Optional[Callable[[int], List[Tuple[int, int]]]] = None,
        global_writer_finder: Optional[Callable[[int], List[Tuple[int, bool]]]] = None,
        context_builder: Optional[
            Callable[[TraceNode, ObstacleKind], ObstacleContext]
        ] = None,
    ) -> None:
        self.config = config or InterTraceConfig()
        self.summaries = summaries or SummaryRegistry()
        self.ctx = ctx if ctx is not None else (DecompileCache() if IN_IDA else None)
        self.intra_tracer = intra_tracer or IntraBackwardTracer(
            ctx=self.ctx,
            summaries=self.summaries,
            config=self.config.intra_config,
        )

        if isinstance(oracle, GuardedOracle):
            self.oracle = oracle
        else:
            inner = oracle if oracle is not None else NullOracle()
            validator = compat.resolve_func_ea if IN_IDA else None
            self.oracle = GuardedOracle(inner=inner, func_validator=validator)

        self._intra_runner = intra_runner
        self._caller_finder = caller_finder
        self._global_writer_finder = global_writer_finder
        self._context_builder = context_builder

    def trace(self, query: Dict[str, Any]) -> TraceGraph:
        """Execute a context-sensitive inter-procedural backward trace."""
        eff_config = self._config_for_query(query)
        graph = TraceGraph(query=dict(query))
        initial_leaves = self._run_intra(
            query=query,
            graph=graph,
            parent_node_id=None,
            parent_relation=EdgeRelation.DATA_DEP,
            parent_provenance=Provenance.STATIC_EXACT,
            parent_confidence=1.0,
            max_total_nodes=eff_config.max_total_nodes,
        )

        worklist: List[Tuple[TraceNode, CallStack, int]] = [
            (leaf, CallStack(), 0) for leaf in initial_leaves
        ]
        inter_hops = self._run_worklist(graph, worklist, eff_config)
        self._finalize_stats(graph, inter_hops)
        return graph

    def expand_node(
        self, graph: TraceGraph, node_id: str, extra_depth: int = 1
    ) -> TraceGraph:
        """Incrementally expand a stopped boundary / MAX_DEPTH node in `graph`."""
        node = graph.nodes.get(node_id)
        if node is None:
            raise KeyError(f"Node {node_id!r} not found in TraceGraph.")

        saved_stack_raw = node.metadata.pop("_call_stack", None)
        stack = (
            CallStack.from_list(saved_stack_raw)
            if isinstance(saved_stack_raw, list)
            else CallStack()
        )
        if node.termination_reason == TerminationReason.MAX_DEPTH:
            restored = _RESTORE_TERM_BY_KIND.get(node.kind)
            if restored is not None:
                node.termination_reason = restored

        node.metadata.pop("expandable", None)
        eff_config = InterTraceConfig(
            max_depth=max(1, int(extra_depth)),
            max_callers_per_func=self.config.max_callers_per_func,
            max_global_writers=self.config.max_global_writers,
            max_total_nodes=max(
                self.config.max_total_nodes, len(graph.nodes) + 200
            ),
            intra_config=self.config.intra_config,
            expand_callers=self.config.expand_callers,
            expand_callees=self.config.expand_callees,
            expand_outparams=self.config.expand_outparams,
            expand_globals=self.config.expand_globals,
            use_oracle=self.config.use_oracle,
        )
        hops = self._run_worklist(graph, [(node, stack, 0)], eff_config)
        prev_hops = int(graph.stats.get("inter_hops", 0) or 0)
        self._finalize_stats(graph, prev_hops + hops)
        return graph

    def compute_function_summary(
        self, func_ea_or_name: Union[int, str]
    ) -> FunctionSummary:
        """Compute and cache a `FunctionSummary` for an internal function."""
        compat.require_ida()
        if self.ctx is None:
            raise RuntimeError("DecompileCache is required to compute summaries.")
        cf = self.ctx.get(func_ea_or_name)
        existing = self.summaries.lookup(cf.func_name)
        if existing is not None:
            return existing

        ret_deps: List[int] = []
        ret_is_source = False
        try:
            ret_graph = self.intra_tracer.trace(
                {"kind": "return", "func_ea": cf.func_ea}
            )
            for leaf in ret_graph.leaf_nodes():
                if leaf.termination_reason == TerminationReason.TAINT_SOURCE:
                    ret_is_source = True
                elif leaf.termination_reason == TerminationReason.PARAM:
                    aidx = leaf.metadata.get("arg_idx")
                    if isinstance(aidx, int) and aidx not in ret_deps:
                        ret_deps.append(aidx)
        except Exception:
            pass

        out_params: List[OutParamRule] = []
        arg_lvars = [lv for lv in cf.lvars if lv.is_arg_var()]
        for aidx, lv in enumerate(arg_lvars):
            try:
                is_ptr = bool(lv.type().is_ptr())
            except Exception:
                is_ptr = False
            if not is_ptr:
                continue
            try:
                op_graph = self.intra_tracer.trace(
                    {
                        "kind": "out_param",
                        "func_ea": cf.func_ea,
                        "arg_idx": aidx,
                        "field_offset": 0,
                    }
                )
                src_args: List[int] = []
                is_src = False
                has_write = any(
                    n.kind in (NodeKind.MEM_WRITE, NodeKind.SUMMARY_PROPAGATION, NodeKind.TAINT_SOURCE)
                    for n in op_graph.nodes.values()
                )
                if not has_write:
                    continue
                for leaf in op_graph.leaf_nodes():
                    if leaf.termination_reason == TerminationReason.TAINT_SOURCE:
                        is_src = True
                    elif leaf.termination_reason == TerminationReason.PARAM:
                        sidx = leaf.metadata.get("arg_idx")
                        if isinstance(sidx, int) and sidx != aidx and sidx not in src_args:
                            src_args.append(sidx)
                if is_src or src_args:
                    out_params.append(
                        OutParamRule(
                            dst_arg=aidx,
                            src_args=sorted(src_args),
                            is_source=is_src,
                            note="computed intra summary",
                        )
                    )
            except Exception:
                continue

        summary = FunctionSummary(
            name=cf.func_name,
            ret_deps=sorted(ret_deps),
            ret_is_source=ret_is_source,
            out_params=out_params,
            note="auto-computed",
        )
        self.summaries.register(summary)
        return summary

    def _config_for_query(self, query: Dict[str, Any]) -> InterTraceConfig:
        return InterTraceConfig(
            max_depth=int(query.get("max_depth", self.config.max_depth)),
            max_callers_per_func=int(
                query.get("max_callers_per_func", self.config.max_callers_per_func)
            ),
            max_global_writers=int(
                query.get("max_global_writers", self.config.max_global_writers)
            ),
            max_total_nodes=int(
                query.get("max_total_nodes", self.config.max_total_nodes)
            ),
            intra_config=self.config.intra_config,
            expand_callers=bool(
                query.get("expand_callers", self.config.expand_callers)
            ),
            expand_callees=bool(
                query.get("expand_callees", self.config.expand_callees)
            ),
            expand_outparams=bool(
                query.get("expand_outparams", self.config.expand_outparams)
            ),
            expand_globals=bool(
                query.get("expand_globals", self.config.expand_globals)
            ),
            use_oracle=bool(query.get("use_oracle", self.config.use_oracle)),
        )

    def _run_intra(
        self,
        query: Dict[str, Any],
        graph: TraceGraph,
        parent_node_id: Optional[str],
        parent_relation: EdgeRelation,
        parent_provenance: Provenance,
        parent_confidence: float,
        max_total_nodes: int,
    ) -> List[TraceNode]:
        if self._intra_runner is not None:
            return self._intra_runner(
                query=query,
                graph=graph,
                parent_node_id=parent_node_id,
                parent_relation=parent_relation,
                parent_provenance=parent_provenance,
                parent_confidence=parent_confidence,
                node_budget=max_total_nodes,
            )
        if self.ctx is None:
            raise RuntimeError("No DecompileCache or intra_runner configured.")
        anchors = resolve_anchor(query, self.ctx)
        if not anchors:
            return []
        return self.intra_tracer.trace_into_graph(
            anchors=anchors,
            graph=graph,
            parent_node_id=parent_node_id,
            parent_relation=parent_relation,
            parent_provenance=parent_provenance,
            parent_confidence=parent_confidence,
            node_budget=max_total_nodes,
        )

    def _find_callers(self, func_ea: int) -> List[Tuple[int, int]]:
        if self._caller_finder is not None:
            return self._caller_finder(func_ea)
        if self.ctx is not None:
            return self.ctx.get_callers(func_ea)
        return []

    def _find_global_writers(self, global_ea: int) -> List[Tuple[int, bool]]:
        if self._global_writer_finder is not None:
            return self._global_writer_finder(global_ea)
        if self.ctx is not None:
            return self.ctx.get_global_ref_funcs(global_ea)
        return []

    def _build_obstacle_context(
        self, node: TraceNode, kind: ObstacleKind
    ) -> ObstacleContext:
        if self._context_builder is not None:
            return self._context_builder(node, kind)

        callee_name = str(node.metadata.get("callee") or "")
        callee_ea = parse_ea(node.metadata.get("callee_ea"))
        snippet = node.pseudocode
        callee_snippet = ""

        if IN_IDA and self.ctx is not None:
            try:
                cf = self.ctx.get(node.func_ea)
                snippet = self.ctx.get_pseudocode_window(
                    cf, node.pseudocode_line
                )
            except Exception:
                pass
            if callee_ea is not None and kind == ObstacleKind.OPAQUE_CALL:
                callee_snippet = self.ctx.get_func_summary_pseudocode(callee_ea)

        return ObstacleContext(
            kind=kind,
            func_ea=node.func_ea,
            func_name=node.func_name,
            insn_ea=node.insn_ea,
            pseudocode_snippet=snippet,
            micro_op=node.micro_op,
            target_expr=node.location,
            callee_name=callee_name,
            callee_ea=callee_ea,
            callee_pseudocode=callee_snippet,
            hints={
                "args": node.metadata.get("args", []),
                "call_kind": node.metadata.get("call_kind"),
                "matched_args": node.metadata.get("matched_args", []),
            },
        )

    def _run_worklist(
        self,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
        cfg: InterTraceConfig,
    ) -> int:
        visited: Set[Tuple[int, str, Optional[int], str, Tuple[Tuple[int, int, int], ...]]] = set()
        hops_performed = 0

        while worklist:
            if len(graph.nodes) >= cfg.max_total_nodes:
                graph.warnings.append(
                    f"Inter-procedural trace reached max_total_nodes={cfg.max_total_nodes}"
                )
                break

            leaf, stack, depth = worklist.pop(0)
            term = leaf.termination_reason
            if term is None:
                continue

            state_key = (
                leaf.func_ea,
                leaf.kind.value,
                leaf.insn_ea,
                leaf.location,
                stack.key(),
            )
            if state_key in visited:
                cyc = graph.add_node(
                    kind=NodeKind.CYCLE,
                    func_ea=leaf.func_ea,
                    func_name=leaf.func_name,
                    insn_ea=leaf.insn_ea,
                    pseudocode_line=leaf.pseudocode_line,
                    pseudocode=leaf.pseudocode,
                    micro_op="inter_cycle",
                    location=leaf.location,
                    termination_reason=TerminationReason.CYCLE,
                )
                graph.add_edge(cyc.node_id, leaf.node_id, EdgeRelation.DATA_DEP)
                leaf.termination_reason = None
                continue
            visited.add(state_key)

            if term == TerminationReason.PARAM:
                if self._expand_param(leaf, stack, depth, cfg, graph, worklist):
                    hops_performed += 1
            elif term == TerminationReason.CALL_BOUNDARY:
                if self._expand_call_boundary(leaf, stack, depth, cfg, graph, worklist):
                    hops_performed += 1
            elif term == TerminationReason.GLOBAL_ENTRY:
                if self._expand_global(leaf, stack, depth, cfg, graph, worklist):
                    hops_performed += 1
            elif term == TerminationReason.UNRESOLVED_INDIRECT_CALL:
                if cfg.use_oracle and self._resolve_icall_oracle(
                    leaf, stack, depth, cfg, graph, worklist
                ):
                    hops_performed += 1
            elif term == TerminationReason.OPAQUE_CALL:
                if cfg.use_oracle and self._resolve_opaque_oracle(
                    leaf, stack, depth, cfg, graph, worklist
                ):
                    hops_performed += 1

        return hops_performed

    def _mark_max_depth(self, leaf: TraceNode, stack: CallStack) -> None:
        leaf.termination_reason = TerminationReason.MAX_DEPTH
        leaf.metadata["expandable"] = True
        if stack.depth > 0:
            leaf.metadata["_call_stack"] = stack.to_list()

    def _expand_param(
        self,
        leaf: TraceNode,
        stack: CallStack,
        depth: int,
        cfg: InterTraceConfig,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
    ) -> bool:
        arg_idx = leaf.metadata.get("arg_idx")
        if arg_idx is None:
            return False

        is_deref = bool(leaf.metadata.get("is_mem_deref", False))
        field_off = leaf.metadata.get("field_offset")
        field_size = int(leaf.metadata.get("field_size") or 0)

        # Context-sensitive return along the active CallStack!
        if stack.depth > 0:
            frame, rem_stack = stack.pop()
            if depth >= cfg.max_depth:
                self._mark_max_depth(leaf, stack)
                return False
            q: Dict[str, Any] = {
                "kind": "call_arg",
                "func_ea": frame.caller_ea,
                "call_ea": frame.call_ea,
                "arg_idx": int(arg_idx),
            }
            if is_deref:
                q["deref_offset"] = 0 if field_off is None else int(field_off)
                q["deref_size"] = field_size
            try:
                new_leaves = self._run_intra(
                    query=q,
                    graph=graph,
                    parent_node_id=leaf.node_id,
                    parent_relation=EdgeRelation.CALL_ARG,
                    parent_provenance=Provenance.STATIC_EXACT,
                    parent_confidence=1.0,
                    max_total_nodes=cfg.max_total_nodes,
                )
            except Exception as exc:
                graph.warnings.append(
                    f"Context return to caller {hex(frame.caller_ea)} failed: {exc}"
                )
                return False
            if new_leaves:
                leaf.termination_reason = None
                for nl in new_leaves:
                    worklist.append((nl, rem_stack, depth + 1))
                return True
            return False

        # Empty CallStack: fan out upward to callers if allowed.
        if not cfg.expand_callers:
            return False
        if depth >= cfg.max_depth:
            self._mark_max_depth(leaf, stack)
            return False

        callers = self._find_callers(leaf.func_ea)
        if not callers:
            return False
        if len(callers) > cfg.max_callers_per_func:
            graph.warnings.append(
                f"Capped callers of {leaf.func_name} from {len(callers)} to {cfg.max_callers_per_func}"
            )
            callers = callers[: cfg.max_callers_per_func]

        expanded_any = False
        for caller_ea, call_ea in callers:
            q = {
                "kind": "call_arg",
                "func_ea": caller_ea,
                "call_ea": call_ea,
                "arg_idx": int(arg_idx),
            }
            if is_deref:
                q["deref_offset"] = 0 if field_off is None else int(field_off)
                q["deref_size"] = field_size
            try:
                new_leaves = self._run_intra(
                    query=q,
                    graph=graph,
                    parent_node_id=leaf.node_id,
                    parent_relation=EdgeRelation.CALL_ARG,
                    parent_provenance=Provenance.STATIC_EXACT,
                    parent_confidence=1.0,
                    max_total_nodes=cfg.max_total_nodes,
                )
                if new_leaves:
                    expanded_any = True
                    for nl in new_leaves:
                        worklist.append((nl, CallStack(), depth + 1))
            except Exception as exc:
                graph.warnings.append(
                    f"Caller expansion {hex(caller_ea)}@{hex(call_ea)} failed: {exc}"
                )

        if expanded_any:
            leaf.termination_reason = None
        return expanded_any

    def _expand_call_boundary(
        self,
        leaf: TraceNode,
        stack: CallStack,
        depth: int,
        cfg: InterTraceConfig,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
    ) -> bool:
        callee_ea = parse_ea(leaf.metadata.get("callee_ea"))
        if callee_ea is None:
            return False
        call_kind = str(leaf.metadata.get("call_kind") or "ret")
        if call_kind == "ret" and not cfg.expand_callees:
            return False
        if call_kind == "outparam" and not cfg.expand_outparams:
            return False

        if stack.contains_callee(callee_ea):
            cyc = graph.add_node(
                kind=NodeKind.CYCLE,
                func_ea=callee_ea,
                func_name=str(leaf.metadata.get("callee") or f"sub_{callee_ea:x}"),
                insn_ea=callee_ea,
                pseudocode_line=None,
                pseudocode="",
                micro_op="recursive_call",
                location=leaf.location,
                termination_reason=TerminationReason.CYCLE,
            )
            graph.add_edge(
                cyc.node_id,
                leaf.node_id,
                EdgeRelation.OUT_PARAM if call_kind == "outparam" else EdgeRelation.CALL_RET,
            )
            leaf.termination_reason = None
            return True

        if depth >= cfg.max_depth:
            self._mark_max_depth(leaf, stack)
            return False

        call_ea = parse_ea(leaf.metadata.get("call_ea")) or leaf.insn_ea or leaf.func_ea
        new_stack = stack.push(
            CallFrame(
                caller_ea=leaf.func_ea,
                call_ea=call_ea,
                call_node_id=leaf.node_id,
                callee_ea=callee_ea,
            )
        )

        if call_kind == "outparam":
            matched_args = leaf.metadata.get("matched_args", [])
            out_off = leaf.metadata.get("out_offset", 0)
            out_sz = int(leaf.metadata.get("out_size") or 0)
            expanded_any = False
            for aidx in matched_args:
                q = {
                    "kind": "out_param",
                    "func_ea": callee_ea,
                    "arg_idx": int(aidx),
                    "field_offset": 0 if out_off is None else int(out_off),
                    "field_size": out_sz,
                }
                try:
                    new_leaves = self._run_intra(
                        query=q,
                        graph=graph,
                        parent_node_id=leaf.node_id,
                        parent_relation=EdgeRelation.OUT_PARAM,
                        parent_provenance=Provenance.STATIC_EXACT,
                        parent_confidence=1.0,
                        max_total_nodes=cfg.max_total_nodes,
                    )
                    if new_leaves:
                        expanded_any = True
                        for nl in new_leaves:
                            worklist.append((nl, new_stack, depth + 1))
                except Exception as exc:
                    graph.warnings.append(
                        f"Callee out_param expansion {hex(callee_ea)} failed: {exc}"
                    )
            if expanded_any:
                leaf.termination_reason = None
            return expanded_any

        # Default: call_kind == "ret"
        q_ret = {"kind": "return", "func_ea": callee_ea}
        try:
            new_leaves = self._run_intra(
                query=q_ret,
                graph=graph,
                parent_node_id=leaf.node_id,
                parent_relation=EdgeRelation.CALL_RET,
                parent_provenance=Provenance.STATIC_EXACT,
                parent_confidence=1.0,
                max_total_nodes=cfg.max_total_nodes,
            )
        except Exception as exc:
            graph.warnings.append(
                f"Callee return expansion {hex(callee_ea)} failed: {exc}"
            )
            return False
        if new_leaves:
            leaf.termination_reason = None
            for nl in new_leaves:
                worklist.append((nl, new_stack, depth + 1))
            return True
        return False

    def _expand_global(
        self,
        leaf: TraceNode,
        stack: CallStack,
        depth: int,
        cfg: InterTraceConfig,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
    ) -> bool:
        if not cfg.expand_globals:
            return False
        gea = parse_ea(leaf.metadata.get("global_ea"))
        if gea is None:
            return False
        if depth >= cfg.max_depth:
            self._mark_max_depth(leaf, stack)
            return False

        gsize = int(leaf.metadata.get("global_size") or 0)
        gname = str(leaf.metadata.get("global_name") or f"0x{gea:x}")
        ref_funcs = self._find_global_writers(gea)
        if not ref_funcs:
            return False
        if len(ref_funcs) > cfg.max_global_writers:
            ref_funcs = ref_funcs[: cfg.max_global_writers]

        expanded_any = False
        for func_ea, _likely_write in ref_funcs:
            q = {
                "kind": "global",
                "func_ea": func_ea,
                "global_ea": gea,
                "global_name": gname,
                "size": gsize,
                "writes_only": True,
            }
            try:
                new_leaves = self._run_intra(
                    query=q,
                    graph=graph,
                    parent_node_id=leaf.node_id,
                    parent_relation=EdgeRelation.MEM_STORE,
                    parent_provenance=Provenance.STATIC_EXACT,
                    parent_confidence=1.0,
                    max_total_nodes=cfg.max_total_nodes,
                )
                if new_leaves:
                    expanded_any = True
                    for nl in new_leaves:
                        worklist.append((nl, CallStack(), depth + 1))
            except Exception as exc:
                graph.warnings.append(
                    f"Global writer trace in {hex(func_ea)} failed: {exc}"
                )
        if expanded_any:
            leaf.termination_reason = None
        return expanded_any

    def _resolve_icall_oracle(
        self,
        leaf: TraceNode,
        stack: CallStack,
        depth: int,
        cfg: InterTraceConfig,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
    ) -> bool:
        if depth >= cfg.max_depth:
            self._mark_max_depth(leaf, stack)
            return False

        octx = self._build_obstacle_context(leaf, ObstacleKind.INDIRECT_CALL)
        res = self.oracle.resolve_indirect_call(octx)
        if res is None or not res.target_eas:
            return False

        call_ea = parse_ea(leaf.metadata.get("call_ea")) or leaf.insn_ea or leaf.func_ea
        call_kind = str(leaf.metadata.get("call_kind") or "ret")
        expanded_any = False

        for idx, target_ea in enumerate(res.target_eas):
            tname = (
                res.target_names[idx]
                if idx < len(res.target_names)
                else (
                    compat.get_name_safe(target_ea)
                    if IN_IDA
                    else f"sub_{target_ea:x}"
                )
            )
            if stack.contains_callee(target_ea):
                continue

            bridge = graph.add_node(
                kind=NodeKind.CALL_OUTPARAM if call_kind == "outparam" else NodeKind.CALL_RET,
                func_ea=target_ea,
                func_name=tname,
                insn_ea=target_ea,
                pseudocode_line=None,
                pseudocode="",
                micro_op="oracle_icall_target",
                location=f"icall -> {tname}()",
                provenance=Provenance.AGENT_ORACLE,
                confidence=res.confidence,
                metadata={
                    "callee": tname,
                    "callee_ea": hex(target_ea),
                    "reasoning": res.reasoning,
                },
            )
            graph.add_edge(
                bridge.node_id,
                leaf.node_id,
                EdgeRelation.ICALL_TARGET,
                provenance=Provenance.AGENT_ORACLE,
                confidence=res.confidence,
            )

            new_stack = stack.push(
                CallFrame(
                    caller_ea=leaf.func_ea,
                    call_ea=call_ea,
                    call_node_id=bridge.node_id,
                    callee_ea=target_ea,
                )
            )

            if call_kind == "outparam":
                matched_args = leaf.metadata.get("matched_args", [0])
                out_off = leaf.metadata.get("out_offset", 0)
                out_sz = int(leaf.metadata.get("out_size") or 0)
                for aidx in matched_args:
                    q = {
                        "kind": "out_param",
                        "func_ea": target_ea,
                        "arg_idx": int(aidx),
                        "field_offset": 0 if out_off is None else int(out_off),
                        "field_size": out_sz,
                    }
                    try:
                        new_leaves = self._run_intra(
                            query=q,
                            graph=graph,
                            parent_node_id=bridge.node_id,
                            parent_relation=EdgeRelation.OUT_PARAM,
                            parent_provenance=Provenance.AGENT_ORACLE,
                            parent_confidence=res.confidence,
                            max_total_nodes=cfg.max_total_nodes,
                        )
                        if new_leaves:
                            expanded_any = True
                            for nl in new_leaves:
                                worklist.append((nl, new_stack, depth + 1))
                    except Exception as exc:
                        graph.warnings.append(
                            f"Oracle icall out_param {tname} failed: {exc}"
                        )
            else:
                q_ret = {"kind": "return", "func_ea": target_ea}
                try:
                    new_leaves = self._run_intra(
                        query=q_ret,
                        graph=graph,
                        parent_node_id=bridge.node_id,
                        parent_relation=EdgeRelation.CALL_RET,
                        parent_provenance=Provenance.AGENT_ORACLE,
                        parent_confidence=res.confidence,
                        max_total_nodes=cfg.max_total_nodes,
                    )
                    if new_leaves:
                        expanded_any = True
                        for nl in new_leaves:
                            worklist.append((nl, new_stack, depth + 1))
                except Exception as exc:
                    graph.warnings.append(
                        f"Oracle icall return {tname} failed: {exc}"
                    )

        if expanded_any:
            leaf.termination_reason = None
        return expanded_any

    def _resolve_opaque_oracle(
        self,
        leaf: TraceNode,
        stack: CallStack,
        depth: int,
        cfg: InterTraceConfig,
        graph: TraceGraph,
        worklist: List[Tuple[TraceNode, CallStack, int]],
    ) -> bool:
        if depth >= cfg.max_depth:
            self._mark_max_depth(leaf, stack)
            return False

        octx = self._build_obstacle_context(leaf, ObstacleKind.OPAQUE_CALL)
        res = self.oracle.infer_function_summary(octx)
        if res is None:
            return False

        summary = res.summary
        self.summaries.register(summary)
        call_kind = str(leaf.metadata.get("call_kind") or "ret")
        call_ea = parse_ea(leaf.metadata.get("call_ea")) or leaf.insn_ea or leaf.func_ea

        if call_kind == "ret":
            if summary.ret_is_source:
                src_node = graph.add_node(
                    kind=NodeKind.TAINT_SOURCE,
                    func_ea=leaf.func_ea,
                    func_name=leaf.func_name,
                    insn_ea=leaf.insn_ea,
                    pseudocode_line=leaf.pseudocode_line,
                    pseudocode=leaf.pseudocode,
                    micro_op=leaf.micro_op,
                    location=f"{summary.name}()",
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                    termination_reason=TerminationReason.TAINT_SOURCE,
                    metadata={"reasoning": res.reasoning},
                )
                graph.add_edge(
                    src_node.node_id,
                    leaf.node_id,
                    EdgeRelation.SUMMARY,
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                )
                leaf.termination_reason = None
                return True

            if summary.ret_const is not None:
                cnode = graph.add_node(
                    kind=NodeKind.CONSTANT,
                    func_ea=leaf.func_ea,
                    func_name=leaf.func_name,
                    insn_ea=leaf.insn_ea,
                    pseudocode_line=leaf.pseudocode_line,
                    pseudocode=leaf.pseudocode,
                    micro_op=leaf.micro_op,
                    location=f"{summary.name}() = {summary.ret_const}",
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                    termination_reason=TerminationReason.CONSTANT,
                    metadata={"value": summary.ret_const, "reasoning": res.reasoning},
                )
                graph.add_edge(
                    cnode.node_id,
                    leaf.node_id,
                    EdgeRelation.SUMMARY,
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                )
                leaf.termination_reason = None
                return True

            if summary.ret_deps:
                expanded = False
                for dep_idx in summary.ret_deps:
                    q = {
                        "kind": "call_arg",
                        "func_ea": leaf.func_ea,
                        "call_ea": call_ea,
                        "arg_idx": int(dep_idx),
                    }
                    try:
                        new_leaves = self._run_intra(
                            query=q,
                            graph=graph,
                            parent_node_id=leaf.node_id,
                            parent_relation=EdgeRelation.SUMMARY,
                            parent_provenance=Provenance.AGENT_ORACLE,
                            parent_confidence=res.confidence,
                            max_total_nodes=cfg.max_total_nodes,
                        )
                        if new_leaves:
                            expanded = True
                            for nl in new_leaves:
                                worklist.append((nl, stack, depth + 1))
                    except Exception as exc:
                        graph.warnings.append(
                            f"Oracle opaque ret_deps arg[{dep_idx}] failed: {exc}"
                        )
                if expanded:
                    leaf.termination_reason = None
                return expanded

        # call_kind == "outparam"
        matched_args = set(leaf.metadata.get("matched_args", []))
        rule_map = {r.dst_arg: r for r in summary.out_params}
        expanded_op = False
        for dst_arg in matched_args:
            rule = rule_map.get(int(dst_arg))
            if rule is None:
                continue
            if rule.is_source:
                src_node = graph.add_node(
                    kind=NodeKind.TAINT_SOURCE,
                    func_ea=leaf.func_ea,
                    func_name=leaf.func_name,
                    insn_ea=leaf.insn_ea,
                    pseudocode_line=leaf.pseudocode_line,
                    pseudocode=leaf.pseudocode,
                    micro_op=leaf.micro_op,
                    location=f"{summary.name}.arg[{dst_arg}]",
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                    termination_reason=TerminationReason.TAINT_SOURCE,
                    metadata={"reasoning": res.reasoning},
                )
                graph.add_edge(
                    src_node.node_id,
                    leaf.node_id,
                    EdgeRelation.SUMMARY,
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                )
                expanded_op = True
            elif rule.const_value is not None:
                cnode = graph.add_node(
                    kind=NodeKind.CONSTANT,
                    func_ea=leaf.func_ea,
                    func_name=leaf.func_name,
                    insn_ea=leaf.insn_ea,
                    pseudocode_line=leaf.pseudocode_line,
                    pseudocode=leaf.pseudocode,
                    micro_op=leaf.micro_op,
                    location=f"{summary.name}.arg[{dst_arg}] = {rule.const_value}",
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                    termination_reason=TerminationReason.CONSTANT,
                    metadata={"value": rule.const_value, "reasoning": res.reasoning},
                )
                graph.add_edge(
                    cnode.node_id,
                    leaf.node_id,
                    EdgeRelation.SUMMARY,
                    provenance=Provenance.AGENT_ORACLE,
                    confidence=res.confidence,
                )
                expanded_op = True
            else:
                for sidx in rule.src_args:
                    q = {
                        "kind": "call_arg",
                        "func_ea": leaf.func_ea,
                        "call_ea": call_ea,
                        "arg_idx": int(sidx),
                    }
                    if rule.src_is_deref:
                        q["deref_offset"] = 0
                    try:
                        new_leaves = self._run_intra(
                            query=q,
                            graph=graph,
                            parent_node_id=leaf.node_id,
                            parent_relation=EdgeRelation.SUMMARY,
                            parent_provenance=Provenance.AGENT_ORACLE,
                            parent_confidence=res.confidence,
                            max_total_nodes=cfg.max_total_nodes,
                        )
                        if new_leaves:
                            expanded_op = True
                            for nl in new_leaves:
                                worklist.append((nl, stack, depth + 1))
                    except Exception as exc:
                        graph.warnings.append(
                            f"Oracle opaque out_param src[{sidx}] failed: {exc}"
                        )
        if expanded_op:
            leaf.termination_reason = None
        return expanded_op

    def _finalize_stats(self, graph: TraceGraph, inter_hops: int) -> None:
        funcs = {n.func_ea for n in graph.nodes.values()}
        for w in self.oracle.warnings:
            if w not in graph.warnings:
                graph.warnings.append(w)
        graph.stats = {
            "node_count": len(graph.nodes),
            "edge_count": len(graph.edges),
            "inter_hops": inter_hops,
            "functions_visited": len(funcs),
            "oracle": self.oracle.stats(),
            "ida_version": ".".join(str(x) for x in compat.get_ida_version()),
        }
