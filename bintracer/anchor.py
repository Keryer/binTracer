"""Resolve Agent query anchors (call_arg, var, return, global) into mba_t positions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from bintracer import compat
from bintracer.compat import BADADDR, IN_IDA, ida_hexrays, ida_idaapi, ida_name
from bintracer.core.alias import AddressExpr, AliasIndex, _signed_const
from bintracer.core.state import (
    BaseExpr,
    BaseKind,
    GlobalTarget,
    MemPathTarget,
    MlistTarget,
    OverlapKind,
)
from bintracer.core.summaries import normalize_symbol_name
from bintracer.ida_ctx import CachedFunction, DecompileCache


@dataclass
class AnchorPoint:
    """Concrete starting state in `mba_t` for backward tracing."""

    cached_func: CachedFunction
    blk: Any
    top_insn: Any
    insn_ea: Optional[int]
    pseudocode_line: Optional[int]
    pseudocode: str
    location_desc: str
    # Either `initial_mop` (to decompose right at `top_insn`) or `initial_target`.
    initial_mop: Any = None
    initial_target: Any = None
    step_before_top: bool = True
    metadata: Optional[Dict[str, Any]] = None


def parse_ea(value: Any) -> Optional[int]:
    """Parse an integer or hex EA string."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        if s.isdigit():
            return int(s, 10)
    return None


def find_calls_in_insn(insn: Any) -> List[Any]:
    """Recursively find all `m_call` and `m_icall` subinstructions in `insn`."""
    found: List[Any] = []
    if not IN_IDA or insn is None:
        return found

    def _visit_mop(mop: Any) -> None:
        if mop is None or mop.t == ida_hexrays.mop_z:
            return
        if mop.t == ida_hexrays.mop_d and mop.d is not None:
            _visit_insn(mop.d)
        elif mop.t == ida_hexrays.mop_a and mop.a is not None:
            _visit_mop(mop.a)
        elif mop.t == ida_hexrays.mop_f and mop.f is not None:
            for arg in mop.f.args:
                _visit_mop(arg)
        elif mop.t == ida_hexrays.mop_p and mop.pair is not None:
            _visit_mop(mop.pair.lop)
            _visit_mop(mop.pair.hop)

    def _visit_insn(cur: Any) -> None:
        if cur is None:
            return
        if cur.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
            found.append(cur)
        _visit_mop(cur.l)
        _visit_mop(cur.r)
        _visit_mop(cur.d)

    _visit_insn(insn)
    return found


def get_call_target_mop(call_insn: Any) -> Any:
    """Return the callee/target `mop_t` (`r` for `m_icall`, `l` for `m_call`)."""
    if call_insn is None:
        return None
    if (
        IN_IDA
        and call_insn.opcode == ida_hexrays.m_icall
        and call_insn.r is not None
        and call_insn.r.t != ida_hexrays.mop_z
    ):
        return call_insn.r
    return call_insn.l


def describe_callee_mop(
    call_insn: Any, ctx: DecompileCache
) -> Tuple[Optional[int], str, bool]:
    """Return `(resolved_ea, name, is_external)` for a call instruction."""
    if call_insn is None:
        return (None, "", False)
    callee_mop = get_call_target_mop(call_insn)
    if callee_mop is None:
        return (None, "", False)
    if callee_mop.t == ida_hexrays.mop_v:
        ea, name, is_ext = ctx.resolve_callee(int(callee_mop.g))
        return (ea, name, is_ext)
    if callee_mop.t == ida_hexrays.mop_h:
        return (None, str(callee_mop.helper or "helper"), True)
    try:
        return (None, str(callee_mop.dstr()), False)
    except Exception:
        return (None, "<indirect>", False)


def _iter_blocks_and_insns(mba: Any) -> List[Tuple[Any, Any]]:
    pairs: List[Tuple[Any, Any]] = []
    for i in range(int(mba.qty)):
        blk = mba.get_mblock(i)
        if blk is None:
            continue
        cur = blk.head
        while cur is not None:
            pairs.append((blk, cur))
            cur = cur.next
    return pairs


def _find_insn_for_ea_or_line(
    cf: CachedFunction,
    insn_ea: Optional[int],
    line_no: Optional[int],
) -> Optional[Tuple[Any, Any]]:
    candidate_eas: List[int] = []
    if insn_ea is not None:
        candidate_eas.append(insn_ea)
    elif line_no is not None:
        idx0 = line_no - 1
        candidate_eas.extend(cf.line_to_eas.get(idx0, []))

    pairs = _iter_blocks_and_insns(cf.mba)
    if candidate_eas:
        target_set = set(candidate_eas)
        for blk, insn in pairs:
            if int(insn.ea) in target_set:
                return (blk, insn)
        # Fallback to closest instruction EA within 0x18 bytes.
        best: Optional[Tuple[int, Any, Any]] = None
        for blk, insn in pairs:
            iea = int(insn.ea)
            if iea == BADADDR:
                continue
            for cea in candidate_eas:
                dist = abs(iea - cea)
                if dist <= 0x18 and (best is None or dist < best[0]):
                    best = (dist, blk, insn)
        if best is not None:
            return (best[1], best[2])
    return None


def resolve_anchor(
    query: Dict[str, Any], ctx: DecompileCache
) -> List[AnchorPoint]:
    """Resolve an Agent query dictionary into one or more `AnchorPoint`s."""
    compat.require_ida()
    kind = str(query.get("kind", "call_arg")).strip().lower()
    func_spec = query.get("func_ea") if query.get("func_ea") is not None else query.get("func")
    if func_spec is None:
        raise ValueError("Query must specify `func` or `func_ea`.")

    cf = ctx.get(func_spec)

    if kind == "call_arg":
        return [_resolve_call_arg(query, cf, ctx)]
    if kind == "call_target":
        return [_resolve_call_target(query, cf, ctx)]
    if kind == "var":
        return [_resolve_var(query, cf)]
    if kind == "return":
        return _resolve_return(cf)
    if kind == "out_param":
        return _resolve_out_param(query, cf)
    if kind == "global":
        return _resolve_global(query, cf)
    raise ValueError(f"Unsupported query kind: {kind!r}")


def _resolve_call_arg(
    query: Dict[str, Any], cf: CachedFunction, ctx: DecompileCache
) -> AnchorPoint:
    arg_idx = int(query["arg_idx"])
    call_ea = parse_ea(query.get("call_ea"))
    callee_filter = query.get("callee")
    occurrence = int(query.get("occurrence", 0))

    matches: List[Tuple[Any, Any, Any, Optional[int], str]] = []
    for blk, top_insn in _iter_blocks_and_insns(cf.mba):
        for cinsn in find_calls_in_insn(top_insn):
            cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(top_insn.ea)
            resolved_ea, cname, _is_ext = describe_callee_mop(cinsn, ctx)
            if call_ea is not None:
                if cea == call_ea or int(top_insn.ea) == call_ea:
                    matches.append((blk, top_insn, cinsn, resolved_ea, cname))
            elif callee_filter is not None:
                norm_target = normalize_symbol_name(str(callee_filter))
                norm_actual = normalize_symbol_name(cname)
                if cname == callee_filter or (norm_target and norm_actual == norm_target):
                    matches.append((blk, top_insn, cinsn, resolved_ea, cname))

    if not matches and call_ea is not None and callee_filter is None:
        best_dist = 0x19
        best_item: Optional[Tuple[Any, Any, Any, Optional[int], str]] = None
        for blk, top_insn in _iter_blocks_and_insns(cf.mba):
            for cinsn in find_calls_in_insn(top_insn):
                cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(top_insn.ea)
                if cea == BADADDR:
                    continue
                dist = abs(cea - call_ea)
                if dist < best_dist:
                    best_dist = dist
                    resolved_ea, cname, _is_ext = describe_callee_mop(cinsn, ctx)
                    best_item = (blk, top_insn, cinsn, resolved_ea, cname)
        if best_item is not None:
            matches.append(best_item)

    if not matches:
        raise ValueError(
            f"No matching call found in {cf.func_name} for query {query!r}"
        )
    if occurrence < 0 or occurrence >= len(matches):
        raise IndexError(
            f"Call occurrence {occurrence} out of range (found {len(matches)})"
        )

    blk, top_insn, call_insn, resolved_ea, cname = matches[occurrence]
    if call_insn.d is None or call_insn.d.t != ida_hexrays.mop_f or call_insn.d.f is None:
        raise RuntimeError("Matched call instruction has no mcallinfo_t.")

    args = call_insn.d.f.args
    if arg_idx < 0 or arg_idx >= len(args):
        raise IndexError(
            f"arg_idx {arg_idx} out of range for {cname} (num args: {len(args)})"
        )

    arg_mop = args[arg_idx]
    ea = int(call_insn.ea) if call_insn.ea != BADADDR else int(top_insn.ea)
    line_no, code = cf.get_pseudocode_for_ea(ea)
    try:
        arg_desc = str(arg_mop.dstr())
    except Exception:
        arg_desc = f"arg{arg_idx}"

    deref_offset = query.get("deref_offset")
    deref_size = int(query.get("deref_size") or 0)
    if deref_offset is not None:
        alias = AliasIndex(cf)
        addr = alias.resolve_pointer_mop(int(blk.serial), arg_mop)
        initial_target: Any = None
        if addr is not None:
            off_int = int(deref_offset)
            if addr.is_addr_of_local and addr.lvar_idx is not None:
                initial_target = MlistTarget.from_lvar(
                    cf.mba,
                    addr.lvar_idx,
                    addr.lvar_off + off_int,
                    deref_size,
                )
            if initial_target is None:
                if (
                    addr.base.kind == BaseKind.GLOBAL
                    and isinstance(addr.base.ident, int)
                    and addr.offset is not None
                ):
                    initial_target = GlobalTarget(
                        ea=addr.base.ident + addr.offset + off_int,
                        size=deref_size,
                        name=addr.base.name,
                    )
                else:
                    initial_target = alias.to_mempath(
                        addr.shift(off_int), size=deref_size
                    )
        if initial_target is not None:
            return AnchorPoint(
                cached_func=cf,
                blk=blk,
                top_insn=top_insn,
                insn_ea=ea if ea != BADADDR else None,
                pseudocode_line=line_no,
                pseudocode=code,
                location_desc=f"{cname}.arg[{arg_idx}]->{initial_target.describe()}",
                initial_target=initial_target,
                step_before_top=True,
                metadata={
                    "callee": cname,
                    "callee_ea": hex(resolved_ea) if resolved_ea is not None else None,
                    "arg_idx": arg_idx,
                    "deref_offset": int(deref_offset),
                    "deref_size": deref_size,
                },
            )

    return AnchorPoint(
        cached_func=cf,
        blk=blk,
        top_insn=top_insn,
        insn_ea=ea if ea != BADADDR else None,
        pseudocode_line=line_no,
        pseudocode=code,
        location_desc=f"{cname}.arg[{arg_idx}] ({arg_desc})",
        initial_mop=arg_mop,
        step_before_top=True,
        metadata={
            "callee": cname,
            "callee_ea": hex(resolved_ea) if resolved_ea is not None else None,
            "arg_idx": arg_idx,
        },
    )


def _resolve_call_target(
    query: Dict[str, Any], cf: CachedFunction, ctx: DecompileCache
) -> AnchorPoint:
    """Resolve the function-pointer target expression `call_insn.l` of a call."""
    call_ea = parse_ea(query.get("call_ea"))
    occurrence = int(query.get("occurrence", 0))
    include_direct = bool(query.get("include_direct", False))

    matches: List[Tuple[Any, Any, Any]] = []
    for blk, top_insn in _iter_blocks_and_insns(cf.mba):
        for cinsn in find_calls_in_insn(top_insn):
            if not include_direct and cinsn.opcode != ida_hexrays.m_icall:
                if call_ea is None:
                    continue
            cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(top_insn.ea)
            if call_ea is not None:
                if cea == call_ea or int(top_insn.ea) == call_ea:
                    if cinsn.opcode == ida_hexrays.m_icall or include_direct:
                        matches.append((blk, top_insn, cinsn))
            else:
                matches.append((blk, top_insn, cinsn))

    if not matches and call_ea is not None:
        best_dist = 0x19
        best_match: Optional[Tuple[Any, Any, Any]] = None
        for blk, top_insn in _iter_blocks_and_insns(cf.mba):
            for cinsn in find_calls_in_insn(top_insn):
                if not include_direct and cinsn.opcode != ida_hexrays.m_icall:
                    continue
                cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(top_insn.ea)
                if cea == BADADDR:
                    continue
                dist = abs(cea - call_ea)
                if dist < best_dist:
                    best_dist = dist
                    best_match = (blk, top_insn, cinsn)
        if best_match is not None:
            matches.append(best_match)

    if not matches:
        raise ValueError(
            f"No matching indirect call found in {cf.func_name} for query {query!r}"
        )
    if occurrence < 0 or occurrence >= len(matches):
        raise IndexError(
            f"Indirect call occurrence {occurrence} out of range (found {len(matches)})"
        )

    blk, top_insn, call_insn = matches[occurrence]
    target_mop = get_call_target_mop(call_insn)
    if target_mop is None or target_mop.t == ida_hexrays.mop_z:
        raise RuntimeError("Matched call instruction has empty target operand.")

    ea = int(call_insn.ea) if call_insn.ea != BADADDR else int(top_insn.ea)
    if bool(query.get("peel_outer_load", False)):
        return _peel_outer_icall_table_load(
            cf=cf,
            blk=blk,
            top_insn=top_insn,
            call_insn=call_insn,
            call_ea=ea,
        )

    line_no, code = cf.get_pseudocode_for_ea(ea)
    try:
        target_desc = str(target_mop.dstr())
    except Exception:
        target_desc = "<icall_target>"

    return AnchorPoint(
        cached_func=cf,
        blk=blk,
        top_insn=top_insn,
        insn_ea=ea if ea != BADADDR else None,
        pseudocode_line=line_no,
        pseudocode=code,
        location_desc=f"icall_target({target_desc})",
        initial_mop=target_mop,
        step_before_top=True,
        metadata={
            "call_ea": hex(ea) if ea != BADADDR else None,
            "target_expr": target_desc,
            "allow_addrof_deref": False,
        },
    )


def _same_storage_mop(m1: Any, m2: Any) -> bool:
    if m1 is None or m2 is None or m1.t != m2.t:
        return False
    if m1.t == ida_hexrays.mop_l:
        return int(m1.l.idx) == int(m2.l.idx) and int(m1.l.off) == int(m2.l.off)
    if m1.t == ida_hexrays.mop_r:
        return int(m1.r) == int(m2.r)
    return False


def _peel_const_offset_mop(
    blk_insns_before: List[Any], ptr_mop: Any
) -> Tuple[Any, int, Optional[Any]]:
    """Split `ptr_mop` into `(base_mop, slot_offset, optional_def_insn)`."""
    if (
        ptr_mop.t == ida_hexrays.mop_d
        and ptr_mop.d is not None
        and ptr_mop.d.opcode in (ida_hexrays.m_add, ida_hexrays.m_sub)
    ):
        sub = ptr_mop.d
        is_sub = sub.opcode == ida_hexrays.m_sub
        if sub.r is not None and sub.r.t == ida_hexrays.mop_n:
            delta = _signed_const(
                int(sub.r.nnn.value), int(getattr(sub.r, "size", 0) or 0)
            )
            return (sub.l, -delta if is_sub else delta, None)
        if not is_sub and sub.l is not None and sub.l.t == ida_hexrays.mop_n:
            delta = _signed_const(
                int(sub.l.nnn.value), int(getattr(sub.l, "size", 0) or 0)
            )
            return (sub.r, delta, None)

    if ptr_mop.t in (ida_hexrays.mop_l, ida_hexrays.mop_r):
        for prev in reversed(blk_insns_before):
            if not _same_storage_mop(prev.d, ptr_mop):
                continue
            if prev.opcode in (ida_hexrays.m_add, ida_hexrays.m_sub):
                is_sub = prev.opcode == ida_hexrays.m_sub
                if prev.r is not None and prev.r.t == ida_hexrays.mop_n:
                    delta = _signed_const(
                        int(prev.r.nnn.value),
                        int(getattr(prev.r, "size", 0) or 0),
                    )
                    return (prev.l, -delta if is_sub else delta, prev)
                if not is_sub and prev.l is not None and prev.l.t == ida_hexrays.mop_n:
                    delta = _signed_const(
                        int(prev.l.nnn.value),
                        int(getattr(prev.l, "size", 0) or 0),
                    )
                    return (prev.r, delta, prev)
            break
    return (ptr_mop, 0, None)


def _infer_table_udt_hint(
    cf: CachedFunction, blk_insns_before: List[Any], base_mop: Any
) -> str:
    """Infer struct/class UDT name for `base_mop` (e.g. `DeviceOps` or `Device`)."""
    if base_mop is None:
        return ""
    if base_mop.t == ida_hexrays.mop_l:
        idx = int(base_mop.l.idx)
        if 0 <= idx < len(cf.lvars):
            try:
                udt = compat.get_udt_type_name(cf.lvars[idx].type())
                if udt:
                    return udt
            except Exception:
                pass
    # If `base_mop` was loaded from `*(obj + ops_off)`, check `obj`'s member type or `obj` UDT.
    ldx_ptr = None
    if (
        base_mop.t == ida_hexrays.mop_d
        and base_mop.d is not None
        and base_mop.d.opcode == ida_hexrays.m_ldx
    ):
        ldx_ptr = base_mop.d.r
    elif base_mop.t in (ida_hexrays.mop_l, ida_hexrays.mop_r):
        for prev in reversed(blk_insns_before):
            if _same_storage_mop(prev.d, base_mop):
                if prev.opcode == ida_hexrays.m_ldx:
                    ldx_ptr = prev.r
                break
    if ldx_ptr is not None:
        inner_base, inner_off, _ = _peel_const_offset_mop(blk_insns_before, ldx_ptr)
        if inner_base is not None and inner_base.t == ida_hexrays.mop_l:
            oidx = int(inner_base.l.idx)
            if 0 <= oidx < len(cf.lvars):
                try:
                    otif = cf.lvars[oidx].type()
                    mem = compat.get_struct_member_by_offset(otif, max(0, inner_off))
                    if mem is not None:
                        _mname, mtif, _ioff = mem
                        mudt = compat.get_udt_type_name(mtif)
                        if mudt:
                            return mudt
                    return compat.get_udt_type_name(otif)
                except Exception:
                    pass
    return ""


def _peel_outer_icall_table_load(
    cf: CachedFunction,
    blk: Any,
    top_insn: Any,
    call_insn: Any,
    call_ea: int,
) -> AnchorPoint:
    """Peel outer `*(table_ptr + slot_offset)` load of a two-level vtable/ops icall."""
    insns: List[Any] = []
    cur = blk.head
    top_pos = -1
    while cur is not None:
        if cur is top_insn:
            top_pos = len(insns)
        insns.append(cur)
        cur = cur.next
    if top_pos < 0:
        top_pos = len(insns) - 1

    target_mop = get_call_target_mop(call_insn)
    outer_ldx_ptr = None
    anchor_insn = top_insn
    anchor_pos = top_pos

    if (
        target_mop.t == ida_hexrays.mop_d
        and target_mop.d is not None
        and target_mop.d.opcode == ida_hexrays.m_ldx
    ):
        outer_ldx_ptr = target_mop.d.r
    elif target_mop.t in (ida_hexrays.mop_l, ida_hexrays.mop_r):
        for idx in range(top_pos - 1, -1, -1):
            cand = insns[idx]
            if _same_storage_mop(cand.d, target_mop):
                if cand.opcode == ida_hexrays.m_ldx:
                    outer_ldx_ptr = cand.r
                    anchor_insn = cand
                    anchor_pos = idx
                break

    if outer_ldx_ptr is None:
        raise ValueError("Indirect call target has no outer memory load to peel.")

    before_anchor = insns[:anchor_pos]
    base_mop, slot_off, add_def = _peel_const_offset_mop(before_anchor, outer_ldx_ptr)
    if add_def is not None:
        anchor_insn = add_def
        for idx, cand in enumerate(before_anchor):
            if cand is add_def:
                before_anchor = insns[:idx]
                break

    udt_hint = _infer_table_udt_hint(cf, before_anchor, base_mop)
    aea = int(anchor_insn.ea) if anchor_insn.ea != BADADDR else call_ea
    line_no, code = cf.get_pseudocode_for_ea(aea)
    try:
        bdesc = str(base_mop.dstr())
    except Exception:
        bdesc = "table_ptr"

    return AnchorPoint(
        cached_func=cf,
        blk=blk,
        top_insn=anchor_insn,
        insn_ea=aea if aea != BADADDR else None,
        pseudocode_line=line_no,
        pseudocode=code,
        location_desc=f"table_ptr({bdesc})+0x{slot_off:x}",
        initial_mop=base_mop,
        step_before_top=True,
        metadata={
            "call_ea": hex(call_ea) if call_ea != BADADDR else None,
            "slot_offset": int(slot_off),
            "udt_hint": udt_hint,
            "allow_addrof_deref": False,
        },
    )


def _resolve_var(query: Dict[str, Any], cf: CachedFunction) -> AnchorPoint:
    var_name = query.get("var_name")
    var_idx_raw = query.get("var_idx")
    lvar_idx: Optional[int] = int(var_idx_raw) if var_idx_raw is not None else None
    if lvar_idx is None and var_name is not None:
        for idx, lv in enumerate(cf.lvars):
            if str(lv.name) == str(var_name):
                lvar_idx = idx
                break
    if lvar_idx is None or lvar_idx < 0 or lvar_idx >= len(cf.lvars):
        raise ValueError(
            f"Variable {var_name or var_idx_raw!r} not found in {cf.func_name}"
        )

    lv = cf.lvars[lvar_idx]
    resolved_name = str(lv.name or f"v{lvar_idx}")
    insn_ea = parse_ea(query.get("insn_ea"))
    line_no = int(query["line_no"]) if query.get("line_no") is not None else None
    field_offset = query.get("field_offset")
    field_size = int(query.get("field_size") or 0)

    loc_pair = _find_insn_for_ea_or_line(cf, insn_ea, line_no)
    if loc_pair is None:
        # Pick the last instruction touching `lvar_idx`, else last block tail.
        pairs = _iter_blocks_and_insns(cf.mba)
        ml_probe = MlistTarget.from_lvar(cf.mba, lvar_idx)
        for blk, insn in reversed(pairs):
            if ml_probe is not None:
                use_ml = blk.build_use_list(insn, ida_hexrays.MUST_ACCESS)
                def_ml = blk.build_def_list(insn, ida_hexrays.MUST_ACCESS)
                if ml_probe.has_common(use_ml) or ml_probe.has_common(def_ml):
                    loc_pair = (blk, insn)
                    break
        if loc_pair is None and pairs:
            loc_pair = pairs[-1]

    if loc_pair is None:
        raise RuntimeError(f"Function {cf.func_name} has no microcode instructions.")

    blk, top_insn = loc_pair
    ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
    pline, pcode = cf.get_pseudocode_for_ea(ea)

    if field_offset is not None:
        alias = AliasIndex(cf)
        base = BaseExpr(BaseKind.VAR, lvar_idx, resolved_name)
        from bintracer.core.alias import AddressExpr

        mp = alias.to_mempath(
            AddressExpr(base=base, offset=int(field_offset)),
            size=field_size,
        )
        target: Any = mp
        desc = mp.describe()
    else:
        target = MlistTarget.from_lvar(cf.mba, lvar_idx)
        if target is None:
            raise RuntimeError(f"Could not build mlist_t for variable {resolved_name}")
        desc = target.describe()

    return AnchorPoint(
        cached_func=cf,
        blk=blk,
        top_insn=top_insn,
        insn_ea=ea,
        pseudocode_line=pline,
        pseudocode=pcode,
        location_desc=desc,
        initial_target=target,
        step_before_top=False,
        metadata={"var_name": resolved_name, "lvar_idx": lvar_idx},
    )


def _find_function_exit_insns(mba: Any) -> List[Tuple[Any, Any, bool]]:
    """Return `(blk, exit_insn, is_explicit_mret)` for all function return blocks.

    At `MMAT_LVARS`, Hex-Rays lowers `return` into predecessors of the empty
    STOP block (`succset` empty) writing to `mba.retvaridx` (`result` lvar).
    """
    pairs = _iter_blocks_and_insns(mba)
    explicit_rets = [(b, i, True) for b, i in pairs if i.opcode == ida_hexrays.m_ret]
    if explicit_rets:
        return explicit_rets

    exits: List[Tuple[Any, Any, bool]] = []
    seen_blks: set = set()
    qty = int(mba.qty)
    for bidx in range(qty):
        blk = mba.get_mblock(bidx)
        if blk is None:
            continue
        succs = list(blk.succset)
        if succs:
            continue
        if blk.head is not None:
            tail = blk.tail if getattr(blk, "tail", None) is not None else blk.head
            while getattr(tail, "next", None) is not None:
                tail = tail.next
            if int(blk.serial) not in seen_blks:
                seen_blks.add(int(blk.serial))
                exits.append((blk, tail, False))
        else:
            for pserial in blk.predset:
                pblk = mba.get_mblock(int(pserial))
                if pblk is None or pblk.head is None:
                    continue
                if int(pblk.serial) in seen_blks:
                    continue
                tail = (
                    pblk.tail
                    if getattr(pblk, "tail", None) is not None
                    else pblk.head
                )
                while getattr(tail, "next", None) is not None:
                    tail = tail.next
                seen_blks.add(int(pblk.serial))
                exits.append((pblk, tail, False))

    if not exits and pairs:
        exits.append((pairs[-1][0], pairs[-1][1], False))
    return exits


def _resolve_return(cf: CachedFunction) -> List[AnchorPoint]:
    ret_target: Optional[MlistTarget] = None
    ret_idx = int(getattr(cf.mba, "retvaridx", -1))
    if ret_idx < 0:
        for idx, lv in enumerate(cf.lvars):
            if compat.is_result_lvar(lv):
                ret_idx = idx
                break
    if 0 <= ret_idx < len(cf.lvars):
        ret_target = MlistTarget.from_lvar(cf.mba, ret_idx)

    if ret_target is None and getattr(cf.mba, "retregs", None) is not None:
        ml_reg = compat.clone_mlist(cf.mba.retregs)
        if not ml_reg.empty():
            ret_target = MlistTarget(mlist=ml_reg, label="ret")

    anchors: List[AnchorPoint] = []
    for blk, top_insn, is_mret in _find_function_exit_insns(cf.mba):
        target = ret_target
        if target is None and is_mret:
            ml = blk.build_use_list(top_insn, ida_hexrays.MUST_ACCESS)
            if not ml.empty():
                target = MlistTarget(mlist=ml, label="ret")
        if target is None:
            continue
        ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
        pline, pcode = cf.get_pseudocode_for_ea(ea)
        anchors.append(
            AnchorPoint(
                cached_func=cf,
                blk=blk,
                top_insn=top_insn,
                insn_ea=ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                location_desc="return",
                initial_target=target,
                step_before_top=is_mret,
            )
        )
    if not anchors:
        raise ValueError(f"No return value instructions found in {cf.func_name}")
    return anchors


def _resolve_out_param(
    query: Dict[str, Any], cf: CachedFunction
) -> List[AnchorPoint]:
    arg_idx = int(query["arg_idx"])
    field_offset = query.get("field_offset")
    eff_offset: Optional[int] = (
        int(field_offset) if field_offset is not None else 0
    )
    field_size = int(query.get("field_size") or 0)

    arg_lvars = [
        (idx, lv) for idx, lv in enumerate(cf.lvars) if compat.is_arg_lvar(lv)
    ]
    if arg_idx < 0 or arg_idx >= len(arg_lvars):
        raise ValueError(
            f"out_param arg_idx {arg_idx} out of range in {cf.func_name} "
            f"(num args: {len(arg_lvars)})"
        )
    lvar_idx, lv = arg_lvars[arg_idx]
    param_name = str(lv.name or f"a{arg_idx}")
    alias = AliasIndex(cf)
    target = alias.to_mempath(
        AddressExpr(
            base=BaseExpr(BaseKind.VAR, lvar_idx, param_name),
            offset=eff_offset,
        ),
        size=field_size,
    )

    exits = _find_function_exit_insns(cf.mba)
    if not exits:
        raise RuntimeError(f"Function {cf.func_name} has no microcode instructions.")

    anchors: List[AnchorPoint] = []
    for blk, top_insn, is_mret in exits:
        ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
        pline, pcode = cf.get_pseudocode_for_ea(ea)
        anchors.append(
            AnchorPoint(
                cached_func=cf,
                blk=blk,
                top_insn=top_insn,
                insn_ea=ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                location_desc=target.describe(),
                initial_target=target,
                step_before_top=is_mret,
                metadata={
                    "arg_idx": arg_idx,
                    "param_name": param_name,
                    "field_offset": eff_offset,
                    "field_size": field_size,
                },
            )
        )
    return anchors


def _resolve_global(query: Dict[str, Any], cf: CachedFunction) -> List[AnchorPoint]:
    gea = parse_ea(query.get("global_ea"))
    gname = str(query.get("global_name") or "")
    if gea is None and gname:
        resolved = ida_name.get_name_ea(BADADDR, gname)
        if resolved != BADADDR:
            gea = int(resolved)
    if gea is None or gea == BADADDR:
        raise ValueError("Global query requires valid `global_ea` or `global_name`.")
    if not gname:
        gname = compat.get_name_safe(gea) or f"0x{gea:x}"
    gsize = int(query.get("size") or 0)
    writes_only = bool(query.get("writes_only", False))
    target = GlobalTarget(ea=gea, size=gsize, name=gname)

    insn_ea = parse_ea(query.get("insn_ea"))
    loc_pair = _find_insn_for_ea_or_line(cf, insn_ea, None)
    if loc_pair is not None:
        blk, top_insn = loc_pair
        ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
        pline, pcode = cf.get_pseudocode_for_ea(ea)
        return [
            AnchorPoint(
                cached_func=cf,
                blk=blk,
                top_insn=top_insn,
                insn_ea=ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                location_desc=target.describe(),
                initial_target=target,
                step_before_top=False,
            )
        ]

    pairs = _iter_blocks_and_insns(cf.mba)
    if writes_only:
        alias = AliasIndex(cf)
        write_sites: List[Tuple[Any, Any]] = []
        for blk, insn in pairs:
            bserial = int(blk.serial)
            matched = False
            if insn.d is not None and insn.d.t == ida_hexrays.mop_v:
                dst_sz = int(getattr(insn.d, "size", 0) or 0)
                if target.overlap_range(int(insn.d.g), dst_sz) != OverlapKind.NONE:
                    matched = True
            if not matched and insn.opcode == ida_hexrays.m_stx:
                addr = alias.resolve_pointer_mop(bserial, insn.d)
                if (
                    addr is not None
                    and addr.base.kind == BaseKind.GLOBAL
                    and isinstance(addr.base.ident, int)
                ):
                    if addr.offset is None:
                        matched = True
                    else:
                        vsz = int(getattr(insn.l, "size", 0) or 0)
                        if (
                            target.overlap_range(
                                addr.base.ident + addr.offset, vsz
                            )
                            != OverlapKind.NONE
                        ):
                            matched = True
            if not matched:
                for cinsn in find_calls_in_insn(insn):
                    if cinsn.d is None or cinsn.d.f is None:
                        continue
                    for arg_mop in cinsn.d.f.args:
                        addr = alias.resolve_pointer_mop(bserial, arg_mop)
                        if (
                            addr is not None
                            and addr.base.kind == BaseKind.GLOBAL
                            and isinstance(addr.base.ident, int)
                            and addr.offset is not None
                            and target.overlap_range(
                                addr.base.ident + addr.offset, 0
                            )
                            != OverlapKind.NONE
                        ):
                            matched = True
                            break
                    if matched:
                        break
            if matched:
                write_sites.append((blk, insn))

        anchors: List[AnchorPoint] = []
        for blk, top_insn in write_sites:
            ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
            pline, pcode = cf.get_pseudocode_for_ea(ea)
            anchors.append(
                AnchorPoint(
                    cached_func=cf,
                    blk=blk,
                    top_insn=top_insn,
                    insn_ea=ea,
                    pseudocode_line=pline,
                    pseudocode=pcode,
                    location_desc=target.describe(),
                    initial_target=target,
                    step_before_top=False,
                )
            )
        return anchors

    # Otherwise start from every return / function exit instruction.
    exits = [(b, i) for b, i in pairs if i.opcode == ida_hexrays.m_ret]
    if not exits and pairs:
        exits = [pairs[-1]]
    anchors = []
    for blk, top_insn in exits:
        ea = int(top_insn.ea) if top_insn.ea != BADADDR else None
        pline, pcode = cf.get_pseudocode_for_ea(ea)
        anchors.append(
            AnchorPoint(
                cached_func=cf,
                blk=blk,
                top_insn=top_insn,
                insn_ea=ea,
                pseudocode_line=pline,
                pseudocode=pcode,
                location_desc=target.describe(),
                initial_target=target,
                step_before_top=False,
            )
        )
    return anchors
