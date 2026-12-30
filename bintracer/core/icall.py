"""Static indirect-call target resolution, vtable/ops-table index, and callback caller discovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from bintracer import compat
from bintracer.anchor import find_calls_in_insn, get_call_target_mop
from bintracer.compat import BADADDR, IN_IDA, ida_bytes, ida_hexrays, ida_nalt
from bintracer.core.alias import AddressExpr, AliasIndex, iter_insn_mops
from bintracer.core.state import BaseExpr, BaseKind, MemPathTarget
from bintracer.ida_ctx import CachedFunction, DecompileCache
from bintracer.model.graph import Provenance


@dataclass(frozen=True)
class StaticICallCandidate:
    """Concrete target function resolved statically for an indirect call."""

    target_ea: int
    target_name: str
    is_external: bool = False
    provenance: Provenance = Provenance.STATIC_EXACT
    confidence: float = 1.0
    resolution_kind: str = "backward_slice"
    note: str = ""
    table_index: Optional[int] = None

    def to_hint_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "ea": hex(int(self.target_ea)),
            "name": self.target_name,
            "confidence": round(float(self.confidence), 4),
            "resolution_kind": self.resolution_kind,
        }
        if self.table_index is not None:
            out["table_index"] = self.table_index
        if self.note:
            out["note"] = self.note
        return out


@dataclass
class StaticICallResult:
    """Outcome of static indirect-call resolution with bounded fan-out support."""

    candidates: List[StaticICallCandidate] = field(default_factory=list)
    overflow_candidates: List[StaticICallCandidate] = field(default_factory=list)
    truncated: bool = False


@dataclass(frozen=True)
class IndirectCallerSite:
    """Indirect call site discovered as a caller of a registered callback function."""

    caller_func_ea: int
    call_ea: int
    # Optional wrapper entry frame `(outer_caller_ea, outer_call_ea, wrapper_func_ea)`
    # pushed onto CallStack so tracing through a higher-order wrapper remains context-sensitive.
    wrapper_frame: Optional[Tuple[int, int, int]] = None
    provenance: Provenance = Provenance.STATIC_MAY_ALIAS
    confidence: float = 0.85
    resolution_kind: str = "callback_xref"
    note: str = ""


@dataclass
class FunctionTable:
    """Read-only or initialized function-pointer table (vtable, ops struct, or array)."""

    base_ea: int
    symbol_ea: int
    name: str
    slots: Dict[int, Tuple[int, str, bool]] = field(default_factory=dict)
    is_vtable: bool = False
    type_hint: str = ""


def _demangle_or_clean_table_hint(sym_name: str) -> Tuple[bool, str]:
    """Extract `(is_vtable, class_or_struct_hint)` from a symbol name."""
    if not sym_name:
        return (False, "")
    # Itanium C++ ABI vtable `_ZTV3Foo` or `_ZTVN2ns3BarE`
    if sym_name.startswith("_ZTV") or sym_name.startswith("__ZTV"):
        raw = sym_name.lstrip("_")[3:]
        digits = ""
        rest = raw
        if rest.startswith("N"):
            rest = rest[1:]
        parts: List[str] = []
        while rest:
            i = 0
            while i < len(rest) and rest[i].isdigit():
                i += 1
            if i == 0:
                break
            ln = int(rest[:i])
            seg = rest[i : i + ln]
            if seg:
                parts.append(seg)
            rest = rest[i + ln :]
        return (True, "::".join(parts) if parts else sym_name)
    # MSVC vftable `??_7Foo@@6B@`
    if sym_name.startswith("??_7") and "@@" in sym_name:
        cls = sym_name[4:].split("@@", 1)[0]
        return (True, cls)
    lower = sym_name.lower()
    if "vtable" in lower or "vftable" in lower:
        return (True, sym_name)
    return (False, sym_name)


def _lvar_udt_name(cf: CachedFunction, lvar_idx: Optional[int]) -> str:
    if not IN_IDA or lvar_idx is None or not (0 <= lvar_idx < len(cf.lvars)):
        return ""
    try:
        return compat.get_udt_type_name(cf.lvars[lvar_idx].type())
    except Exception:
        return ""


def _extract_mop_const_int(mop: Any) -> Optional[int]:
    if not IN_IDA or mop is None:
        return None
    if mop.t == ida_hexrays.mop_n:
        return int(mop.nnn.value)
    return None


def extract_dispatch_access(
    bserial: int, target_mop: Any, alias: AliasIndex
) -> Optional[Tuple[int, int, int]]:
    """Detect dynamic table indexing `*(global_base + idx * stride + field_off)`.

    Returns `(global_base_ea, stride, field_offset)` when `target_mop` loads from
    a global array/struct-array with a dynamic index.
    """
    if not IN_IDA or target_mop is None:
        return None

    ptr_mop = target_mop
    if (
        target_mop.t == ida_hexrays.mop_d
        and target_mop.d is not None
        and target_mop.d.opcode == ida_hexrays.m_ldx
    ):
        ptr_mop = target_mop.d.r

    ptr_sz = compat.get_ptr_size()
    global_base: Optional[int] = None
    const_offset = 0
    stride: Optional[int] = None
    has_dynamic = False

    def _walk(m: Any, depth: int = 0) -> None:
        nonlocal global_base, const_offset, stride, has_dynamic
        if m is None or depth > 6:
            return
        mt = m.t
        if mt == ida_hexrays.mop_v:
            if global_base is None:
                global_base = int(m.g)
            return
        if mt == ida_hexrays.mop_a and m.a is not None:
            if m.a.t == ida_hexrays.mop_v and global_base is None:
                global_base = int(m.a.g)
                return
        if mt == ida_hexrays.mop_n:
            val = int(m.nnn.value)
            if global_base is None and val >= 0x1000 and compat.is_readonly_ea(val):
                global_base = val
            else:
                # Signed pointer arithmetic offset
                bits = (int(m.size) * 8) if int(getattr(m, "size", 0) or 0) in (1, 2, 4, 8) else (ptr_sz * 8)
                mask = (1 << bits) - 1
                sbit = 1 << (bits - 1)
                mval = val & mask
                if mval & sbit:
                    mval -= 1 << bits
                const_offset += mval
            return
        if mt in (ida_hexrays.mop_l, ida_hexrays.mop_r):
            resolved = alias.resolve_pointer_mop(bserial, m)
            if (
                resolved is not None
                and resolved.base.kind == BaseKind.GLOBAL
                and isinstance(resolved.base.ident, int)
            ):
                if global_base is None:
                    global_base = resolved.base.ident
                if resolved.offset is not None:
                    const_offset += resolved.offset
                else:
                    has_dynamic = True
                return
            has_dynamic = True
            return
        if mt == ida_hexrays.mop_d and m.d is not None:
            sub = m.d
            op = sub.opcode
            if op in (
                ida_hexrays.m_mov,
                ida_hexrays.m_xdu,
                ida_hexrays.m_xds,
                ida_hexrays.m_low,
            ):
                _walk(sub.l, depth + 1)
                return
            if op == ida_hexrays.m_add:
                _walk(sub.l, depth + 1)
                _walk(sub.r, depth + 1)
                return
            if op == ida_hexrays.m_sub:
                _walk(sub.l, depth + 1)
                rc = _extract_mop_const_int(sub.r)
                if rc is not None:
                    const_offset -= rc
                else:
                    has_dynamic = True
                return
            if op == ida_hexrays.m_mul:
                has_dynamic = True
                lc = _extract_mop_const_int(sub.l)
                rc = _extract_mop_const_int(sub.r)
                c = rc if rc is not None else lc
                if c is not None and 0 < c <= 256:
                    stride = int(c)
                return
            if op == ida_hexrays.m_shl:
                has_dynamic = True
                rc = _extract_mop_const_int(sub.r)
                if rc is not None and 0 <= rc <= 8:
                    stride = 1 << int(rc)
                return
            has_dynamic = True

    _walk(ptr_mop)
    if global_base is None or not has_dynamic:
        return None
    eff_stride = stride if (stride is not None and stride > 0) else ptr_sz
    if const_offset < 0:
        return None
    return (global_base, eff_stride, const_offset)


class FunctionTableIndex:
    """Per-IDB index of read-only vtables, `ops` struct tables, and dispatch arrays."""

    def __init__(self, ctx: Optional[DecompileCache] = None) -> None:
        self.ctx = ctx
        self._scanned = False
        self._tables_by_base: Dict[int, FunctionTable] = {}
        self._tables_by_symbol: Dict[int, FunctionTable] = {}

    def register_table(self, table: FunctionTable) -> None:
        """Manually register a `FunctionTable` (also used by pure-Python unit tests)."""
        self._tables_by_base[int(table.base_ea)] = table
        self._tables_by_symbol[int(table.symbol_ea)] = table

    def ensure_scanned(self) -> None:
        if self._scanned:
            return
        self._scanned = True
        if not IN_IDA or self.ctx is None:
            return

        ptr_sz = compat.get_ptr_size()
        for seg_start, seg_end, _sname in compat.iter_readonly_data_segments():
            cur = seg_start
            # Align to pointer size
            rem = cur % ptr_sz
            if rem != 0:
                cur += ptr_sz - rem
            while cur + ptr_sz <= seg_end:
                sym = compat.get_name_safe(cur)
                if not sym:
                    cur += ptr_sz
                    continue
                bound_end = min(seg_end, compat.get_table_scan_end(cur, max_entries=64))
                table = self._build_table_at_symbol(cur, bound_end, sym, ptr_sz)
                if table is not None and table.slots:
                    self.register_table(table)
                cur = max(cur + ptr_sz, bound_end)

    def _resolve_ptr_slot(self, slot_ea: int) -> Optional[Tuple[int, str, bool]]:
        if not IN_IDA or self.ctx is None:
            return None
        if ida_bytes is None or not ida_bytes.is_loaded(slot_ea):
            return None
        raw_ptr = compat.read_ptr(slot_ea)
        if raw_ptr is None or raw_ptr == 0 or raw_ptr == BADADDR:
            return None
        code_ea = compat.resolve_code_ptr_ea(raw_ptr)
        if code_ea is None:
            return None
        return self.ctx.resolve_callee(code_ea)

    def _build_table_at_symbol(
        self, sym_ea: int, end_ea: int, sym_name: str, ptr_sz: int
    ) -> Optional[FunctionTable]:
        is_vt, hint = _demangle_or_clean_table_hint(sym_name)
        base_ea = sym_ea

        # Itanium C++ ABI vtable header: `[offset_to_top (0), typeinfo_ptr, vfunc0, ...]`
        if (
            sym_ea + 3 * ptr_sz <= end_ea
            and self._resolve_ptr_slot(sym_ea) is None
            and self._resolve_ptr_slot(sym_ea + 2 * ptr_sz) is not None
        ):
            first_qword = compat.read_ptr(sym_ea)
            if is_vt or first_qword == 0:
                base_ea = sym_ea + 2 * ptr_sz
                is_vt = True

        # Check IDA type info on symbol if available (`struct DeviceOps g_ops`).
        if IN_IDA and ida_nalt is not None and not is_vt:
            try:
                import ida_typeinf

                tif = ida_typeinf.tinfo_t()
                if ida_nalt.get_tinfo(tif, sym_ea):
                    udt = compat.get_udt_type_name(tif)
                    if udt:
                        hint = udt
            except Exception:
                pass

        slots: Dict[int, Tuple[int, str, bool]] = {}
        pos = base_ea
        while pos + ptr_sz <= end_ea:
            resolved = self._resolve_ptr_slot(pos)
            if resolved is not None:
                slots[pos - base_ea] = resolved
            pos += ptr_sz

        if not slots:
            return None
        return FunctionTable(
            base_ea=base_ea,
            symbol_ea=sym_ea,
            name=sym_name,
            slots=slots,
            is_vtable=is_vt,
            type_hint=hint,
        )

    def resolve_table_slot(
        self, table_base_ea: int, slot_offset: int
    ) -> Optional[Tuple[int, str, bool]]:
        """Resolve `*(table_base_ea + slot_offset)` from indexed table or loaded memory."""
        self.ensure_scanned()
        tbl = self._tables_by_base.get(int(table_base_ea))
        if tbl is not None and slot_offset in tbl.slots:
            return tbl.slots[slot_offset]
        sym_tbl = self._tables_by_symbol.get(int(table_base_ea))
        if sym_tbl is not None:
            rel = (int(table_base_ea) + int(slot_offset)) - sym_tbl.base_ea
            if rel in sym_tbl.slots:
                return sym_tbl.slots[rel]
        return self._resolve_ptr_slot(int(table_base_ea) + int(slot_offset))

    def enumerate_dispatch_table(
        self,
        base_ea: int,
        stride: int,
        field_offset: int = 0,
        max_scan: int = 64,
    ) -> List[StaticICallCandidate]:
        """Enumerate valid function pointer entries in `base_ea + k * stride + field_offset`."""
        self.ensure_scanned()
        results: List[StaticICallCandidate] = []
        seen_targets: Set[int] = set()

        # Pure-Python pre-registered table support
        tbl = self._tables_by_base.get(int(base_ea)) or self._tables_by_symbol.get(
            int(base_ea)
        )
        if tbl is not None and not IN_IDA:
            eff_stride = max(1, int(stride))
            for k in range(max_scan):
                off = k * eff_stride + int(field_offset)
                hit = tbl.slots.get(off)
                if hit is None:
                    if k > 0 and (off > max(tbl.slots.keys(), default=0)):
                        break
                    continue
                tea, tname, is_ext = hit
                if tea not in seen_targets:
                    seen_targets.add(tea)
                    results.append(
                        StaticICallCandidate(
                            target_ea=tea,
                            target_name=tname,
                            is_external=is_ext,
                            provenance=Provenance.STATIC_MAY_ALIAS,
                            confidence=0.85,
                            resolution_kind="dispatch_table",
                            note=f"{tbl.name}[{k}]",
                            table_index=k,
                        )
                    )
            return results

        if not IN_IDA:
            return results

        is_ro = compat.is_readonly_ea(base_ea) and not compat.is_executable_ea(base_ea)
        eff_stride = max(1, int(stride))
        consecutive_misses = 0
        tname_base = compat.get_name_safe(base_ea) or f"table_{base_ea:x}"

        for k in range(max_scan):
            entry_ea = int(base_ea) + k * eff_stride
            if k > 0 and compat.get_name_safe(entry_ea):
                # Reached next distinct global symbol.
                break
            slot_ea = entry_ea + int(field_offset)
            resolved = self._resolve_ptr_slot(slot_ea)
            if resolved is None:
                consecutive_misses += 1
                if consecutive_misses >= 2 and k > 0:
                    break
                continue
            consecutive_misses = 0
            tea, fn_name, is_ext = resolved
            if tea in seen_targets:
                continue
            seen_targets.add(tea)
            results.append(
                StaticICallCandidate(
                    target_ea=tea,
                    target_name=fn_name,
                    is_external=is_ext,
                    provenance=(
                        Provenance.STATIC_MAY_ALIAS
                    ),
                    confidence=0.85 if is_ro else 0.7,
                    resolution_kind="dispatch_table",
                    note=f"{tname_base}[{k}]",
                    table_index=k,
                )
            )
        return results

    def match_tables_by_slot(
        self,
        slot_offset: int,
        type_hint: str = "",
        prefer_vtable: Optional[bool] = None,
    ) -> List[StaticICallCandidate]:
        """Match pre-scanned read-only function tables having a function at `slot_offset`."""
        self.ensure_scanned()
        norm_hint = type_hint.strip().lower()
        exact_type_hits: List[Tuple[FunctionTable, Tuple[int, str, bool]]] = []
        fallback_hits: List[Tuple[FunctionTable, Tuple[int, str, bool]]] = []

        for tbl in self._tables_by_base.values():
            slot = tbl.slots.get(int(slot_offset))
            if slot is None:
                continue
            if prefer_vtable is True and not tbl.is_vtable and len(self._tables_by_base) > 4:
                continue
            th = tbl.type_hint.lower()
            if norm_hint and (norm_hint == th or norm_hint in th or th in norm_hint):
                exact_type_hits.append((tbl, slot))
            else:
                fallback_hits.append((tbl, slot))

        chosen = exact_type_hits if exact_type_hits else (fallback_hits if not norm_hint else [])
        conf = 0.85 if exact_type_hits else 0.6
        out: List[StaticICallCandidate] = []
        seen: Set[int] = set()
        for tbl, (tea, tname, is_ext) in chosen:
            if tea in seen:
                continue
            seen.add(tea)
            out.append(
                StaticICallCandidate(
                    target_ea=tea,
                    target_name=tname,
                    is_external=is_ext,
                    provenance=Provenance.STATIC_MAY_ALIAS,
                    confidence=conf,
                    resolution_kind="vtable_heuristic" if tbl.is_vtable else "ops_table_heuristic",
                    note=f"{tbl.name}+0x{slot_offset:x}",
                )
            )
        return out


class CallbackIndex:
    """Discovers indirect call sites invoking a callback function via data xrefs."""

    def __init__(
        self,
        ctx: Optional[DecompileCache] = None,
        table_index: Optional[FunctionTableIndex] = None,
    ) -> None:
        self.ctx = ctx
        self.table_index = table_index or FunctionTableIndex(ctx)
        self._cache: Dict[int, List[IndirectCallerSite]] = {}

    def register_callback_callers(
        self, cb_func_ea: int, sites: List[IndirectCallerSite]
    ) -> None:
        """Pre-populate callback caller sites (used by pure-Python unit tests)."""
        self._cache[int(cb_func_ea)] = list(sites)

    def find_indirect_callers(
        self, cb_func_ea: int, max_sites: int = 8
    ) -> List[IndirectCallerSite]:
        key = int(cb_func_ea)
        if key in self._cache:
            return list(self._cache[key])[:max_sites]
        if not IN_IDA or self.ctx is None:
            return []

        sites: List[IndirectCallerSite] = []
        seen: Set[Tuple[int, int, Optional[Tuple[int, int, int]]]] = set()

        def _add(site: IndirectCallerSite) -> None:
            skey = (site.caller_func_ea, site.call_ea, site.wrapper_frame)
            if skey not in seen and len(sites) < max_sites:
                seen.add(skey)
                sites.append(site)

        for frm_ea, func_ea, _xtype, is_code in compat.get_all_xrefs_to(key):
            if is_code:
                continue
            if func_ea is not None:
                self._analyze_code_data_ref(key, frm_ea, func_ea, _add)
            else:
                self._analyze_table_slot_ref(key, frm_ea, _add)

        self._cache[key] = sites
        return list(sites)

    @staticmethod
    def _mop_references_ea(mop: Any, target_ea: int) -> bool:
        if not IN_IDA or mop is None:
            return False
        for sub in iter_insn_mops(mop):
            if sub.t == ida_hexrays.mop_v and int(sub.g) == target_ea:
                return True
            if sub.t == ida_hexrays.mop_n and int(sub.nnn.value) == target_ea:
                return True
        return False

    def _analyze_code_data_ref(
        self,
        cb_ea: int,
        ref_ea: int,
        reg_func_ea: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        assert self.ctx is not None
        try:
            reg_cf = self.ctx.get(reg_func_ea)
        except Exception:
            return
        alias = AliasIndex(reg_cf)

        for i in range(int(reg_cf.mba.qty)):
            blk = reg_cf.mba.get_mblock(i)
            if blk is None:
                continue
            bserial = int(blk.serial)
            cur = blk.head
            while cur is not None:
                # 1. Passed as an argument to a direct call: `wrapper(..., my_cb, ...)`
                for cinsn in find_calls_in_insn(cur):
                    if cinsn.d is None or cinsn.d.f is None:
                        continue
                    if cinsn.opcode != ida_hexrays.m_call or cinsn.l.t != ida_hexrays.mop_v:
                        continue
                    wrap_ea, _wname, is_ext = self.ctx.resolve_callee(int(cinsn.l.g))
                    if is_ext or wrap_ea == BADADDR:
                        continue
                    call_ea = int(cinsn.ea) if cinsn.ea != BADADDR else int(cur.ea)
                    for arg_idx, arg_mop in enumerate(cinsn.d.f.args):
                        if self._mop_references_ea(arg_mop, cb_ea):
                            self._trace_wrapper_param_icall(
                                outer_caller_ea=reg_func_ea,
                                outer_call_ea=call_ea,
                                wrapper_ea=wrap_ea,
                                param_ord=arg_idx,
                                emit=emit,
                            )

                # 2. Direct global function-pointer store: `g_cb = my_cb`
                if (
                    cur.d is not None
                    and cur.d.t == ida_hexrays.mop_v
                    and self._mop_references_ea(cur.l, cb_ea)
                ):
                    self._find_icalls_on_global(int(cur.d.g), 0, None, emit)

                # 3. Indirect store `m_stx`: `ctx->cb = my_cb` or `*(g_table + off) = my_cb`
                if cur.opcode == ida_hexrays.m_stx and self._mop_references_ea(
                    cur.l, cb_ea
                ):
                    dst_addr = alias.resolve_pointer_mop(bserial, cur.d)
                    if dst_addr is not None:
                        if (
                            dst_addr.base.kind == BaseKind.GLOBAL
                            and isinstance(dst_addr.base.ident, int)
                            and dst_addr.offset is not None
                        ):
                            self._find_icalls_on_global(
                                dst_addr.base.ident, dst_addr.offset, None, emit
                            )
                        elif (
                            dst_addr.base.kind == BaseKind.VAR
                            and isinstance(dst_addr.base.ident, int)
                            and dst_addr.offset is not None
                        ):
                            udt = _lvar_udt_name(reg_cf, dst_addr.base.ident)
                            self._find_icalls_on_struct_field(
                                reg_func_ea, udt, dst_addr.offset, emit
                            )

                # 4. Intra-function local/register assignment `fn = my_cb; ... fn(arg)`
                if (
                    cur.d is not None
                    and cur.d.t in (ida_hexrays.mop_l, ida_hexrays.mop_r)
                    and self._mop_references_ea(cur.l, cb_ea)
                ):
                    self._find_local_icalls_in_func(reg_cf, cb_ea, emit)
                cur = cur.next

    def _find_local_icalls_in_func(
        self,
        cf: CachedFunction,
        cb_ea: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        from bintracer.core.intra_backward import IntraBackwardTracer

        assert self.ctx is not None
        tracer = IntraBackwardTracer(ctx=self.ctx)
        alias = AliasIndex(cf)
        for i in range(int(cf.mba.qty)):
            blk = cf.mba.get_mblock(i)
            if blk is None:
                continue
            bserial = int(blk.serial)
            cur = blk.head
            while cur is not None:
                for cinsn in find_calls_in_insn(cur):
                    if cinsn.opcode != ida_hexrays.m_icall:
                        continue
                    rea, _rn, _ext, _unres, _sum, _rk, cands = (
                        tracer._resolve_call_semantics(
                            cinsn, bserial, alias, cf=cf, blk=blk, top_insn=cur
                        )
                    )
                    icea = (
                        int(cinsn.ea)
                        if cinsn.ea != BADADDR
                        else int(cur.ea)
                    )
                    if rea == cb_ea:
                        emit(
                            IndirectCallerSite(
                                caller_func_ea=cf.func_ea,
                                call_ea=icea,
                                provenance=Provenance.STATIC_EXACT,
                                confidence=1.0,
                                resolution_kind="intra_func_ptr",
                            )
                        )
                    elif any(
                        int(c["ea"], 16) == cb_ea
                        for c in cands
                        if isinstance(c.get("ea"), str)
                    ):
                        emit(
                            IndirectCallerSite(
                                caller_func_ea=cf.func_ea,
                                call_ea=icea,
                                provenance=Provenance.STATIC_MAY_ALIAS,
                                confidence=0.85,
                                resolution_kind="intra_func_ptr_branch",
                            )
                        )
                cur = cur.next

    def _trace_wrapper_param_icall(
        self,
        outer_caller_ea: int,
        outer_call_ea: int,
        wrapper_ea: int,
        param_ord: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        """Check if `wrapper_ea` invokes its `param_ord`-th parameter or stores it."""
        assert self.ctx is not None
        try:
            wcf = self.ctx.get(wrapper_ea)
        except Exception:
            return
        arg_lvars = [
            idx for idx, lv in enumerate(wcf.lvars) if compat.is_arg_lvar(lv)
        ]
        if param_ord < 0 or param_ord >= len(arg_lvars):
            return
        target_lvar_idx = arg_lvars[param_ord]
        walias = AliasIndex(wcf)

        for i in range(int(wcf.mba.qty)):
            blk = wcf.mba.get_mblock(i)
            if blk is None:
                continue
            bserial = int(blk.serial)
            cur = blk.head
            while cur is not None:
                for cinsn in find_calls_in_insn(cur):
                    tmop = get_call_target_mop(cinsn)
                    if cinsn.opcode != ida_hexrays.m_icall or tmop is None:
                        continue
                    taddr = walias.resolve_pointer_mop(bserial, tmop)
                    matches_param = False
                    if (
                        taddr is not None
                        and taddr.base.kind == BaseKind.VAR
                        and taddr.base.ident == target_lvar_idx
                    ):
                        matches_param = True
                    else:
                        for sub in iter_insn_mops(tmop):
                            if (
                                sub.t == ida_hexrays.mop_l
                                and int(sub.l.idx) == target_lvar_idx
                            ):
                                matches_param = True
                                break
                    if matches_param:
                        icea = (
                            int(cinsn.ea)
                            if cinsn.ea != BADADDR
                            else int(cur.ea)
                        )
                        emit(
                            IndirectCallerSite(
                                caller_func_ea=wrapper_ea,
                                call_ea=icea,
                                wrapper_frame=(
                                    outer_caller_ea,
                                    outer_call_ea,
                                    wrapper_ea,
                                ),
                                provenance=Provenance.STATIC_EXACT,
                                confidence=0.95,
                                resolution_kind="callback_wrapper_arg",
                                note=f"passed at {hex(outer_call_ea)} arg[{param_ord}]",
                            )
                        )

                # Registration helper: `register_cb(ctx, cb)` -> `ctx->cb = cb` or `g_cb = cb`
                if (
                    cur.d is not None
                    and cur.d.t == ida_hexrays.mop_v
                    and cur.l is not None
                    and any(
                        s.t == ida_hexrays.mop_l and int(s.l.idx) == target_lvar_idx
                        for s in iter_insn_mops(cur.l)
                    )
                ):
                    self._find_icalls_on_global(int(cur.d.g), 0, None, emit)
                elif cur.opcode == ida_hexrays.m_stx and any(
                    s.t == ida_hexrays.mop_l and int(s.l.idx) == target_lvar_idx
                    for s in iter_insn_mops(cur.l)
                ):
                    dst_addr = walias.resolve_pointer_mop(bserial, cur.d)
                    if (
                        dst_addr is not None
                        and dst_addr.base.kind == BaseKind.VAR
                        and isinstance(dst_addr.base.ident, int)
                        and dst_addr.offset is not None
                    ):
                        udt = _lvar_udt_name(wcf, dst_addr.base.ident)
                        self._find_icalls_on_struct_field(
                            wrapper_ea, udt, dst_addr.offset, emit
                        )
                cur = cur.next

    def _analyze_table_slot_ref(
        self,
        cb_ea: int,
        slot_ea: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        """Handle `slot_ea` in `.rodata`/`.data.rel.ro`/`.data` holding `&cb_ea`."""
        ptr_sz = compat.get_ptr_size()
        # Locate enclosing table symbol at or before `slot_ea`
        table_ea = slot_ea
        cur = slot_ea
        for _ in range(64):
            if compat.get_name_safe(cur):
                table_ea = cur
                # If Itanium vtable `_ZTV`, keep symbol start for xref lookup
                break
            if cur < ptr_sz:
                break
            cur -= ptr_sz

        slot_off = slot_ea - table_ea
        # Check direct xrefs to `slot_ea` and xrefs to `table_ea`
        candidate_anchors = [(slot_ea, 0)]
        if table_ea != slot_ea:
            candidate_anchors.append((table_ea, slot_off))

        for base_ea, rel_off in candidate_anchors:
            self._find_icalls_on_global(base_ea, rel_off, slot_ea, emit)

    def _find_icalls_on_global(
        self,
        base_ea: int,
        expected_off: int,
        exact_slot_ea: Optional[int],
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        assert self.ctx is not None
        ref_funcs: Set[int] = set()
        for _frm, fea, _xt, _isc in compat.get_all_xrefs_to(base_ea):
            if fea is not None:
                ref_funcs.add(fea)
        if exact_slot_ea is not None and exact_slot_ea != base_ea:
            for _frm, fea, _xt, _isc in compat.get_all_xrefs_to(exact_slot_ea):
                if fea is not None:
                    ref_funcs.add(fea)

        for fea in sorted(ref_funcs):
            try:
                cf = self.ctx.get(fea)
            except Exception:
                continue
            alias = AliasIndex(cf)
            for i in range(int(cf.mba.qty)):
                blk = cf.mba.get_mblock(i)
                if blk is None:
                    continue
                bserial = int(blk.serial)
                cur = blk.head
                while cur is not None:
                    # Also detect `ctx->ops = &g_ops` forwarding to struct field
                    if cur.opcode == ida_hexrays.m_stx and self._mop_references_ea(
                        cur.l, base_ea
                    ):
                        dst = alias.resolve_pointer_mop(bserial, cur.d)
                        if (
                            dst is not None
                            and dst.base.kind == BaseKind.VAR
                            and isinstance(dst.base.ident, int)
                            and dst.offset is not None
                        ):
                            udt = _lvar_udt_name(cf, dst.base.ident)
                            self._find_icalls_on_two_level_ops(
                                fea, udt, dst.offset, expected_off, emit
                            )

                    for cinsn in find_calls_in_insn(cur):
                        tmop = get_call_target_mop(cinsn)
                        if cinsn.opcode != ida_hexrays.m_icall or tmop is None:
                            continue
                        icea = (
                            int(cinsn.ea)
                            if cinsn.ea != BADADDR
                            else int(cur.ea)
                        )
                        if self._icall_matches_global_slot(
                            bserial, tmop, alias, base_ea, expected_off, exact_slot_ea
                        ):
                            emit(
                                IndirectCallerSite(
                                    caller_func_ea=fea,
                                    call_ea=icea,
                                    provenance=Provenance.STATIC_MAY_ALIAS,
                                    confidence=0.85,
                                    resolution_kind="callback_table_dispatch",
                                    note=f"global {hex(base_ea)}+0x{expected_off:x}",
                                )
                            )
                    cur = cur.next

    @staticmethod
    def _icall_matches_global_slot(
        bserial: int,
        target_mop: Any,
        alias: AliasIndex,
        base_ea: int,
        expected_off: int,
        exact_slot_ea: Optional[int],
    ) -> bool:
        addr = alias.resolve_pointer_mop(bserial, target_mop)
        target_slot = exact_slot_ea if exact_slot_ea is not None else (base_ea + expected_off)
        if addr is not None:
            if addr.base.kind == BaseKind.GLOBAL and isinstance(addr.base.ident, int):
                if addr.offset is not None and (addr.base.ident + addr.offset) == target_slot:
                    return True
                if addr.offset is None and addr.base.ident == base_ea:
                    return True
            if (
                addr.base.kind == BaseKind.DEREF
                and isinstance(addr.base.ident, MemPathTarget)
            ):
                mp = addr.base.ident
                if mp.base.kind == BaseKind.GLOBAL and isinstance(mp.base.ident, int):
                    if mp.offset is not None and (mp.base.ident + mp.offset) == target_slot:
                        return True
                    if mp.offset is None and mp.base.ident == base_ea:
                        return True

        disp = extract_dispatch_access(bserial, target_mop, alias)
        if disp is not None:
            gbase, stride, foff = disp
            if gbase == base_ea and stride > 0 and expected_off >= foff:
                if (expected_off - foff) % stride == 0:
                    return True
        return False

    def _candidate_funcs_for_struct_scan(self, seed_func_ea: int) -> List[int]:
        """Select related functions (seed, callers, callees, or small-IDB all) to scan."""
        if not IN_IDA or self.ctx is None:
            return []
        related: Set[int] = {seed_func_ea}
        for caller_ea, _cea in self.ctx.get_callers(seed_func_ea):
            related.add(caller_ea)
            for grand_ea, _gcea in self.ctx.get_callers(caller_ea):
                related.add(grand_ea)

        all_funcs = compat.iter_internal_func_eas()
        if len(all_funcs) <= 160:
            related.update(all_funcs)
        return sorted(related)

    def _find_icalls_on_struct_field(
        self,
        seed_func_ea: int,
        udt_name: str,
        field_offset: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        assert self.ctx is not None
        for fea in self._candidate_funcs_for_struct_scan(seed_func_ea):
            try:
                cf = self.ctx.get(fea)
            except Exception:
                continue
            alias = AliasIndex(cf)
            for i in range(int(cf.mba.qty)):
                blk = cf.mba.get_mblock(i)
                if blk is None:
                    continue
                bserial = int(blk.serial)
                cur = blk.head
                while cur is not None:
                    for cinsn in find_calls_in_insn(cur):
                        tmop = get_call_target_mop(cinsn)
                        if cinsn.opcode != ida_hexrays.m_icall or tmop is None:
                            continue
                        addr = alias.resolve_pointer_mop(bserial, tmop)
                        if (
                            addr is not None
                            and addr.base.kind == BaseKind.DEREF
                            and isinstance(addr.base.ident, MemPathTarget)
                            and addr.offset == 0
                        ):
                            mp = addr.base.ident
                            if (
                                mp.base.kind == BaseKind.VAR
                                and isinstance(mp.base.ident, int)
                                and mp.offset == field_offset
                            ):
                                cand_udt = _lvar_udt_name(cf, mp.base.ident)
                                if udt_name and cand_udt and udt_name != cand_udt:
                                    continue
                                icea = (
                                    int(cinsn.ea)
                                    if cinsn.ea != BADADDR
                                    else int(cur.ea)
                                )
                                emit(
                                    IndirectCallerSite(
                                        caller_func_ea=fea,
                                        call_ea=icea,
                                        provenance=Provenance.STATIC_MAY_ALIAS,
                                        confidence=0.8 if (udt_name and udt_name == cand_udt) else 0.65,
                                        resolution_kind="callback_struct_field",
                                        note=f"{udt_name or 'struct'}+0x{field_offset:x}",
                                    )
                                )
                    cur = cur.next

    def _find_icalls_on_two_level_ops(
        self,
        seed_func_ea: int,
        udt_name: str,
        ops_ptr_offset: int,
        slot_offset: int,
        emit: Callable[[IndirectCallerSite], None],
    ) -> None:
        """Match `dev->ops->fn(...)` (`*(*(dev + ops_ptr_offset) + slot_offset)`)."""
        assert self.ctx is not None
        for fea in self._candidate_funcs_for_struct_scan(seed_func_ea):
            try:
                cf = self.ctx.get(fea)
            except Exception:
                continue
            alias = AliasIndex(cf)
            for i in range(int(cf.mba.qty)):
                blk = cf.mba.get_mblock(i)
                if blk is None:
                    continue
                bserial = int(blk.serial)
                cur = blk.head
                while cur is not None:
                    for cinsn in find_calls_in_insn(cur):
                        tmop = get_call_target_mop(cinsn)
                        if cinsn.opcode != ida_hexrays.m_icall or tmop is None:
                            continue
                        addr = alias.resolve_pointer_mop(bserial, tmop)
                        if (
                            addr is not None
                            and addr.base.kind == BaseKind.DEREF
                            and isinstance(addr.base.ident, MemPathTarget)
                            and addr.offset == 0
                        ):
                            outer_mp = addr.base.ident
                            if (
                                outer_mp.offset == slot_offset
                                and outer_mp.base.kind == BaseKind.DEREF
                                and isinstance(outer_mp.base.ident, MemPathTarget)
                            ):
                                inner_mp = outer_mp.base.ident
                                if (
                                    inner_mp.base.kind == BaseKind.VAR
                                    and isinstance(inner_mp.base.ident, int)
                                    and inner_mp.offset == ops_ptr_offset
                                ):
                                    cand_udt = _lvar_udt_name(cf, inner_mp.base.ident)
                                    if udt_name and cand_udt and udt_name != cand_udt:
                                        continue
                                    icea = (
                                        int(cinsn.ea)
                                        if cinsn.ea != BADADDR
                                        else int(cur.ea)
                                    )
                                    emit(
                                        IndirectCallerSite(
                                            caller_func_ea=fea,
                                            call_ea=icea,
                                            provenance=Provenance.STATIC_MAY_ALIAS,
                                            confidence=0.8,
                                            resolution_kind="callback_ops_table",
                                            note=f"{udt_name or 'struct'}+0x{ops_ptr_offset:x}->+0x{slot_offset:x}",
                                        )
                                    )
                    cur = cur.next


def inspect_icall_dispatch(
    ctx: Optional[DecompileCache], func_ea: int, call_ea: int
) -> Optional[Tuple[int, int, int]]:
    """Inspect `(func_ea, call_ea)` in IDA for a dynamic global dispatch table access."""
    if not IN_IDA or ctx is None:
        return None
    try:
        cf = ctx.get(func_ea)
    except Exception:
        return None
    alias = AliasIndex(cf)
    best: Optional[Tuple[int, Any]] = None
    best_dist = 0x19
    for i in range(int(cf.mba.qty)):
        blk = cf.mba.get_mblock(i)
        if blk is None:
            continue
        bserial = int(blk.serial)
        cur = blk.head
        while cur is not None:
            for cinsn in find_calls_in_insn(cur):
                if cinsn.opcode != ida_hexrays.m_icall:
                    continue
                tmop = get_call_target_mop(cinsn)
                cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(cur.ea)
                if cea == call_ea or int(cur.ea) == call_ea:
                    return extract_dispatch_access(bserial, tmop, alias)
                if cea != BADADDR and abs(cea - call_ea) < best_dist:
                    best_dist = abs(cea - call_ea)
                    best = (bserial, tmop)
            cur = cur.next
    if best is not None:
        return extract_dispatch_access(best[0], best[1], alias)
    return None
