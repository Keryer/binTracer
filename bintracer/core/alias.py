"""Intra-function pointer/offset normalization and address-taken escape analysis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterator, Optional, Set, Tuple

from bintracer import compat
from bintracer.compat import IN_IDA, ida_hexrays, ida_segment
from bintracer.core.state import BaseExpr, BaseKind, MemPathTarget
from bintracer.ida_ctx import CachedFunction


@dataclass(frozen=True)
class AddressExpr:
    """Symbolic pointer value `(base + offset)` resolved by `AliasIndex`."""

    base: BaseExpr
    offset: Optional[int] = 0
    is_addr_of_local: bool = False
    lvar_idx: Optional[int] = None
    lvar_off: int = 0

    def shift(self, delta: Optional[int]) -> "AddressExpr":
        if delta is None or self.offset is None:
            new_off: Optional[int] = None
        else:
            new_off = self.offset + delta
        new_lvar_off = self.lvar_off + delta if (delta is not None and self.is_addr_of_local) else self.lvar_off
        return AddressExpr(
            base=self.base,
            offset=new_off,
            is_addr_of_local=self.is_addr_of_local,
            lvar_idx=self.lvar_idx,
            lvar_off=new_lvar_off,
        )


def _signed_const(val: int, size: int) -> int:
    bits = (size * 8) if size in (1, 2, 4, 8) else (compat.get_ptr_size() * 8)
    sign_bit = 1 << (bits - 1)
    mask = (1 << bits) - 1
    masked = val & mask
    if masked & sign_bit:
        return masked - (1 << bits)
    return masked


def iter_insn_mops(insn: Any) -> Iterator[Any]:
    """Yield every `mop_t` in `insn` recursively, including `mop_d`/`mop_a`/`mop_f`."""
    if not IN_IDA or insn is None:
        return

    def _walk_mop(mop: Any) -> Iterator[Any]:
        if mop is None or mop.t == ida_hexrays.mop_z:
            return
        yield mop
        mt = mop.t
        if mt == ida_hexrays.mop_d and mop.d is not None:
            yield from _walk_insn(mop.d)
        elif mt == ida_hexrays.mop_a and mop.a is not None:
            yield from _walk_mop(mop.a)
        elif mt == ida_hexrays.mop_f and mop.f is not None:
            for arg in mop.f.args:
                yield from _walk_mop(arg)
        elif mt == ida_hexrays.mop_p and mop.pair is not None:
            yield from _walk_mop(mop.pair.lop)
            yield from _walk_mop(mop.pair.hop)

    def _walk_insn(cur: Any) -> Iterator[Any]:
        if cur is None:
            return
        yield from _walk_mop(cur.l)
        yield from _walk_mop(cur.r)
        yield from _walk_mop(cur.d)

    yield from _walk_insn(insn)


def _iter_blocks(mba: Any) -> Iterator[Any]:
    qty = int(mba.qty)
    for i in range(qty):
        blk = mba.get_mblock(i)
        if blk is not None:
            yield blk


def _iter_block_insns(blk: Any) -> Iterator[Any]:
    cur = blk.head
    while cur is not None:
        yield cur
        cur = cur.next


class AliasIndex:
    """Per-function index of address-taken locals and normalized pointer bindings."""

    def __init__(self, cached_func: CachedFunction) -> None:
        self.cached_func = cached_func
        self.mba = cached_func.mba
        self.lvars = cached_func.lvars
        self.address_taken_lvars: Set[int] = set()
        self._lvar_bindings: Dict[int, Optional[AddressExpr]] = {}
        self._blk_reg_bindings: Dict[Tuple[int, int], Optional[AddressExpr]] = {}
        self._build()

    def _lvar_name(self, idx: int) -> str:
        if 0 <= idx < len(self.lvars):
            return str(self.lvars[idx].name or f"v{idx}")
        return f"v{idx}"

    def _find_lvars_for_stkoff(self, stkoff: int) -> Set[int]:
        matches: Set[int] = set()
        for idx, lv in enumerate(self.lvars):
            try:
                if compat.is_stk_lvar(lv):
                    start = int(lv.get_stkoff())
                    end = start + max(1, int(lv.width))
                    if start <= stkoff < end:
                        matches.add(idx)
            except Exception:
                continue
        return matches

    def _build(self) -> None:
        if not IN_IDA or self.mba is None:
            return

        # Pass 1: collect all address-taken locals (mop_a).
        for blk in _iter_blocks(self.mba):
            for insn in _iter_block_insns(blk):
                for mop in iter_insn_mops(insn):
                    if mop.t == ida_hexrays.mop_a and mop.a is not None:
                        inner = mop.a
                        if inner.t == ida_hexrays.mop_l:
                            self.address_taken_lvars.add(int(inner.l.idx))
                        elif inner.t == ida_hexrays.mop_S:
                            self.address_taken_lvars.update(
                                self._find_lvars_for_stkoff(int(inner.s.off))
                            )

        # Pass 2: lightweight flow-insensitive pointer/offset propagation (3 rounds).
        copy_ops = {
            ida_hexrays.m_mov,
            ida_hexrays.m_xdu,
            ida_hexrays.m_xds,
            ida_hexrays.m_low,
        }
        for _ in range(3):
            changed = False
            for blk in _iter_blocks(self.mba):
                bserial = int(blk.serial)
                for insn in _iter_block_insns(blk):
                    dst = insn.d
                    if dst is None or dst.t not in (
                        ida_hexrays.mop_l,
                        ida_hexrays.mop_r,
                    ):
                        continue
                    # Ignore sub-field partial writes on lvar for base pointer bindings.
                    if dst.t == ida_hexrays.mop_l and int(dst.l.off) != 0:
                        continue

                    op = insn.opcode
                    rhs_addr: Optional[AddressExpr] = None
                    if op in copy_ops:
                        rhs_addr = self.resolve_pointer_mop(bserial, insn.l)
                    elif op == ida_hexrays.m_add:
                        rhs_addr = self._resolve_add_sub(
                            bserial, insn.l, insn.r, is_sub=False
                        )
                    elif op == ida_hexrays.m_sub:
                        rhs_addr = self._resolve_add_sub(
                            bserial, insn.l, insn.r, is_sub=True
                        )

                    if dst.t == ida_hexrays.mop_l:
                        lidx = int(dst.l.idx)
                        if lidx in self._lvar_bindings:
                            prev = self._lvar_bindings[lidx]
                            if prev is not None and rhs_addr != prev:
                                # Redefined incompatibly -> poison binding.
                                self._lvar_bindings[lidx] = None
                                changed = True
                        elif rhs_addr is not None:
                            # Avoid trivial self-cycle v = v
                            if not (
                                rhs_addr.base.kind == BaseKind.VAR
                                and rhs_addr.base.ident == lidx
                                and rhs_addr.offset == 0
                            ):
                                self._lvar_bindings[lidx] = rhs_addr
                                changed = True
                    elif dst.t == ida_hexrays.mop_r:
                        rkey = (bserial, int(dst.r))
                        self._blk_reg_bindings[rkey] = rhs_addr
            if not changed:
                break

    def _resolve_add_sub(
        self, bserial: int, lhs: Any, rhs: Any, is_sub: bool
    ) -> Optional[AddressExpr]:
        if rhs is not None and rhs.t == ida_hexrays.mop_n:
            base_addr = self.resolve_pointer_mop(bserial, lhs)
            if base_addr is None:
                return None
            delta = _signed_const(int(rhs.nnn.value), int(rhs.size))
            return base_addr.shift(-delta if is_sub else delta)
        if not is_sub and lhs is not None and lhs.t == ida_hexrays.mop_n:
            base_addr = self.resolve_pointer_mop(bserial, rhs)
            if base_addr is None:
                return None
            delta = _signed_const(int(lhs.nnn.value), int(lhs.size))
            return base_addr.shift(delta)
        # Dynamic index arithmetic on a known base -> keep base, widen offset to None.
        base_left = self.resolve_pointer_mop(bserial, lhs)
        if base_left is not None and base_left.base.kind in (
            BaseKind.VAR,
            BaseKind.GLOBAL,
            BaseKind.STACK,
            BaseKind.DEREF,
        ):
            return base_left.shift(None)
        if not is_sub:
            base_right = self.resolve_pointer_mop(bserial, rhs)
            if base_right is not None and base_right.base.kind in (
                BaseKind.VAR,
                BaseKind.GLOBAL,
                BaseKind.STACK,
                BaseKind.DEREF,
            ):
                return base_right.shift(None)
        return None

    def resolve_pointer_mop(
        self, bserial: int, mop: Any, depth: int = 0
    ) -> Optional[AddressExpr]:
        """Resolve a pointer `mop_t` into a normalized `AddressExpr`."""
        if not IN_IDA or mop is None or depth > 6:
            return None
        mt = mop.t
        if mt == ida_hexrays.mop_a and mop.a is not None:
            inner = mop.a
            if inner.t == ida_hexrays.mop_l:
                idx = int(inner.l.idx)
                off = int(inner.l.off)
                return AddressExpr(
                    base=BaseExpr(BaseKind.VAR, idx, self._lvar_name(idx)),
                    offset=off,
                    is_addr_of_local=True,
                    lvar_idx=idx,
                    lvar_off=off,
                )
            if inner.t == ida_hexrays.mop_S:
                stkoff = int(inner.s.off)
                matched = self._find_lvars_for_stkoff(stkoff)
                if len(matched) == 1:
                    lidx = next(iter(matched))
                    lv_stk = int(self.lvars[lidx].get_stkoff())
                    rel = stkoff - lv_stk
                    return AddressExpr(
                        base=BaseExpr(BaseKind.VAR, lidx, self._lvar_name(lidx)),
                        offset=rel,
                        is_addr_of_local=True,
                        lvar_idx=lidx,
                        lvar_off=rel,
                    )
                return AddressExpr(
                    base=BaseExpr(BaseKind.STACK, stkoff, f"stk+0x{stkoff:x}"),
                    offset=0,
                    is_addr_of_local=True,
                )
            if inner.t == ida_hexrays.mop_v:
                ea = int(inner.g)
                return AddressExpr(
                    base=BaseExpr(BaseKind.GLOBAL, ea, compat.get_name_safe(ea)),
                    offset=0,
                )
            return self.resolve_pointer_mop(bserial, inner, depth + 1)

        if mt == ida_hexrays.mop_l:
            idx = int(mop.l.idx)
            off = int(mop.l.off)
            if off == 0:
                bound = self._lvar_bindings.get(idx)
                if bound is not None:
                    return bound
            return AddressExpr(
                base=BaseExpr(BaseKind.VAR, idx, self._lvar_name(idx)),
                offset=off,
            )

        if mt == ida_hexrays.mop_r:
            reg = int(mop.r)
            bound_r = self._blk_reg_bindings.get((bserial, reg))
            if bound_r is not None:
                return bound_r
            try:
                rname = str(mop.dstr())
            except Exception:
                rname = f"r{reg}"
            return AddressExpr(base=BaseExpr(BaseKind.REG, reg, rname), offset=0)

        if mt == ida_hexrays.mop_v:
            ea = int(mop.g)
            return AddressExpr(
                base=BaseExpr(BaseKind.GLOBAL, ea, compat.get_name_safe(ea)),
                offset=0,
            )

        if mt == ida_hexrays.mop_n:
            val = int(mop.nnn.value)
            if val != 0 and ida_segment.getseg(val) is not None:
                return AddressExpr(
                    base=BaseExpr(BaseKind.GLOBAL, val, compat.get_name_safe(val)),
                    offset=0,
                )
            return None

        if mt == ida_hexrays.mop_d and mop.d is not None:
            sub = mop.d
            op = sub.opcode
            if op in (
                ida_hexrays.m_mov,
                ida_hexrays.m_xdu,
                ida_hexrays.m_xds,
                ida_hexrays.m_low,
            ):
                return self.resolve_pointer_mop(bserial, sub.l, depth + 1)
            if op == ida_hexrays.m_add:
                return self._resolve_add_sub(bserial, sub.l, sub.r, is_sub=False)
            if op == ida_hexrays.m_sub:
                return self._resolve_add_sub(bserial, sub.l, sub.r, is_sub=True)
            if op == ida_hexrays.m_ldx and depth <= 2:
                ptr_addr = self.resolve_pointer_mop(bserial, sub.r, depth + 1)
                if ptr_addr is not None:
                    inner_mp = self.to_mempath(
                        ptr_addr, int(getattr(mop, "size", 0) or compat.get_ptr_size())
                    )
                    return AddressExpr(
                        base=BaseExpr(BaseKind.DEREF, inner_mp, inner_mp.describe()),
                        offset=0,
                    )
        return None

    def to_mempath(self, addr: AddressExpr, size: int = 0) -> MemPathTarget:
        """Convert `AddressExpr` to `MemPathTarget`, enriching UDT field names."""
        field_name = ""
        if (
            addr.base.kind == BaseKind.VAR
            and isinstance(addr.base.ident, int)
            and addr.offset is not None
            and addr.offset >= 0
            and 0 <= addr.base.ident < len(self.lvars)
        ):
            lv = self.lvars[addr.base.ident]
            try:
                tif = lv.type()
                member = compat.get_struct_member_by_offset(tif, addr.offset)
                if member is not None:
                    mname, _mtif, inner_off = member
                    if mname:
                        field_name = (
                            mname if inner_off == 0 else f"{mname}+0x{inner_off:x}"
                        )
            except Exception:
                pass
        return MemPathTarget(
            base=addr.base,
            offset=addr.offset,
            size=size,
            field_name=field_name,
        )
