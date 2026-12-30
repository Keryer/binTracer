"""Dual-track trace target model: MemPathTarget / GlobalTarget + native mlist_t."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Union

from bintracer import compat
from bintracer.compat import IN_IDA, ida_hexrays


class OverlapKind(str, Enum):
    """Overlap classification between two memory/storage locations."""

    EXACT = "exact"
    PARTIAL = "partial"
    MAY_ALIAS = "may_alias"
    NONE = "none"


class BaseKind(str, Enum):
    """Root kind of a symbolic pointer base."""

    VAR = "var"
    STACK = "stack"
    GLOBAL = "global"
    REG = "reg"
    DEREF = "deref"


@dataclass(frozen=True)
class BaseExpr:
    """Hashable symbolic base expression for `MemPathTarget`."""

    kind: BaseKind
    ident: Any
    name: str = ""

    def key(self) -> str:
        if self.kind == BaseKind.DEREF and isinstance(self.ident, MemPathTarget):
            return f"deref({self.ident.key()})"
        if self.kind == BaseKind.GLOBAL and isinstance(self.ident, int):
            return f"global:0x{self.ident:x}"
        return f"{self.kind.value}:{self.ident}"

    def describe(self) -> str:
        if self.kind == BaseKind.DEREF and isinstance(self.ident, MemPathTarget):
            return f"*({self.ident.describe()})"
        if self.name:
            return self.name
        if self.kind == BaseKind.GLOBAL and isinstance(self.ident, int):
            return f"0x{self.ident:x}"
        if self.kind == BaseKind.STACK and isinstance(self.ident, int):
            return f"stk+0x{self.ident:x}"
        return f"{self.kind.value}_{self.ident}"


def _compare_intervals(
    off1: int, sz1: int, off2: int, sz2: int
) -> OverlapKind:
    if sz1 > 0 and sz2 > 0:
        end1 = off1 + sz1
        end2 = off2 + sz2
        if off1 == off2 and sz1 == sz2:
            return OverlapKind.EXACT
        if off1 < end2 and off2 < end1:
            return OverlapKind.PARTIAL
        return OverlapKind.NONE
    if off1 == off2:
        return OverlapKind.EXACT
    if sz1 > 0 and off1 <= off2 < off1 + sz1:
        return OverlapKind.PARTIAL
    if sz2 > 0 and off2 <= off1 < off2 + sz2:
        return OverlapKind.PARTIAL
    return OverlapKind.MAY_ALIAS


@dataclass(frozen=True)
class MemPathTarget:
    """Symbolic memory location `*(base + offset)[size]`."""

    base: BaseExpr
    offset: Optional[int] = 0
    size: int = 0
    field_name: str = ""

    def key(self) -> str:
        off_str = "?" if self.offset is None else f"{self.offset:+d}"
        return f"mem:{self.base.key()}{off_str}:{self.size}"

    def describe(self) -> str:
        base_desc = self.base.describe()
        if self.field_name:
            sz = f"[{self.size}]" if self.size > 0 else ""
            return f"{base_desc}->{self.field_name}{sz}"
        if self.offset is None:
            inner = f"{base_desc} + ?"
        elif self.offset == 0:
            inner = base_desc
        elif self.offset > 0:
            inner = f"{base_desc} + 0x{self.offset:x}"
        else:
            inner = f"{base_desc} - 0x{-self.offset:x}"
        sz = f"[{self.size}]" if self.size > 0 else ""
        return f"*({inner}){sz}"

    def with_offset_delta(self, delta: int) -> "MemPathTarget":
        if self.offset is None:
            return self
        return MemPathTarget(
            base=self.base,
            offset=self.offset + delta,
            size=self.size,
            field_name="",
        )

    def overlap(self, other: "MemPathTarget") -> OverlapKind:
        if self.base == other.base:
            if self.offset is None or other.offset is None:
                return OverlapKind.MAY_ALIAS
            return _compare_intervals(
                self.offset, self.size, other.offset, other.size
            )
        if (
            self.base.kind == BaseKind.GLOBAL
            and other.base.kind == BaseKind.GLOBAL
            and isinstance(self.base.ident, int)
            and isinstance(other.base.ident, int)
            and self.offset is not None
            and other.offset is not None
        ):
            ea1 = self.base.ident + self.offset
            ea2 = other.base.ident + other.offset
            res = _compare_intervals(ea1, self.size, ea2, other.size)
            # Disjoint concrete global ranges never alias.
            if res == OverlapKind.MAY_ALIAS:
                return OverlapKind.NONE
            return res
        return OverlapKind.NONE


@dataclass(frozen=True)
class GlobalTarget:
    """Direct global symbol / absolute address range `[ea, ea + size)`."""

    ea: int
    size: int = 0
    name: str = ""

    def key(self) -> str:
        return f"glob:0x{self.ea:x}:{self.size}"

    def describe(self) -> str:
        label = self.name or f"0x{self.ea:x}"
        if self.size > 0:
            return f"{label}[{self.size}]"
        return label

    def overlap_range(self, other_ea: int, other_size: int) -> OverlapKind:
        res = _compare_intervals(self.ea, self.size, other_ea, other_size)
        if res == OverlapKind.MAY_ALIAS and self.ea != other_ea:
            return OverlapKind.NONE
        return res

    def as_mempath(self) -> MemPathTarget:
        return MemPathTarget(
            base=BaseExpr(BaseKind.GLOBAL, self.ea, self.name),
            offset=0,
            size=self.size,
        )


@dataclass
class MlistTarget:
    """Native Hex-Rays `mlist_t` target for registers, stack slots, and lvars."""

    mlist: Any
    label: str
    lvar_idx: Optional[int] = None
    lvar_off: int = 0
    size: int = 0

    def key(self) -> str:
        try:
            dstr = self.mlist.dstr()
        except Exception:
            dstr = self.label
        return f"ml:{dstr}"

    def describe(self) -> str:
        if self.label:
            if self.lvar_off > 0:
                return f"{self.label}+0x{self.lvar_off:x}"
            return self.label
        try:
            return str(self.mlist.dstr())
        except Exception:
            return "<mlist>"

    def has_common(self, other_mlist: Any) -> bool:
        if other_mlist is None:
            return False
        try:
            return bool(self.mlist.has_common(other_mlist))
        except Exception:
            return False

    def subtract(self, def_mlist: Any) -> Optional["MlistTarget"]:
        if not IN_IDA or def_mlist is None:
            return self
        new_ml = compat.clone_mlist(self.mlist)
        new_ml.sub(def_mlist)
        if new_ml.empty():
            return None
        return MlistTarget(
            mlist=new_ml,
            label=self.label,
            lvar_idx=self.lvar_idx,
            lvar_off=self.lvar_off,
            size=self.size,
        )

    @classmethod
    def from_lvar(
        cls, mba: Any, lvar_idx: int, lvar_off: int = 0, size: int = 0
    ) -> Optional["MlistTarget"]:
        if not IN_IDA or mba is None:
            return None
        lvars = mba.vars
        if lvar_idx < 0 or lvar_idx >= len(lvars):
            return None
        lv = lvars[lvar_idx]
        width = size if size > 0 else max(1, int(lv.width))
        mop = ida_hexrays.mop_t()
        try:
            mop.t = ida_hexrays.mop_l
            mop.l = ida_hexrays.lvar_ref_t(mba, lvar_idx, lvar_off)
            mop.size = width
        except Exception:
            try:
                mop.make_lvar(mba, lvar_idx)
                mop.l.off = lvar_off
                mop.size = width
            except Exception:
                return None
        ml = ida_hexrays.mlist_t()
        entry_blk = mba.get_mblock(0)
        if entry_blk is not None:
            entry_blk.append_use_list(ml, mop, ida_hexrays.MUST_ACCESS)
        if ml.empty():
            return None
        return cls(
            mlist=ml,
            label=str(lv.name or f"v{lvar_idx}"),
            lvar_idx=int(lvar_idx),
            lvar_off=int(lvar_off),
            size=width,
        )

    @classmethod
    def from_mop(cls, blk: Any, mop: Any, mba: Any) -> Optional["MlistTarget"]:
        if not IN_IDA or blk is None or mop is None:
            return None
        if mop.t not in (
            ida_hexrays.mop_l,
            ida_hexrays.mop_r,
            ida_hexrays.mop_S,
            ida_hexrays.mop_p,
        ):
            return None
        ml = ida_hexrays.mlist_t()
        blk.append_use_list(ml, mop, ida_hexrays.MUST_ACCESS)
        if ml.empty():
            return None

        label = ""
        lvar_idx: Optional[int] = None
        lvar_off = 0
        size = int(getattr(mop, "size", 0) or 0)

        if mop.t == ida_hexrays.mop_l:
            lvar_idx = int(mop.l.idx)
            lvar_off = int(mop.l.off)
            if mba is not None and 0 <= lvar_idx < len(mba.vars):
                label = str(mba.vars[lvar_idx].name or f"v{lvar_idx}")
            else:
                label = f"v{lvar_idx}"
        elif mop.t == ida_hexrays.mop_r:
            try:
                label = str(mop.dstr())
            except Exception:
                label = f"r{mop.r}"
        elif mop.t == ida_hexrays.mop_S:
            try:
                label = str(mop.dstr())
            except Exception:
                label = f"stk+0x{mop.s.off:x}"
        elif mop.t == ida_hexrays.mop_p:
            try:
                label = str(mop.dstr())
            except Exception:
                label = "pair"

        return cls(
            mlist=ml,
            label=label,
            lvar_idx=lvar_idx,
            lvar_off=lvar_off,
            size=size,
        )


TraceTarget = Union[MlistTarget, MemPathTarget, GlobalTarget]
