"""Unit tests for dual-track target overlap semantics."""

from __future__ import annotations

from bintracer.core.state import (
    BaseExpr,
    BaseKind,
    GlobalTarget,
    MemPathTarget,
    OverlapKind,
)


def test_mempath_same_base_interval_overlap() -> None:
    base = BaseExpr(BaseKind.VAR, 0, "ctx")
    f_len = MemPathTarget(base=base, offset=8, size=4, field_name="len")
    f_len_exact = MemPathTarget(base=base, offset=8, size=4)
    f_len_hi = MemPathTarget(base=base, offset=10, size=2)
    f_qword = MemPathTarget(base=base, offset=8, size=8)
    f_flags = MemPathTarget(base=base, offset=16, size=4, field_name="flags")
    f_dyn = MemPathTarget(base=base, offset=None, size=4)

    assert f_len.overlap(f_len_exact) == OverlapKind.EXACT
    assert f_len.overlap(f_len_hi) == OverlapKind.PARTIAL
    assert f_len.overlap(f_qword) == OverlapKind.PARTIAL
    assert f_len.overlap(f_flags) == OverlapKind.NONE
    assert f_len.overlap(f_dyn) == OverlapKind.MAY_ALIAS
    assert f_dyn.overlap(f_flags) == OverlapKind.MAY_ALIAS


def test_mempath_different_bases_and_globals() -> None:
    b1 = BaseExpr(BaseKind.VAR, 0, "a1")
    b2 = BaseExpr(BaseKind.VAR, 1, "a2")
    assert MemPathTarget(b1, 8, 4).overlap(MemPathTarget(b2, 8, 4)) == OverlapKind.NONE

    g1 = MemPathTarget(BaseExpr(BaseKind.GLOBAL, 0x601000, "g_buf"), offset=4, size=4)
    g2 = MemPathTarget(BaseExpr(BaseKind.GLOBAL, 0x601004, "g_buf_4"), offset=0, size=4)
    g3 = MemPathTarget(BaseExpr(BaseKind.GLOBAL, 0x601020, "g_other"), offset=0, size=4)

    assert g1.overlap(g2) == OverlapKind.EXACT
    assert g1.overlap(g3) == OverlapKind.NONE


def test_global_target_overlap_and_mempath_conversion() -> None:
    gt = GlobalTarget(ea=0x602000, size=8, name="g_val")
    assert gt.overlap_range(0x602000, 8) == OverlapKind.EXACT
    assert gt.overlap_range(0x602004, 4) == OverlapKind.PARTIAL
    assert gt.overlap_range(0x602010, 4) == OverlapKind.NONE

    mp = gt.as_mempath()
    assert mp.base.kind == BaseKind.GLOBAL
    assert mp.base.ident == 0x602000
    assert mp.offset == 0
    assert mp.size == 8
