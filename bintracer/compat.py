"""IDA Pro 8.x / 9.x compatibility layer with safe fallback outside IDA."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_ida
    import ida_idaapi
    import ida_kernwin
    import ida_lines
    import ida_name
    import ida_nalt
    import ida_pro
    import ida_segment
    import ida_typeinf
    import ida_xref
    import idautils
    import idc

    IN_IDA = True
except ImportError:
    ida_auto = None  # type: ignore[assignment]
    ida_bytes = None  # type: ignore[assignment]
    ida_funcs = None  # type: ignore[assignment]
    ida_hexrays = None  # type: ignore[assignment]
    ida_ida = None  # type: ignore[assignment]
    ida_idaapi = None  # type: ignore[assignment]
    ida_kernwin = None  # type: ignore[assignment]
    ida_lines = None  # type: ignore[assignment]
    ida_name = None  # type: ignore[assignment]
    ida_nalt = None  # type: ignore[assignment]
    ida_pro = None  # type: ignore[assignment]
    ida_segment = None  # type: ignore[assignment]
    ida_typeinf = None  # type: ignore[assignment]
    ida_xref = None  # type: ignore[assignment]
    idautils = None  # type: ignore[assignment]
    idc = None  # type: ignore[assignment]
    IN_IDA = False


BADADDR: int = ida_idaapi.BADADDR if IN_IDA else 0xFFFFFFFFFFFFFFFF


def require_ida() -> None:
    """Raise a clear error when IDA-only APIs are called outside IDA."""
    if not IN_IDA:
        raise RuntimeError("This operation requires running inside IDA / idat.")


def get_ida_version() -> Tuple[int, int]:
    """Return (major, minor) IDA kernel version, or (0, 0) outside IDA."""
    if not IN_IDA:
        return (0, 0)
    try:
        ver_str = ida_kernwin.get_kernel_version()
        parts = str(ver_str).strip().split(".")
        major = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
        minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        return (major, minor)
    except Exception:
        return (0, 0)


def is_ida9() -> bool:
    """Return True when running inside IDA 9.x or newer."""
    return get_ida_version()[0] >= 9


def get_ptr_size() -> int:
    """Return target pointer size in bytes (8 for 64-bit, 4 for 32-bit)."""
    if not IN_IDA:
        return 8
    try:
        return 8 if ida_ida.inf_is_64bit() else 4
    except Exception:
        return 8


def init_hexrays() -> bool:
    """Initialize and verify Hex-Rays decompiler availability."""
    if not IN_IDA:
        return False
    try:
        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


def is_arg_lvar(lv: Any) -> bool:
    """Return True if `lvar_t` is a function argument across IDA 8.x (bool prop) and 9.x."""
    if lv is None:
        return False
    val = getattr(lv, "is_arg_var", False)
    return bool(val() if callable(val) else val)


def is_stk_lvar(lv: Any) -> bool:
    """Return True if `lvar_t` resides on stack across IDA 8.x and 9.x."""
    if lv is None:
        return False
    val = getattr(lv, "is_stk_var", False)
    return bool(val() if callable(val) else val)


def is_result_lvar(lv: Any) -> bool:
    """Return True if `lvar_t` is the Hex-Rays return value variable (`result`)."""
    if lv is None:
        return False
    val = getattr(lv, "is_result_var", False)
    return bool(val() if callable(val) else val)


def clone_mlist(src: Any) -> Any:
    """Clone an `ida_hexrays.mlist_t` without relying on IDA 9-only copy ctor."""
    require_ida()
    ml = ida_hexrays.mlist_t()
    if src is not None:
        ml.add(src)
    return ml


def _iter_xrefs_to(target_ea: int) -> List[Tuple[int, int, bool]]:
    """Return `(frm_ea, xref_type, is_code)` for all incoming xrefs to `target_ea`."""
    if not IN_IDA or target_ea is None or target_ea == BADADDR:
        return []
    out: List[Tuple[int, int, bool]] = []
    if idautils is not None and hasattr(idautils, "XrefsTo"):
        try:
            for xr in idautils.XrefsTo(int(target_ea), 0):
                out.append(
                    (
                        int(xr.frm),
                        int(xr.type),
                        bool(getattr(xr, "iscode", False)),
                    )
                )
            return out
        except Exception:
            out.clear()
    if ida_xref is not None and hasattr(ida_xref, "xrefblk_t"):
        try:
            xb = ida_xref.xrefblk_t()
            ok = xb.first_to(int(target_ea), 0)
            while ok:
                out.append(
                    (
                        int(xb.frm),
                        int(xb.type),
                        bool(getattr(xb, "iscode", False)),
                    )
                )
                ok = xb.next_to()
        except Exception:
            pass
    return out


def is_readonly_ea(ea: int) -> bool:
    """Return True if `ea` lies in a loaded non-writable (or RELRO) segment."""
    if not IN_IDA or ea is None or ea == BADADDR:
        return False
    seg = ida_segment.getseg(int(ea))
    if seg is None:
        return False
    if not bool(seg.perm & ida_segment.SEGPERM_WRITE):
        return True
    try:
        sname = str(ida_segment.get_segm_name(seg) or "").lower()
    except Exception:
        sname = ""
    return "rel.ro" in sname or sname in (
        ".rodata",
        ".rdata",
        "__const",
        ".const",
    )


def is_executable_ea(ea: int) -> bool:
    """Return True if `ea` lies in an executable code segment."""
    if not IN_IDA or ea is None or ea == BADADDR:
        return False
    seg = ida_segment.getseg(int(ea))
    if seg is None:
        return False
    return bool(seg.perm & ida_segment.SEGPERM_EXEC)


def resolve_code_ptr_ea(ea: int) -> Optional[int]:
    """Return normalized target `ea` if `ea` points to a function entry or extern import."""
    if not IN_IDA or ea is None or ea == BADADDR:
        return None
    ea_int = int(ea)
    if ea_int <= 0:
        return None
    try:
        func = ida_funcs.get_func(ea_int)
        if func is not None:
            return ea_int if int(func.start_ea) == ea_int else None
        seg = ida_segment.getseg(ea_int)
        if seg is None:
            return None
        seg_xtrn = getattr(ida_segment, "SEG_XTRN", -1)
        if getattr(seg, "type", 0) == seg_xtrn:
            return ea_int if bool(get_name_safe(ea_int)) else None
        if bool(seg.perm & ida_segment.SEGPERM_EXEC) and bool(get_name_safe(ea_int)):
            flags = ida_bytes.get_full_flags(ea_int)
            if ida_bytes.is_code(flags):
                return ea_int
    except Exception:
        return None
    return None


def read_uint(ea: int, size: int) -> Optional[int]:
    """Read an unsigned 1/2/4/8-byte integer from `ea` if loaded."""
    if not IN_IDA:
        return None
    if not ida_bytes.is_loaded(ea):
        return None
    if size == 1:
        return int(ida_bytes.get_byte(ea))
    if size == 2:
        return int(ida_bytes.get_word(ea))
    if size == 4:
        return int(ida_bytes.get_dword(ea))
    if size == 8:
        return int(ida_bytes.get_qword(ea))
    return None


def read_ptr(ea: int) -> Optional[int]:
    """Read a pointer-sized integer from `ea`."""
    return read_uint(ea, get_ptr_size())


def read_cstring(ea: int, max_len: int = 128) -> Optional[str]:
    """Read a NUL-terminated C string from `ea`, returning None if invalid."""
    if not IN_IDA or not ida_bytes.is_loaded(ea):
        return None
    try:
        strtype = getattr(ida_nalt, "STRTYPE_C", 0)
        raw = ida_bytes.get_strlit_contents(ea, -1, strtype)
        if raw:
            if isinstance(raw, bytes):
                text = raw[:max_len].decode("utf-8", errors="replace")
            else:
                text = str(raw)[:max_len]
            return text
    except Exception:
        pass

    # Manual fallback for read-only C strings not marked as string items yet.
    chars: List[int] = []
    for i in range(max_len):
        cur = ea + i
        if not ida_bytes.is_loaded(cur):
            return None
        b = int(ida_bytes.get_byte(cur))
        if b == 0:
            break
        if b < 0x09 or (0x0E <= b < 0x20) or b == 0x7F:
            return None
        chars.append(b)
    if not chars:
        return None
    return bytes(chars).decode("utf-8", errors="replace")


def get_udt_type_name(tif: Any) -> str:
    """Return stripped struct/class UDT name for `tif` (unwrapping pointers)."""
    if not IN_IDA or tif is None:
        return ""
    try:
        cur_tif = ida_typeinf.tinfo_t(tif)
        hops = 0
        while cur_tif.is_ptr() and hops < 4:
            cur_tif = cur_tif.get_pointed_object()
            hops += 1
        if not cur_tif or not cur_tif.is_udt():
            return ""
        raw = str(cur_tif.get_type_name() or cur_tif.dstr() or "").strip()
        for prefix in ("const ", "volatile ", "struct ", "class ", "union "):
            if raw.startswith(prefix):
                raw = raw[len(prefix) :].strip()
        return raw
    except Exception:
        return ""


def get_struct_member_by_offset(
    tif: Any, byte_offset: int
) -> Optional[Tuple[str, Any, int]]:
    """Resolve (member_name, member_type, inner_offset) for `tif` at `byte_offset`.

    Works consistently on IDA 8.x and IDA 9.x using `udt_type_data_t` without
    touching the removed `ida_struct` module.
    """
    if not IN_IDA or tif is None or byte_offset < 0:
        return None
    try:
        cur_tif = ida_typeinf.tinfo_t(tif)
        if cur_tif.is_ptr():
            cur_tif = cur_tif.get_pointed_object()
        if not cur_tif or not cur_tif.is_udt():
            return None
        udt = ida_typeinf.udt_type_data_t()
        if not cur_tif.get_udt_details(udt):
            return None
        for udm in udt:
            start_byte = int(udm.offset) // 8
            size_bytes = max(1, (int(udm.size) + 7) // 8) if udm.size else 1
            if start_byte <= byte_offset < start_byte + size_bytes:
                return (str(udm.name), udm.type, byte_offset - start_byte)
    except Exception:
        return None
    return None


def calc_thunk_target(func: Any) -> Optional[int]:
    """Return resolved thunk target address across IDA 8.x/9.x return shapes."""
    if not IN_IDA or func is None:
        return None
    try:
        res = ida_funcs.calc_thunk_func_target(func)
        if isinstance(res, tuple):
            target = res[0]
        else:
            target = res
        if target is None or int(target) == BADADDR:
            return None
        return int(target)
    except Exception:
        return None


def get_pseudocode_lines(cfunc: Any) -> List[str]:
    """Return clean pseudocode lines (tag-stripped) for a `cfunc_t`."""
    if not IN_IDA or cfunc is None:
        return []
    return [ida_lines.tag_remove(sl.line) for sl in cfunc.get_pseudocode()]


def get_name_safe(ea: int) -> str:
    """Return symbol name at `ea` or empty string."""
    if not IN_IDA or ea is None or ea == BADADDR:
        return ""
    try:
        return str(ida_name.get_name(ea) or "")
    except Exception:
        return ""


def resolve_func_ea(name_or_ea: Union[int, str]) -> Optional[int]:
    """Resolve function name or address string/int to its normalized start_ea."""
    require_ida()
    ea: Optional[int] = None
    if isinstance(name_or_ea, int):
        ea = name_or_ea
    elif isinstance(name_or_ea, str):
        text = name_or_ea.strip()
        if text.lower().startswith("0x"):
            try:
                ea = int(text, 16)
            except ValueError:
                return None
        elif text.isdigit():
            ea = int(text, 10)
        else:
            resolved = ida_name.get_name_ea(BADADDR, text)
            if resolved != BADADDR:
                ea = int(resolved)
            elif not text.startswith("_"):
                resolved_alt = ida_name.get_name_ea(BADADDR, "_" + text)
                if resolved_alt != BADADDR:
                    ea = int(resolved_alt)
    if ea is None or ea == BADADDR:
        return None
    func = ida_funcs.get_func(ea)
    if func is not None:
        return int(func.start_ea)
    return None


def is_valid_func_ea(ea: int) -> bool:
    """Return True if `ea` belongs to a valid function in the current IDB."""
    if not IN_IDA or ea is None or ea == BADADDR:
        return False
    try:
        return ida_funcs.get_func(int(ea)) is not None
    except Exception:
        return False


def get_code_callers(
    func_ea: int, max_thunk_hops: int = 3
) -> List[Tuple[int, int]]:
    """Return sorted unique `(caller_func_ea, call_insn_ea)` pairs for `func_ea`.

    Transparently follows callers through `FUNC_THUNK` wrappers up to `max_thunk_hops`.
    """
    if not IN_IDA or func_ea is None or func_ea == BADADDR:
        return []

    call_types = {
        getattr(ida_xref, "fl_CN", 17),
        getattr(ida_xref, "fl_CF", 16),
    }
    results: Set[Tuple[int, int]] = set()
    visited_targets: Set[int] = set()

    def _collect(target_ea: int, hops_left: int) -> None:
        if target_ea in visited_targets:
            return
        visited_targets.add(target_ea)

        seen_frm: Set[int] = set()
        for frm, xtype, is_code in _iter_xrefs_to(target_ea):
            if not is_code or frm == BADADDR or frm in seen_frm:
                continue
            caller_func = ida_funcs.get_func(frm)
            if caller_func is None:
                continue
            caller_start = int(caller_func.start_ea)
            if caller_start == target_ea and xtype not in call_types:
                continue
            seen_frm.add(frm)
            if (caller_func.flags & ida_funcs.FUNC_THUNK) and hops_left > 0:
                _collect(caller_start, hops_left - 1)
            elif xtype in call_types or caller_start != target_ea:
                results.add((caller_start, frm))

    _collect(int(func_ea), max(0, int(max_thunk_hops)))
    return sorted(results)


def get_data_xref_funcs(global_ea: int) -> List[Tuple[int, bool]]:
    """Return deduplicated `(func_ea, is_likely_write)` referencing `global_ea`.

    Likely writers (`dr_W` / `dr_O`) are sorted ahead of pure readers (`dr_R`).
    """
    if not IN_IDA or global_ea is None or global_ea == BADADDR:
        return []

    dr_w = getattr(ida_xref, "dr_W", 2)
    dr_o = getattr(ida_xref, "dr_O", 1)
    dr_r = getattr(ida_xref, "dr_R", 3)

    by_func: Dict[int, bool] = {}
    for frm, xtype, is_code in _iter_xrefs_to(int(global_ea)):
        if is_code or frm == BADADDR:
            continue
        if xtype not in (dr_w, dr_o, dr_r):
            continue
        func = ida_funcs.get_func(frm)
        if func is None:
            continue
        fea = int(func.start_ea)
        likely_write = xtype in (dr_w, dr_o)
        by_func[fea] = by_func.get(fea, False) or likely_write

    return sorted(by_func.items(), key=lambda item: (not item[1], item[0]))


def iter_readonly_data_segments() -> List[Tuple[int, int, str]]:
    """Return `(start_ea, end_ea, seg_name)` for non-executable read-only/RELRO segments."""
    if not IN_IDA:
        return []
    out: List[Tuple[int, int, str]] = []
    seg_xtrn = getattr(ida_segment, "SEG_XTRN", -1)
    seg_bss = getattr(ida_segment, "SEG_BSS", -1)
    try:
        qty = int(ida_segment.get_segm_qty())
    except Exception:
        qty = 0
    for i in range(qty):
        seg = ida_segment.getnseg(i)
        if seg is None:
            continue
        stype = getattr(seg, "type", 0)
        if stype in (seg_xtrn, seg_bss):
            continue
        if bool(seg.perm & ida_segment.SEGPERM_EXEC):
            continue
        start_ea = int(seg.start_ea)
        end_ea = int(seg.end_ea)
        if end_ea <= start_ea or not is_readonly_ea(start_ea):
            continue
        try:
            sname = str(ida_segment.get_segm_name(seg) or "")
        except Exception:
            sname = ""
        out.append((start_ea, end_ea, sname))
    return out


def get_table_scan_end(table_ea: int, max_entries: int = 64) -> int:
    """Return upper address bound `[table_ea, end_ea)` up to next symbol or segment end."""
    if not IN_IDA or table_ea is None or table_ea == BADADDR:
        return int(table_ea or 0)
    base = int(table_ea)
    seg = ida_segment.getseg(base)
    if seg is None:
        return base
    ptr_sz = get_ptr_size()
    hard_end = min(int(seg.end_ea), base + max(1, int(max_entries)) * ptr_sz)
    cur = base + ptr_sz
    while cur < hard_end:
        if get_name_safe(cur):
            return cur
        cur += ptr_sz
    return hard_end


def get_all_xrefs_to(
    target_ea: int,
) -> List[Tuple[int, Optional[int], int, bool]]:
    """Return `(frm_ea, containing_func_ea, xref_type, is_code)` for incoming xrefs."""
    if not IN_IDA or target_ea is None or target_ea == BADADDR:
        return []
    out: List[Tuple[int, Optional[int], int, bool]] = []
    for frm, xtype, is_code in _iter_xrefs_to(int(target_ea)):
        if frm == BADADDR:
            continue
        try:
            f = ida_funcs.get_func(frm)
            fea = int(f.start_ea) if f is not None else None
            out.append((frm, fea, xtype, is_code))
        except Exception:
            continue
    return out


def iter_internal_func_eas() -> List[int]:
    """Return sorted start EAs of all non-extern functions in the IDB."""
    if not IN_IDA:
        return []
    seg_xtrn = getattr(ida_segment, "SEG_XTRN", -1)
    eas: List[int] = []
    try:
        qty = int(ida_funcs.get_func_qty())
    except Exception:
        qty = 0
    for i in range(qty):
        f = ida_funcs.getn_func(i)
        if f is None:
            continue
        fea = int(f.start_ea)
        seg = ida_segment.getseg(fea)
        if seg is not None and getattr(seg, "type", 0) == seg_xtrn:
            continue
        eas.append(fea)
    return sorted(set(eas))
