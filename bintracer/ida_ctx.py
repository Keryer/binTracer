"""IDA decompilation context, cfunc lifetime management, and callee resolution."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from bintracer import compat
from bintracer.compat import (
    BADADDR,
    IN_IDA,
    ida_funcs,
    ida_hexrays,
    ida_segment,
)


@dataclass
class CachedFunction:
    """Holds a decompiled `cfunc_t` and its derived mappings for safe reuse."""

    func_ea: int
    func_name: str
    cfunc: Any  # Keep strong reference so cfunc.mba stays valid
    mba: Any
    lvars: List[Any]
    pseudocode_lines: List[str]
    ea_to_lines: Dict[int, List[int]] = field(default_factory=dict)
    line_to_eas: Dict[int, List[int]] = field(default_factory=dict)
    _sorted_eas: List[int] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._sorted_eas = sorted(self.ea_to_lines.keys())

    def get_pseudocode_for_ea(
        self, ea: Optional[int], max_delta: int = 0x20
    ) -> Tuple[Optional[int], str]:
        """Map an instruction EA to (1-based line_no, stripped pseudocode line)."""
        if ea is None or ea == BADADDR or not self.pseudocode_lines:
            return (None, "")
        line_idxs = self.ea_to_lines.get(ea)
        if not line_idxs and self._sorted_eas:
            # Fallback to nearest mapped EA within the same function.
            best_ea: Optional[int] = None
            best_dist = max_delta + 1
            for cand in self._sorted_eas:
                dist = abs(cand - ea)
                if dist < best_dist:
                    best_dist = dist
                    best_ea = cand
            if best_ea is not None:
                line_idxs = self.ea_to_lines.get(best_ea)
        if not line_idxs:
            return (None, "")
        line_idx = line_idxs[0]
        if 0 <= line_idx < len(self.pseudocode_lines):
            return (line_idx + 1, self.pseudocode_lines[line_idx].strip())
        return (None, "")


class DecompileCache:
    """LRU cache for Hex-Rays decompilations and callee symbol/thunk resolution."""

    def __init__(self, max_size: int = 128) -> None:
        self.max_size = max(1, int(max_size))
        self._cache: "OrderedDict[int, CachedFunction]" = OrderedDict()
        self._table_index: Any = None
        self._callback_index: Any = None

    def get_table_index(self) -> Any:
        if self._table_index is None:
            from bintracer.core.icall import FunctionTableIndex

            self._table_index = FunctionTableIndex(self)
        return self._table_index

    def get_callback_index(self) -> Any:
        if self._callback_index is None:
            from bintracer.core.icall import CallbackIndex

            self._callback_index = CallbackIndex(
                ctx=self, table_index=self.get_table_index()
            )
        return self._callback_index

    def get(self, func_ea_or_name: Union[int, str]) -> CachedFunction:
        compat.require_ida()
        func_ea = compat.resolve_func_ea(func_ea_or_name)
        if func_ea is None:
            raise ValueError(f"Could not resolve function: {func_ea_or_name!r}")

        cached = self._cache.get(func_ea)
        if cached is not None:
            self._cache.move_to_end(func_ea)
            return cached

        cfunc = ida_hexrays.decompile(func_ea)
        if cfunc is None or cfunc.mba is None:
            raise RuntimeError(f"Hex-Rays failed to decompile {hex(func_ea)}")

        func_name = compat.get_name_safe(func_ea) or f"sub_{func_ea:x}"
        pseudocode_lines = compat.get_pseudocode_lines(cfunc)
        ea_to_lines, line_to_eas = self._build_ea_line_maps(cfunc)
        lvars = list(cfunc.get_lvars())

        entry = CachedFunction(
            func_ea=int(func_ea),
            func_name=func_name,
            cfunc=cfunc,
            mba=cfunc.mba,
            lvars=lvars,
            pseudocode_lines=pseudocode_lines,
            ea_to_lines=ea_to_lines,
            line_to_eas=line_to_eas,
        )
        self._cache[func_ea] = entry
        while len(self._cache) > self.max_size:
            self._cache.popitem(last=False)
        return entry

    def clear(self) -> None:
        self._cache.clear()
        self._table_index = None
        self._callback_index = None

    @staticmethod
    def _build_ea_line_maps(
        cfunc: Any,
    ) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
        ea_to_lines: Dict[int, List[int]] = {}
        line_to_eas: Dict[int, List[int]] = {}
        try:
            eamap = cfunc.get_eamap()
            for ea, items in eamap.items():
                ea_int = int(ea)
                if ea_int == BADADDR:
                    continue
                for item in items:
                    try:
                        coords = cfunc.find_item_coords(item)
                        if isinstance(coords, tuple) and len(coords) >= 2:
                            line_idx = int(coords[1])
                        else:
                            continue
                    except Exception:
                        continue
                    if line_idx < 0:
                        continue
                    ea_list = ea_to_lines.setdefault(ea_int, [])
                    if line_idx not in ea_list:
                        ea_list.append(line_idx)
                    line_list = line_to_eas.setdefault(line_idx, [])
                    if ea_int not in line_list:
                        line_list.append(ea_int)
        except Exception:
            pass
        for v in ea_to_lines.values():
            v.sort()
        for v in line_to_eas.values():
            v.sort()
        return ea_to_lines, line_to_eas

    def resolve_callee(self, callee_ea: int) -> Tuple[int, str, bool]:
        """Unwrap thunks / PLT / IAT stubs.

        Returns `(resolved_ea, symbol_name, is_external)`.
        """
        if not IN_IDA or callee_ea == BADADDR:
            return (callee_ea, "", False)

        cur_ea = int(callee_ea)
        visited: Set[int] = set()
        for _ in range(8):
            if cur_ea in visited:
                break
            visited.add(cur_ea)
            func = ida_funcs.get_func(cur_ea)
            if func is None:
                break
            if not (func.flags & ida_funcs.FUNC_THUNK):
                break
            target = compat.calc_thunk_target(func)
            if target is None or target == cur_ea:
                break
            cur_ea = target

        name = compat.get_name_safe(cur_ea)
        if not name and cur_ea != callee_ea:
            name = compat.get_name_safe(callee_ea)

        is_external = False
        seg = ida_segment.getseg(cur_ea)
        if seg is not None:
            seg_type = getattr(seg, "type", 0)
            seg_xtrn = getattr(ida_segment, "SEG_XTRN", -1)
            if seg_type == seg_xtrn:
                is_external = True
            else:
                seg_name = ""
                try:
                    seg_name = str(ida_segment.get_segm_name(seg) or "").lower()
                except Exception:
                    pass
                if any(tok in seg_name for tok in ("extern", ".plt", ".idata", "got")):
                    is_external = True
        else:
            is_external = True

        # Check IDA library/thunk flags as well.
        final_func = ida_funcs.get_func(cur_ea)
        if final_func is not None and (final_func.flags & ida_funcs.FUNC_LIB):
            is_external = True

        return (cur_ea, name or f"sub_{cur_ea:x}", is_external)

    def try_resolve_static_icall_target(
        self, addr_ea: int
    ) -> Optional[Tuple[int, str, bool]]:
        """Resolve an indirect call through a read-only pointer slot."""
        if not IN_IDA or addr_ea == BADADDR:
            return None
        if not compat.is_readonly_ea(addr_ea):
            return None
        target = compat.read_ptr(addr_ea)
        if target is None or target == 0 or target == BADADDR:
            return None
        func = ida_funcs.get_func(target)
        if func is None:
            # Could also be an extern import slot.
            seg = ida_segment.getseg(target)
            if seg is None or getattr(seg, "type", 0) != getattr(
                ida_segment, "SEG_XTRN", -1
            ):
                return None
        return self.resolve_callee(target)

    def get_callers(self, func_ea: int) -> List[Tuple[int, int]]:
        """Return sorted unique `(caller_func_ea, call_insn_ea)` pairs."""
        return compat.get_code_callers(func_ea)

    def get_global_ref_funcs(self, global_ea: int) -> List[Tuple[int, bool]]:
        """Return `(func_ea, is_likely_write)` referencing `global_ea`."""
        return compat.get_data_xref_funcs(global_ea)

    @staticmethod
    def get_pseudocode_window(
        cf: CachedFunction,
        center_line: Optional[int],
        radius: int = 15,
        max_lines: int = 45,
    ) -> str:
        """Format a compact numbered pseudocode snippet around 1-based `center_line`."""
        lines = cf.pseudocode_lines
        if not lines:
            return ""
        total = len(lines)
        if center_line is None or center_line < 1:
            start = 0
            end = min(total, max_lines)
        else:
            idx0 = min(total - 1, max(0, center_line - 1))
            start = max(0, idx0 - radius)
            end = min(total, idx0 + radius + 1)
            if end - start > max_lines:
                end = start + max_lines
        return "\n".join(
            f"{i + 1:4d}: {lines[i]}" for i in range(start, end)
        )

    def get_func_summary_pseudocode(
        self, func_ea: int, max_lines: int = 60
    ) -> str:
        """Safely decompile `func_ea` and return numbered pseudocode lines."""
        if not IN_IDA or func_ea is None or func_ea == BADADDR:
            return ""
        try:
            cf = self.get(func_ea)
        except Exception:
            return ""
        return self.get_pseudocode_window(
            cf, center_line=1, radius=max_lines, max_lines=max_lines
        )
