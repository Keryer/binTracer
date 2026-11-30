"""Function data-flow summaries and symbol normalization for x86/x64 binaries."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional


_PREFIX_RE = re.compile(r"^(?:cs:|__imp_|__isoc99_|__isoc23_|__GI_|j_|\.|_+)+")
_STDCALL_RE = re.compile(r"@\d+$")
_SECTION_SUFFIX_RE = re.compile(r"\.(?:plt|got)(?:\.sec)?$")


def normalize_symbol_name(name: str) -> str:
    """Normalize IDA/linker decorations to a canonical function name."""
    if not name:
        return ""
    cur = name.strip()
    # Strip trailing .plt / .got suffixes first, then stdcall @N, then prefixes.
    cur = _SECTION_SUFFIX_RE.sub("", cur)
    cur = _STDCALL_RE.sub("", cur)
    prev = None
    while prev != cur:
        prev = cur
        cur = _PREFIX_RE.sub("", cur)
    # Handle glibc fortified symbols such as __memcpy_chk -> memcpy
    if cur.endswith("_chk") and len(cur) > 4:
        base = cur[:-4]
        if base:
            cur = base
    return cur


@dataclass
class OutParamRule:
    """Describes how a function call writes through pointer argument `dst_arg`."""

    dst_arg: int
    src_args: List[int] = field(default_factory=list)
    size_arg: Optional[int] = None
    is_source: bool = False
    const_value: Optional[int] = None
    src_is_deref: bool = True
    note: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OutParamRule":
        return cls(
            dst_arg=int(data["dst_arg"]),
            src_args=[int(x) for x in data.get("src_args", [])],
            size_arg=(
                int(data["size_arg"]) if data.get("size_arg") is not None else None
            ),
            is_source=bool(data.get("is_source", False)),
            const_value=data.get("const_value"),
            src_is_deref=bool(data.get("src_is_deref", True)),
            note=str(data.get("note", "")),
        )


@dataclass
class FunctionSummary:
    """Static data-flow semantics for a library or user-registered function."""

    name: str
    aliases: List[str] = field(default_factory=list)
    ret_deps: List[int] = field(default_factory=list)
    ret_is_source: bool = False
    ret_const: Optional[int] = None
    out_params: List[OutParamRule] = field(default_factory=list)
    is_pure_sanitizer: bool = False
    note: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FunctionSummary":
        return cls(
            name=str(data["name"]),
            aliases=[str(a) for a in data.get("aliases", [])],
            ret_deps=[int(x) for x in data.get("ret_deps", [])],
            ret_is_source=bool(data.get("ret_is_source", False)),
            ret_const=data.get("ret_const"),
            out_params=[
                OutParamRule.from_dict(r) for r in data.get("out_params", [])
            ],
            is_pure_sanitizer=bool(data.get("is_pure_sanitizer", False)),
            note=str(data.get("note", "")),
        )


class SummaryRegistry:
    """Registry mapping canonical function names to `FunctionSummary` rules."""

    def __init__(self, load_defaults: bool = True) -> None:
        self._by_name: Dict[str, FunctionSummary] = {}
        if load_defaults:
            self._register_defaults()

    def register(self, summary: FunctionSummary) -> None:
        key = normalize_symbol_name(summary.name)
        if key:
            self._by_name[key] = summary
        for alias in summary.aliases:
            akey = normalize_symbol_name(alias)
            if akey:
                self._by_name[akey] = summary

    def lookup(self, raw_name: str) -> Optional[FunctionSummary]:
        if not raw_name:
            return None
        direct = self._by_name.get(raw_name)
        if direct is not None:
            return direct
        norm = normalize_symbol_name(raw_name)
        return self._by_name.get(norm)

    def load_from_json(self, path: str) -> int:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = raw.get("summaries", raw) if isinstance(raw, dict) else raw
        count = 0
        for item in entries:
            self.register(FunctionSummary.from_dict(item))
            count += 1
        return count

    def _register_defaults(self) -> None:
        defaults: List[FunctionSummary] = [
            # --- External Taint Sources ---
            FunctionSummary(
                name="recv",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="socket recv buffer")
                ],
                ret_is_source=True,
                note="POSIX/Winsock recv",
            ),
            FunctionSummary(
                name="recvfrom",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="socket recvfrom buffer"),
                    OutParamRule(dst_arg=4, is_source=True, note="peer sockaddr"),
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="recvmsg",
                out_params=[
                    OutParamRule(dst_arg=1, is_source=True, note="msghdr buffers")
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="read",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="fd read buffer")
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="pread",
                aliases=["pread64"],
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="fd pread buffer")
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="fread",
                out_params=[
                    OutParamRule(dst_arg=0, size_arg=2, is_source=True, note="FILE* read buffer")
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="fgets",
                ret_deps=[0],
                out_params=[
                    OutParamRule(dst_arg=0, size_arg=1, is_source=True, note="FILE* line input")
                ],
            ),
            FunctionSummary(
                name="gets",
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, is_source=True, note="stdin line input")],
            ),
            FunctionSummary(
                name="getline",
                out_params=[
                    OutParamRule(dst_arg=0, is_source=True, note="allocated line buffer"),
                    OutParamRule(dst_arg=1, is_source=True, note="allocated capacity"),
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="getdelim",
                out_params=[
                    OutParamRule(dst_arg=0, is_source=True, note="allocated delimited buffer"),
                    OutParamRule(dst_arg=1, is_source=True, note="allocated capacity"),
                ],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="scanf",
                out_params=[OutParamRule(dst_arg=i, is_source=True) for i in range(1, 8)],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="fscanf",
                out_params=[OutParamRule(dst_arg=i, is_source=True) for i in range(2, 8)],
                ret_is_source=True,
            ),
            FunctionSummary(
                name="getenv",
                aliases=["secure_getenv"],
                ret_is_source=True,
                note="environment variable value",
            ),
            FunctionSummary(
                name="ReadFile",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="Win32 ReadFile buffer"),
                    OutParamRule(dst_arg=3, is_source=True, note="bytes read"),
                ],
            ),
            FunctionSummary(
                name="InternetReadFile",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="WinINet buffer"),
                    OutParamRule(dst_arg=3, is_source=True, note="bytes read"),
                ],
            ),
            FunctionSummary(
                name="WinHttpReadData",
                out_params=[
                    OutParamRule(dst_arg=1, size_arg=2, is_source=True, note="WinHTTP buffer"),
                    OutParamRule(dst_arg=3, is_source=True, note="bytes read"),
                ],
            ),
            # --- Memory / String Propagators ---
            FunctionSummary(
                name="memcpy",
                aliases=["CopyMemory"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="memmove",
                aliases=["MoveMemory"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="bcopy",
                out_params=[OutParamRule(dst_arg=1, src_args=[0], size_arg=2)],
            ),
            FunctionSummary(
                name="strcpy",
                aliases=["lstrcpyA", "lstrcpyW", "wcscpy"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1])],
            ),
            FunctionSummary(
                name="strncpy",
                aliases=["lstrcpynA", "lstrcpynW", "wcsncpy"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="stpcpy",
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1])],
            ),
            FunctionSummary(
                name="stpncpy",
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="strcat",
                aliases=["lstrcatA", "lstrcatW", "wcscat"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1])],
            ),
            FunctionSummary(
                name="strncat",
                aliases=["wcsncat"],
                ret_deps=[0],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="strlcpy",
                ret_deps=[1],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="strlcat",
                ret_deps=[1],
                out_params=[OutParamRule(dst_arg=0, src_args=[1], size_arg=2)],
            ),
            FunctionSummary(
                name="memcpy_s",
                out_params=[OutParamRule(dst_arg=0, src_args=[2], size_arg=3)],
            ),
            FunctionSummary(
                name="strcpy_s",
                out_params=[OutParamRule(dst_arg=0, src_args=[2])],
            ),
            FunctionSummary(
                name="strncpy_s",
                out_params=[OutParamRule(dst_arg=0, src_args=[2], size_arg=3)],
            ),
            FunctionSummary(
                name="strdup",
                aliases=["wcsdup"],
                ret_deps=[0],
            ),
            FunctionSummary(
                name="strndup",
                ret_deps=[0],
            ),
            FunctionSummary(
                name="sprintf",
                out_params=[OutParamRule(dst_arg=0, src_args=[1, 2, 3, 4, 5])],
            ),
            FunctionSummary(
                name="snprintf",
                out_params=[
                    OutParamRule(dst_arg=0, src_args=[2, 3, 4, 5, 6], size_arg=1)
                ],
            ),
            FunctionSummary(
                name="vsprintf",
                out_params=[OutParamRule(dst_arg=0, src_args=[1, 2])],
            ),
            FunctionSummary(
                name="vsnprintf",
                out_params=[OutParamRule(dst_arg=0, src_args=[2, 3], size_arg=1)],
            ),
            FunctionSummary(
                name="sscanf",
                out_params=[
                    OutParamRule(dst_arg=i, src_args=[0]) for i in range(2, 8)
                ],
            ),
            # --- Conversions / String Inspection ---
            FunctionSummary(name="atoi", ret_deps=[0]),
            FunctionSummary(name="atol", ret_deps=[0]),
            FunctionSummary(name="atoll", ret_deps=[0]),
            FunctionSummary(name="strtol", ret_deps=[0]),
            FunctionSummary(name="strtoul", ret_deps=[0]),
            FunctionSummary(name="strtoll", ret_deps=[0]),
            FunctionSummary(name="strtoull", ret_deps=[0]),
            FunctionSummary(name="htons", ret_deps=[0]),
            FunctionSummary(name="htonl", ret_deps=[0]),
            FunctionSummary(name="ntohs", ret_deps=[0]),
            FunctionSummary(name="ntohl", ret_deps=[0]),
            FunctionSummary(name="tolower", ret_deps=[0]),
            FunctionSummary(name="toupper", ret_deps=[0]),
            FunctionSummary(name="strchr", ret_deps=[0]),
            FunctionSummary(name="strrchr", ret_deps=[0]),
            FunctionSummary(name="strstr", ret_deps=[0]),
            FunctionSummary(name="strtok", ret_deps=[0]),
            FunctionSummary(name="strtok_r", ret_deps=[0]),
            FunctionSummary(name="memchr", ret_deps=[0]),
            FunctionSummary(name="strlen", aliases=["wcslen"], ret_deps=[0]),
            FunctionSummary(name="strnlen", aliases=["wcsnlen"], ret_deps=[0]),
            # --- Constant / Zeroing Writers ---
            FunctionSummary(
                name="memset",
                ret_deps=[0],
                out_params=[
                    OutParamRule(
                        dst_arg=0,
                        src_args=[1],
                        size_arg=2,
                        src_is_deref=False,
                        note="fills dst with byte arg1",
                    )
                ],
            ),
            FunctionSummary(
                name="bzero",
                out_params=[
                    OutParamRule(
                        dst_arg=0,
                        size_arg=1,
                        const_value=0,
                        note="zeroes buffer",
                    )
                ],
            ),
            FunctionSummary(
                name="calloc",
                ret_const=0,
                note="zero-initialized allocation",
            ),
        ]
        for s in defaults:
            self.register(s)
