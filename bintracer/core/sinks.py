"""Dangerous call-site (sink) scanner and rule registry for static auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from bintracer import compat
from bintracer.anchor import describe_callee_mop, find_calls_in_insn
from bintracer.compat import BADADDR, IN_IDA, ida_funcs, ida_hexrays, ida_name
from bintracer.core.alias import AliasIndex
from bintracer.core.intra_backward import IntraBackwardTracer
from bintracer.core.summaries import normalize_symbol_name
from bintracer.ida_ctx import DecompileCache


class SinkCategory(str, Enum):
    """Vulnerability category for dangerous sink functions."""

    BUFFER_OVERFLOW = "buffer_overflow"
    FORMAT_STRING = "format_string"
    COMMAND_INJECTION = "command_injection"
    MEMORY_SIZE = "memory_size"
    PATH_TRAVERSAL = "path_traversal"
    CUSTOM = "custom"


@dataclass
class SinkRule:
    """Rule describing a dangerous sink function and which arguments to trace."""

    name: str
    category: SinkCategory
    tainted_args: List[int] = field(default_factory=lambda: [0])
    aliases: List[str] = field(default_factory=list)
    severity: str = "high"
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category.value,
            "tainted_args": list(self.tainted_args),
            "aliases": list(self.aliases),
            "severity": self.severity,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SinkRule":
        return cls(
            name=str(data["name"]),
            category=SinkCategory(str(data.get("category", SinkCategory.CUSTOM.value))),
            tainted_args=[int(x) for x in data.get("tainted_args", [0])],
            aliases=[str(a) for a in data.get("aliases", [])],
            severity=str(data.get("severity", "high")),
            description=str(data.get("description", "")),
        )


@dataclass
class SinkFinding:
    """Concrete dangerous call site with pre-built `call_arg` trace queries."""

    sink_name: str
    canonical_name: str
    category: SinkCategory
    severity: str
    caller_func_ea: int
    caller_func_name: str
    call_ea: int
    callee_ea: Optional[int]
    tainted_args: List[int]
    suggested_queries: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sink_name": self.sink_name,
            "canonical_name": self.canonical_name,
            "category": self.category.value,
            "severity": self.severity,
            "caller_func_ea": hex(int(self.caller_func_ea)),
            "caller_func_name": self.caller_func_name,
            "call_ea": hex(int(self.call_ea)),
            "callee_ea": (
                hex(int(self.callee_ea)) if self.callee_ea is not None else None
            ),
            "tainted_args": list(self.tainted_args),
            "suggested_queries": list(self.suggested_queries),
        }


class SinkRegistry:
    """Registry mapping normalized symbol names to `SinkRule`s."""

    def __init__(self, load_defaults: bool = True) -> None:
        self._by_name: Dict[str, SinkRule] = {}
        if load_defaults:
            self._register_defaults()

    def register(self, rule: SinkRule) -> None:
        key = normalize_symbol_name(rule.name)
        if key:
            self._by_name[key] = rule
        for alias in rule.aliases:
            akey = normalize_symbol_name(alias)
            if akey:
                self._by_name[akey] = rule

    def lookup(self, raw_name: str) -> Optional[SinkRule]:
        if not raw_name:
            return None
        direct = self._by_name.get(raw_name)
        if direct is not None:
            return direct
        return self._by_name.get(normalize_symbol_name(raw_name))

    def all_rules(self) -> List[SinkRule]:
        seen: Set[str] = set()
        out: List[SinkRule] = []
        for rule in self._by_name.values():
            if rule.name not in seen:
                seen.add(rule.name)
                out.append(rule)
        return out

    def _register_defaults(self) -> None:
        defaults: List[SinkRule] = [
            # Command Injection
            SinkRule("system", SinkCategory.COMMAND_INJECTION, [0], severity="critical"),
            SinkRule("popen", SinkCategory.COMMAND_INJECTION, [0], severity="critical"),
            SinkRule("execve", SinkCategory.COMMAND_INJECTION, [0, 1], severity="critical"),
            SinkRule("execl", SinkCategory.COMMAND_INJECTION, [0, 1], severity="critical"),
            SinkRule("execlp", SinkCategory.COMMAND_INJECTION, [0, 1], severity="critical"),
            SinkRule("execv", SinkCategory.COMMAND_INJECTION, [0, 1], severity="critical"),
            SinkRule("execvp", SinkCategory.COMMAND_INJECTION, [0, 1], severity="critical"),
            SinkRule("WinExec", SinkCategory.COMMAND_INJECTION, [0], severity="critical"),
            SinkRule(
                "ShellExecuteA",
                SinkCategory.COMMAND_INJECTION,
                [2, 3],
                aliases=["ShellExecuteW"],
                severity="critical",
            ),
            SinkRule(
                "CreateProcessA",
                SinkCategory.COMMAND_INJECTION,
                [0, 1],
                aliases=["CreateProcessW"],
                severity="critical",
            ),
            # Buffer Overflow / Memory Copy
            SinkRule("strcpy", SinkCategory.BUFFER_OVERFLOW, [1], aliases=["wcscpy", "lstrcpyA", "lstrcpyW"], severity="high"),
            SinkRule("strcat", SinkCategory.BUFFER_OVERFLOW, [1], aliases=["wcscat", "lstrcatA", "lstrcatW"], severity="high"),
            SinkRule("gets", SinkCategory.BUFFER_OVERFLOW, [0], severity="critical"),
            SinkRule("sprintf", SinkCategory.BUFFER_OVERFLOW, [1, 2, 3], severity="high"),
            SinkRule("vsprintf", SinkCategory.BUFFER_OVERFLOW, [1, 2], severity="high"),
            SinkRule("scanf", SinkCategory.BUFFER_OVERFLOW, [0], severity="high"),
            SinkRule("sscanf", SinkCategory.BUFFER_OVERFLOW, [0], severity="medium"),
            SinkRule("memcpy", SinkCategory.BUFFER_OVERFLOW, [1, 2], aliases=["CopyMemory"], severity="high"),
            SinkRule("memmove", SinkCategory.BUFFER_OVERFLOW, [1, 2], aliases=["MoveMemory"], severity="high"),
            SinkRule("strncpy", SinkCategory.BUFFER_OVERFLOW, [1, 2], aliases=["wcsncpy"], severity="medium"),
            SinkRule("strncat", SinkCategory.BUFFER_OVERFLOW, [1, 2], aliases=["wcsncat"], severity="medium"),
            SinkRule("snprintf", SinkCategory.BUFFER_OVERFLOW, [1, 2, 3], severity="medium"),
            SinkRule("vsnprintf", SinkCategory.BUFFER_OVERFLOW, [1, 2], severity="medium"),
            # Format String
            SinkRule("printf", SinkCategory.FORMAT_STRING, [0], severity="high"),
            SinkRule("fprintf", SinkCategory.FORMAT_STRING, [1], severity="high"),
            SinkRule("dprintf", SinkCategory.FORMAT_STRING, [1], severity="high"),
            SinkRule("vprintf", SinkCategory.FORMAT_STRING, [0], severity="high"),
            SinkRule("vfprintf", SinkCategory.FORMAT_STRING, [1], severity="high"),
            SinkRule("syslog", SinkCategory.FORMAT_STRING, [1], severity="high"),
            # Memory / Integer Size
            SinkRule("malloc", SinkCategory.MEMORY_SIZE, [0], severity="medium"),
            SinkRule("calloc", SinkCategory.MEMORY_SIZE, [0, 1], severity="medium"),
            SinkRule("realloc", SinkCategory.MEMORY_SIZE, [1], severity="medium"),
            # Path Traversal / File Operations
            SinkRule("open", SinkCategory.PATH_TRAVERSAL, [0], aliases=["open64"], severity="medium"),
            SinkRule("fopen", SinkCategory.PATH_TRAVERSAL, [0], severity="medium"),
            SinkRule("unlink", SinkCategory.PATH_TRAVERSAL, [0], severity="medium"),
            SinkRule("remove", SinkCategory.PATH_TRAVERSAL, [0], severity="medium"),
            SinkRule("chmod", SinkCategory.PATH_TRAVERSAL, [0], severity="medium"),
            SinkRule(
                "CreateFileA",
                SinkCategory.PATH_TRAVERSAL,
                [0],
                aliases=["CreateFileW"],
                severity="medium",
            ),
        ]
        for rule in defaults:
            self.register(rule)


def _build_suggested_queries(
    caller_func_ea: int, call_ea: int, tainted_args: List[int]
) -> List[Dict[str, Any]]:
    return [
        {
            "kind": "call_arg",
            "func_ea": hex(int(caller_func_ea)),
            "call_ea": hex(int(call_ea)),
            "arg_idx": int(arg_idx),
        }
        for arg_idx in tainted_args
    ]


def find_sinks(
    ctx: DecompileCache,
    registry: Optional[SinkRegistry] = None,
    categories: Optional[List[Union[SinkCategory, str]]] = None,
    func_filter: Optional[Union[int, str]] = None,
    max_findings: int = 200,
) -> List[SinkFinding]:
    """Scan a specific function or the whole IDB for dangerous sink call sites."""
    compat.require_ida()
    reg = registry or SinkRegistry()
    cat_filter: Optional[Set[SinkCategory]] = None
    if categories:
        cat_filter = {
            c if isinstance(c, SinkCategory) else SinkCategory(str(c))
            for c in categories
        }

    findings: List[SinkFinding] = []
    seen_sites: Set[Tuple[int, int, str]] = set()

    if func_filter is not None:
        cf = ctx.get(func_filter)
        alias = AliasIndex(cf)
        tracer = IntraBackwardTracer(ctx=ctx)
        for i in range(int(cf.mba.qty)):
            blk = cf.mba.get_mblock(i)
            if blk is None:
                continue
            bserial = int(blk.serial)
            cur = blk.head
            while cur is not None:
                for cinsn in find_calls_in_insn(cur):
                    resolved_targets: List[Tuple[Optional[int], str]] = []
                    if IN_IDA and cinsn.opcode == ida_hexrays.m_icall:
                        rea, rname, _ext, unres, _sum, _rk, cands = (
                            tracer._resolve_call_semantics(
                                cinsn, bserial, alias, cf=cf, blk=blk, top_insn=cur
                            )
                        )
                        if not unres:
                            resolved_targets.append((rea, rname))
                        else:
                            for cand in cands:
                                cea_s = cand.get("ea")
                                cname_s = str(cand.get("name") or "")
                                if cname_s:
                                    resolved_targets.append(
                                        (
                                            int(cea_s, 16)
                                            if isinstance(cea_s, str) and cea_s.startswith("0x")
                                            else None,
                                            cname_s,
                                        )
                                    )
                    else:
                        rea, rname, _is_ext = describe_callee_mop(cinsn, ctx)
                        resolved_targets.append((rea, rname))

                    cea = int(cinsn.ea) if cinsn.ea != BADADDR else int(cur.ea)
                    if cea == BADADDR:
                        cea = cf.func_ea
                    for rea_item, rname_item in resolved_targets:
                        rule = reg.lookup(rname_item)
                        if rule is None:
                            continue
                        if cat_filter is not None and rule.category not in cat_filter:
                            continue
                        key = (cf.func_ea, cea, rule.name)
                        if key in seen_sites:
                            continue
                        seen_sites.add(key)
                        findings.append(
                            SinkFinding(
                                sink_name=rname_item,
                                canonical_name=rule.name,
                                category=rule.category,
                                severity=rule.severity,
                                caller_func_ea=cf.func_ea,
                                caller_func_name=cf.func_name,
                                call_ea=cea,
                                callee_ea=rea_item,
                                tainted_args=list(rule.tainted_args),
                                suggested_queries=_build_suggested_queries(
                                    cf.func_ea, cea, rule.tainted_args
                                ),
                            )
                        )
                        if len(findings) >= max_findings:
                            return findings
                cur = cur.next
        return findings

    # Whole-IDB fast scan without decompiling unrelated functions.
    candidate_eas: Dict[int, str] = {}
    try:
        qty = int(ida_funcs.get_func_qty())
        for idx in range(qty):
            fn = ida_funcs.getn_func(idx)
            if fn is None:
                continue
            fea = int(fn.start_ea)
            fname = compat.get_name_safe(fea)
            if fname:
                candidate_eas[fea] = fname
    except Exception:
        pass

    try:
        nlist_sz = int(ida_name.get_nlist_size())
        for idx in range(nlist_sz):
            nea = int(ida_name.get_nlist_ea(idx))
            nname = str(ida_name.get_nlist_name(idx) or "")
            if nea != BADADDR and nname and nea not in candidate_eas:
                candidate_eas[nea] = nname
    except Exception:
        pass

    for target_ea, raw_name in sorted(candidate_eas.items()):
        rule = reg.lookup(raw_name)
        if rule is None:
            continue
        if cat_filter is not None and rule.category not in cat_filter:
            continue
        callers = list(compat.get_code_callers(target_ea))
        cb_index = ctx.get_callback_index() if ctx is not None else None
        if cb_index is not None:
            for site in cb_index.find_indirect_callers(target_ea):
                callers.append((site.caller_func_ea, site.call_ea))
        for caller_ea, call_ea in callers:
            key = (caller_ea, call_ea, rule.name)
            if key in seen_sites:
                continue
            seen_sites.add(key)
            caller_name = compat.get_name_safe(caller_ea) or f"sub_{caller_ea:x}"
            findings.append(
                SinkFinding(
                    sink_name=raw_name,
                    canonical_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    caller_func_ea=caller_ea,
                    caller_func_name=caller_name,
                    call_ea=call_ea,
                    callee_ea=target_ea,
                    tainted_args=list(rule.tainted_args),
                    suggested_queries=_build_suggested_queries(
                        caller_ea, call_ea, rule.tainted_args
                    ),
                )
            )
            if len(findings) >= max_findings:
                return findings

    return findings
