"""Pluggable neuro-symbolic Agent Oracle interface and safety guardrails."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
import urllib.error
import urllib.request

from bintracer.core.summaries import FunctionSummary


class ObstacleKind(str, Enum):
    """Static analysis obstacle types that can be delegated to an Agent Oracle."""

    INDIRECT_CALL = "indirect_call"
    OPAQUE_CALL = "opaque_call"
    COMPLEX_ALIAS = "complex_alias"


@dataclass
class ObstacleContext:
    """Minimal, structured context packaged for an Agent Oracle query."""

    kind: ObstacleKind
    func_ea: int
    func_name: str
    insn_ea: Optional[int]
    pseudocode_snippet: str
    micro_op: str
    target_expr: str
    callee_name: str = ""
    callee_ea: Optional[int] = None
    callee_pseudocode: str = ""
    hints: Dict[str, Any] = field(default_factory=dict)

    def cache_key(self) -> Tuple[str, int, Optional[int], str]:
        sig = self.callee_name or self.target_expr or self.micro_op
        return (self.kind.value, int(self.func_ea), self.insn_ea, sig)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind.value,
            "func_ea": hex(int(self.func_ea)),
            "func_name": self.func_name,
            "insn_ea": hex(int(self.insn_ea)) if self.insn_ea is not None else None,
            "pseudocode_snippet": self.pseudocode_snippet,
            "micro_op": self.micro_op,
            "target_expr": self.target_expr,
            "callee_name": self.callee_name,
            "callee_ea": (
                hex(int(self.callee_ea)) if self.callee_ea is not None else None
            ),
            "callee_pseudocode": self.callee_pseudocode,
            "hints": dict(self.hints),
        }


@dataclass
class IndirectCallResolution:
    """Candidate concrete targets returned by an Oracle for an indirect call."""

    target_eas: List[int] = field(default_factory=list)
    target_names: List[str] = field(default_factory=list)
    confidence: float = 0.0
    reasoning: str = ""


@dataclass
class SummaryResolution:
    """Function data-flow summary inferred by an Oracle for an opaque callee."""

    summary: FunctionSummary
    confidence: float = 0.0
    reasoning: str = ""


class OracleResolver:
    """Abstract base interface for Agent Oracle backends."""

    def resolve_indirect_call(
        self, ctx: ObstacleContext
    ) -> Optional[IndirectCallResolution]:
        return None

    def infer_function_summary(
        self, ctx: ObstacleContext
    ) -> Optional[SummaryResolution]:
        return None


class NullOracle(OracleResolver):
    """Pure-static no-op Oracle (zero external calls)."""

    pass


class CallbackOracle(OracleResolver):
    """In-process Python callback Oracle for custom Agents or tests."""

    def __init__(
        self,
        on_indirect_call: Optional[
            Callable[[ObstacleContext], Optional[IndirectCallResolution]]
        ] = None,
        on_opaque_call: Optional[
            Callable[[ObstacleContext], Optional[SummaryResolution]]
        ] = None,
    ) -> None:
        self._on_icall = on_indirect_call
        self._on_opaque = on_opaque_call

    def resolve_indirect_call(
        self, ctx: ObstacleContext
    ) -> Optional[IndirectCallResolution]:
        if self._on_icall is None:
            return None
        return self._on_icall(ctx)

    def infer_function_summary(
        self, ctx: ObstacleContext
    ) -> Optional[SummaryResolution]:
        if self._on_opaque is None:
            return None
        return self._on_opaque(ctx)


def _parse_ea_or_int(val: Any) -> Optional[int]:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.lower().startswith("0x"):
            try:
                return int(s, 16)
            except ValueError:
                return None
        if s.isdigit():
            return int(s, 10)
    return None


def _parse_oracle_payload(
    kind: ObstacleKind, ctx: ObstacleContext, data: Dict[str, Any]
) -> Optional[Union[IndirectCallResolution, SummaryResolution]]:
    if not isinstance(data, dict):
        return None
    confidence = float(data.get("confidence", 0.0) or 0.0)
    reasoning = str(data.get("reasoning", "") or "")

    if kind == ObstacleKind.INDIRECT_CALL:
        raw_targets = data.get("targets")
        if raw_targets is None:
            raw_targets = data.get("target_eas", [])
        if not isinstance(raw_targets, list):
            return None
        eas: List[int] = []
        names: List[str] = []
        for item in raw_targets:
            if isinstance(item, dict):
                ea_val = _parse_ea_or_int(item.get("ea"))
                if ea_val is not None:
                    eas.append(ea_val)
                if item.get("name"):
                    names.append(str(item["name"]))
            else:
                ea_val = _parse_ea_or_int(item)
                if ea_val is not None:
                    eas.append(ea_val)
                elif isinstance(item, str) and item.strip():
                    names.append(item.strip())
        for nm in data.get("target_names", []) or []:
            if isinstance(nm, str) and nm.strip():
                names.append(nm.strip())
        return IndirectCallResolution(
            target_eas=eas,
            target_names=names,
            confidence=confidence,
            reasoning=reasoning,
        )

    if kind == ObstacleKind.OPAQUE_CALL:
        sdict = data.get("summary")
        if not isinstance(sdict, dict):
            return None
        if "name" not in sdict or not sdict["name"]:
            sdict = dict(sdict)
            sdict["name"] = ctx.callee_name or "unknown"
        return SummaryResolution(
            summary=FunctionSummary.from_dict(sdict),
            confidence=confidence,
            reasoning=reasoning,
        )

    return None


class SubprocessOracle(OracleResolver):
    """Invokes an external Agent CLI script via stdin/stdout JSON."""

    def __init__(self, cmd: List[str], timeout: float = 30.0) -> None:
        self.cmd = list(cmd)
        self.timeout = float(timeout)

    def _invoke(self, ctx: ObstacleContext) -> Optional[Dict[str, Any]]:
        if not self.cmd:
            return None
        req = json.dumps({"obstacle": ctx.to_dict()}, ensure_ascii=False)
        proc = subprocess.run(
            self.cmd,
            input=req,
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return json.loads(proc.stdout.strip())

    def resolve_indirect_call(
        self, ctx: ObstacleContext
    ) -> Optional[IndirectCallResolution]:
        data = self._invoke(ctx)
        if data is None:
            return None
        res = _parse_oracle_payload(ObstacleKind.INDIRECT_CALL, ctx, data)
        return res if isinstance(res, IndirectCallResolution) else None

    def infer_function_summary(
        self, ctx: ObstacleContext
    ) -> Optional[SummaryResolution]:
        data = self._invoke(ctx)
        if data is None:
            return None
        res = _parse_oracle_payload(ObstacleKind.OPAQUE_CALL, ctx, data)
        return res if isinstance(res, SummaryResolution) else None


_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    m = _JSON_BLOCK_RE.search(stripped)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(stripped[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


class OpenAICompatOracle(OracleResolver):
    """Stdlib-only OpenAI-compatible chat/completions Oracle client."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = float(timeout)

    def _chat_json(self, ctx: ObstacleContext) -> Optional[Dict[str, Any]]:
        if ctx.kind == ObstacleKind.INDIRECT_CALL:
            schema_hint = (
                'Return strict JSON: {"targets": ["func_name_or_0xEA", ...], '
                '"confidence": 0.0-1.0, "reasoning": "..."}'
            )
        else:
            schema_hint = (
                'Return strict JSON: {"summary": {"name": "...", '
                '"ret_deps": [0], "ret_is_source": false, '
                '"out_params": [{"dst_arg": 0, "src_args": [1], "is_source": false}]}, '
                '"confidence": 0.0-1.0, "reasoning": "..."}'
            )

        body = {
            "model": self.model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a binary static analysis oracle assisting Hex-Rays "
                        "data-flow tracing. Only output verified facts from the provided "
                        "pseudocode. " + schema_hint
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(ctx.to_dict(), ensure_ascii=False),
                },
            ],
        }
        req = urllib.request.Request(
            url=f"{self.base_url}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = (
            raw.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
        )
        return _extract_json_object(str(content))

    def resolve_indirect_call(
        self, ctx: ObstacleContext
    ) -> Optional[IndirectCallResolution]:
        data = self._chat_json(ctx)
        if data is None:
            return None
        res = _parse_oracle_payload(ObstacleKind.INDIRECT_CALL, ctx, data)
        return res if isinstance(res, IndirectCallResolution) else None

    def infer_function_summary(
        self, ctx: ObstacleContext
    ) -> Optional[SummaryResolution]:
        data = self._chat_json(ctx)
        if data is None:
            return None
        res = _parse_oracle_payload(ObstacleKind.OPAQUE_CALL, ctx, data)
        return res if isinstance(res, SummaryResolution) else None


class GuardedOracle(OracleResolver):
    """Enforces memoization, call budget, confidence threshold, and IDB validation."""

    def __init__(
        self,
        inner: OracleResolver,
        max_calls: int = 5,
        min_confidence: float = 0.5,
        func_validator: Optional[Callable[[Union[int, str]], Optional[int]]] = None,
    ) -> None:
        self.inner = inner
        self.max_calls = max(0, int(max_calls))
        self.min_confidence = float(min_confidence)
        self.func_validator = func_validator

        self._cache: Dict[
            Tuple[str, int, Optional[int], str],
            Optional[Union[IndirectCallResolution, SummaryResolution]],
        ] = {}
        self.calls_made: int = 0
        self.cache_hits: int = 0
        self.rejected: int = 0
        self.budget_exhausted: int = 0
        self.warnings: List[str] = []

    def stats(self) -> Dict[str, Any]:
        return {
            "calls_made": self.calls_made,
            "max_calls": self.max_calls,
            "cache_hits": self.cache_hits,
            "rejected": self.rejected,
            "budget_exhausted": self.budget_exhausted,
        }

    def resolve_indirect_call(
        self, ctx: ObstacleContext
    ) -> Optional[IndirectCallResolution]:
        key = ctx.cache_key()
        if key in self._cache:
            self.cache_hits += 1
            cached = self._cache[key]
            return cached if isinstance(cached, IndirectCallResolution) else None

        if isinstance(self.inner, NullOracle):
            self._cache[key] = None
            return None

        if self.calls_made >= self.max_calls:
            self.budget_exhausted += 1
            self.warnings.append(
                f"Oracle budget exhausted ({self.max_calls}) at {ctx.func_name}:{ctx.insn_ea}"
            )
            return None

        self.calls_made += 1
        try:
            raw = self.inner.resolve_indirect_call(ctx)
        except Exception as exc:
            self.rejected += 1
            self.warnings.append(f"Oracle indirect_call error: {exc}")
            self._cache[key] = None
            return None

        if raw is None:
            self._cache[key] = None
            return None

        if raw.confidence < self.min_confidence:
            self.rejected += 1
            self.warnings.append(
                f"Rejected oracle indirect_call result (confidence={raw.confidence:.2f} < {self.min_confidence:.2f})"
            )
            self._cache[key] = None
            return None

        validated_eas: List[int] = []
        validated_names: List[str] = []
        if self.func_validator is not None:
            candidates: List[Union[int, str]] = list(raw.target_eas) + list(
                raw.target_names
            )
            seen_eas = set()
            for cand in candidates:
                resolved = self.func_validator(cand)
                if resolved is None:
                    self.warnings.append(
                        f"Rejected hallucinated oracle target {cand!r} at {ctx.func_name}"
                    )
                    continue
                if resolved not in seen_eas:
                    seen_eas.add(resolved)
                    validated_eas.append(resolved)
                    validated_names.append(
                        cand if isinstance(cand, str) else f"sub_{resolved:x}"
                    )
            if not validated_eas:
                self.rejected += 1
                self._cache[key] = None
                return None
        else:
            validated_eas = list(raw.target_eas)
            validated_names = list(raw.target_names)
            if not validated_eas and not validated_names:
                self.rejected += 1
                self._cache[key] = None
                return None

        clean = IndirectCallResolution(
            target_eas=validated_eas,
            target_names=validated_names,
            confidence=raw.confidence,
            reasoning=raw.reasoning,
        )
        self._cache[key] = clean
        return clean

    def infer_function_summary(
        self, ctx: ObstacleContext
    ) -> Optional[SummaryResolution]:
        key = ctx.cache_key()
        if key in self._cache:
            self.cache_hits += 1
            cached = self._cache[key]
            return cached if isinstance(cached, SummaryResolution) else None

        if isinstance(self.inner, NullOracle):
            self._cache[key] = None
            return None

        if self.calls_made >= self.max_calls:
            self.budget_exhausted += 1
            self.warnings.append(
                f"Oracle budget exhausted ({self.max_calls}) for {ctx.callee_name}"
            )
            return None

        self.calls_made += 1
        try:
            raw = self.inner.infer_function_summary(ctx)
        except Exception as exc:
            self.rejected += 1
            self.warnings.append(f"Oracle opaque_call error: {exc}")
            self._cache[key] = None
            return None

        if raw is None:
            self._cache[key] = None
            return None

        if raw.confidence < self.min_confidence:
            self.rejected += 1
            self.warnings.append(
                f"Rejected oracle summary for {ctx.callee_name} "
                f"(confidence={raw.confidence:.2f} < {self.min_confidence:.2f})"
            )
            self._cache[key] = None
            return None

        summary = raw.summary
        if not summary.name or any(i < 0 for i in summary.ret_deps):
            self.rejected += 1
            self.warnings.append(f"Rejected invalid oracle summary {summary!r}")
            self._cache[key] = None
            return None
        for op in summary.out_params:
            if op.dst_arg < 0 or any(s < 0 for s in op.src_args):
                self.rejected += 1
                self.warnings.append(f"Rejected invalid oracle out_param rule {op!r}")
                self._cache[key] = None
                return None

        self._cache[key] = raw
        return raw
