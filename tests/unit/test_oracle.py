"""Unit tests for OracleResolver backends and GuardedOracle safety controls."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from bintracer.core.oracle import (
    CallbackOracle,
    GuardedOracle,
    IndirectCallResolution,
    NullOracle,
    ObstacleContext,
    ObstacleKind,
    SubprocessOracle,
    SummaryResolution,
)
from bintracer.core.summaries import FunctionSummary, OutParamRule


def _sample_icall_ctx(insn_ea: int = 0x401050) -> ObstacleContext:
    return ObstacleContext(
        kind=ObstacleKind.INDIRECT_CALL,
        func_ea=0x401000,
        func_name="dispatch",
        insn_ea=insn_ea,
        pseudocode_snippet="10: res = cb(arg);",
        micro_op="icall rcx",
        target_expr="cb(arg)",
    )


def _sample_opaque_ctx(name: str = "custom_read") -> ObstacleContext:
    return ObstacleContext(
        kind=ObstacleKind.OPAQUE_CALL,
        func_ea=0x401200,
        func_name="handler",
        insn_ea=0x401230,
        pseudocode_snippet="5: custom_read(req, buf);",
        micro_op="call custom_read",
        target_expr="custom_read()",
        callee_name=name,
        callee_ea=0x402000,
        callee_pseudocode="1: recv(req->fd, buf, 64, 0);",
    )


def test_null_oracle_always_returns_none() -> None:
    guarded = GuardedOracle(NullOracle(), max_calls=5)
    assert guarded.resolve_indirect_call(_sample_icall_ctx()) is None
    assert guarded.infer_function_summary(_sample_opaque_ctx()) is None
    assert guarded.stats()["calls_made"] == 0


def test_guarded_oracle_memoization_budget_and_validation() -> None:
    call_counter = {"n": 0}

    def _on_icall(ctx: ObstacleContext) -> IndirectCallResolution:
        call_counter["n"] += 1
        return IndirectCallResolution(
            target_eas=[0x403000, 0xDEAD0000],
            target_names=["real_cb", "hallucinated_cb"],
            confidence=0.9,
            reasoning="matched struct init",
        )

    valid_funcs = {0x403000: 0x403000, "real_cb": 0x403000}
    guarded = GuardedOracle(
        inner=CallbackOracle(on_indirect_call=_on_icall),
        max_calls=1,
        min_confidence=0.6,
        func_validator=lambda cand: valid_funcs.get(cand),
    )

    ctx1 = _sample_icall_ctx(0x401050)
    res1 = guarded.resolve_indirect_call(ctx1)
    assert res1 is not None
    assert res1.target_eas == [0x403000]  # hallucinated_cb filtered out!
    assert call_counter["n"] == 1
    assert any("hallucinated" in w.lower() for w in guarded.warnings)

    # Memoization cache hit must NOT burn budget or call inner again.
    res1_cached = guarded.resolve_indirect_call(ctx1)
    assert res1_cached is not None
    assert res1_cached.target_eas == [0x403000]
    assert call_counter["n"] == 1
    assert guarded.stats()["cache_hits"] == 1

    # Different call site hits budget limit (max_calls=1).
    res2 = guarded.resolve_indirect_call(_sample_icall_ctx(0x401080))
    assert res2 is None
    assert guarded.stats()["budget_exhausted"] == 1


def test_guarded_oracle_rejects_low_confidence_and_invalid_summary() -> None:
    low_conf = GuardedOracle(
        CallbackOracle(
            on_indirect_call=lambda _ctx: IndirectCallResolution(
                target_eas=[0x403000], confidence=0.2
            )
        ),
        min_confidence=0.5,
    )
    assert low_conf.resolve_indirect_call(_sample_icall_ctx()) is None
    assert low_conf.stats()["rejected"] == 1

    bad_sum = GuardedOracle(
        CallbackOracle(
            on_opaque_call=lambda _ctx: SummaryResolution(
                summary=FunctionSummary(
                    name="bad_fn",
                    out_params=[OutParamRule(dst_arg=-1, src_args=[0])],
                ),
                confidence=0.95,
            )
        )
    )
    assert bad_sum.infer_function_summary(_sample_opaque_ctx()) is None
    assert bad_sum.stats()["rejected"] == 1


def test_subprocess_oracle_roundtrip(tmp_path: Path) -> None:
    script = tmp_path / "oracle_helper.py"
    script.write_text(
        "\n".join(
            [
                "import json, sys",
                "req = json.loads(sys.stdin.read())['obstacle']",
                "if req['kind'] == 'indirect_call':",
                "    out = {'targets': ['0x404000'], 'confidence': 0.85, 'reasoning': 'stub'}",
                "else:",
                "    out = {'summary': {'name': req['callee_name'], 'ret_is_source': True}, 'confidence': 0.9}",
                "print(json.dumps(out))",
            ]
        ),
        encoding="utf-8",
    )

    oracle = GuardedOracle(
        SubprocessOracle([sys.executable, str(script)]),
        func_validator=lambda x: int(x) if x == 0x404000 else None,
    )
    ic = oracle.resolve_indirect_call(_sample_icall_ctx())
    assert ic is not None
    assert ic.target_eas == [0x404000]

    op = oracle.infer_function_summary(_sample_opaque_ctx("custom_recv"))
    assert op is not None
    assert op.summary.ret_is_source is True
