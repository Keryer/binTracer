"""Unit tests for SinkRegistry and SinkFinding models."""

from __future__ import annotations

from bintracer.core.sinks import (
    SinkCategory,
    SinkFinding,
    SinkRegistry,
    SinkRule,
)


def test_sink_registry_lookup_and_normalization() -> None:
    reg = SinkRegistry()

    r_sys = reg.lookup("__imp_system")
    assert r_sys is not None
    assert r_sys.category == SinkCategory.COMMAND_INJECTION
    assert r_sys.tainted_args == [0]

    r_cpy = reg.lookup(".memcpy")
    assert r_cpy is not None
    assert r_cpy.category == SinkCategory.BUFFER_OVERFLOW
    assert r_cpy.tainted_args == [1, 2]

    r_fmt = reg.lookup("j_printf")
    assert r_fmt is not None
    assert r_fmt.category == SinkCategory.FORMAT_STRING

    assert reg.lookup("safe_unrelated_func") is None


def test_custom_sink_rule_and_finding_serialization() -> None:
    reg = SinkRegistry(load_defaults=False)
    reg.register(
        SinkRule.from_dict(
            {
                "name": "doSystemCmd",
                "aliases": ["nvram_set"],
                "category": "command_injection",
                "tainted_args": [0],
                "severity": "critical",
            }
        )
    )
    assert reg.lookup("_doSystemCmd") is not None
    assert reg.lookup("nvram_set") is not None

    finding = SinkFinding(
        sink_name="__imp_system",
        canonical_name="system",
        category=SinkCategory.COMMAND_INJECTION,
        severity="critical",
        caller_func_ea=0x401200,
        caller_func_name="handle_cgi",
        call_ea=0x401250,
        callee_ea=0x400800,
        tainted_args=[0],
        suggested_queries=[
            {
                "kind": "call_arg",
                "func_ea": "0x401200",
                "call_ea": "0x401250",
                "arg_idx": 0,
            }
        ],
    )
    data = finding.to_dict()
    assert data["canonical_name"] == "system"
    assert data["caller_func_ea"] == "0x401200"
    assert data["call_ea"] == "0x401250"
    assert data["suggested_queries"][0]["arg_idx"] == 0
