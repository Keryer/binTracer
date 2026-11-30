"""Unit tests for symbol normalization and built-in function summaries."""

from __future__ import annotations

import json
from pathlib import Path

from bintracer.core.summaries import (
    FunctionSummary,
    OutParamRule,
    SummaryRegistry,
    normalize_symbol_name,
)


def test_normalize_symbol_name_variants() -> None:
    assert normalize_symbol_name(".memcpy") == "memcpy"
    assert normalize_symbol_name("j_strcpy") == "strcpy"
    assert normalize_symbol_name("__imp_recv") == "recv"
    assert normalize_symbol_name("cs:__imp__atoi@4") == "atoi"
    assert normalize_symbol_name("__isoc99_sscanf") == "sscanf"
    assert normalize_symbol_name("__memcpy_chk") == "memcpy"
    assert normalize_symbol_name("recv.plt") == "recv"


def test_builtin_summaries_lookup() -> None:
    reg = SummaryRegistry()

    recv_s = reg.lookup("__imp_recv")
    assert recv_s is not None
    assert recv_s.ret_is_source is True
    assert any(r.dst_arg == 1 and r.is_source for r in recv_s.out_params)

    memcpy_s = reg.lookup(".memcpy")
    assert memcpy_s is not None
    assert memcpy_s.ret_deps == [0]
    assert memcpy_s.out_params[0].dst_arg == 0
    assert memcpy_s.out_params[0].src_args == [1]

    bzero_s = reg.lookup("bzero")
    assert bzero_s is not None
    assert bzero_s.out_params[0].const_value == 0


def test_custom_summary_register_and_json_load(tmp_path: Path) -> None:
    reg = SummaryRegistry(load_defaults=False)
    reg.register(
        FunctionSummary(
            name="websGetVar",
            aliases=["nvram_get"],
            ret_is_source=True,
        )
    )
    assert reg.lookup("_websGetVar").ret_is_source is True
    assert reg.lookup("nvram_get").ret_is_source is True

    json_file = tmp_path / "custom.json"
    json_file.write_text(
        json.dumps(
            {
                "summaries": [
                    {
                        "name": "custom_copy",
                        "out_params": [
                            {"dst_arg": 0, "src_args": [1], "size_arg": 2}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    loaded = reg.load_from_json(str(json_file))
    assert loaded == 1
    csum = reg.lookup("j_custom_copy")
    assert csum is not None
    assert csum.out_params[0].dst_arg == 0
    assert csum.out_params[0].src_args == [1]
