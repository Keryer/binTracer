#!/usr/bin/env python3
"""Deterministic mock SubprocessOracle script for M2 Linux idat integration tests."""

from __future__ import annotations

import json
import sys


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 1
    req = json.loads(raw)
    obs = req.get("obstacle", {})
    kind = obs.get("kind")

    if kind == "indirect_call" and obs.get("func_name") == "case_icall_with_oracle":
        resp = {
            "targets": ["cb_taint_passthrough"],
            "confidence": 0.95,
            "reasoning": "main passes cb_taint_passthrough to case_icall_with_oracle",
        }
        print(json.dumps(resp))
        return 0

    print(json.dumps({"targets": [], "confidence": 0.0, "reasoning": "unknown"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
