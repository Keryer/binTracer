"""Headless `idat -A -S"idat_cli.py --query ... --out ..."` CLI entrypoint."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import traceback
from typing import Any, Dict, List, Optional

# Ensure repository root is importable when invoked directly by idat -S
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from bintracer import compat
from bintracer.compat import IN_IDA, ida_auto, ida_pro, idc
from bintracer.core.intra_backward import IntraBackwardTracer, TraceConfig
from bintracer.core.summaries import SummaryRegistry
from bintracer.ida_ctx import DecompileCache


def _get_cli_argv() -> List[str]:
    if IN_IDA and idc is not None and hasattr(idc, "ARGV") and len(idc.ARGV) > 1:
        return [str(a) for a in idc.ARGV[1:]]
    return list(sys.argv[1:])


def _parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="idat_cli.py",
        description="Run binTracer intra-procedural backward trace inside IDA/idat.",
    )
    parser.add_argument("--query", required=True, help="Path to query JSON file.")
    parser.add_argument("--out", required=True, help="Path to output JSON file.")
    parser.add_argument(
        "--summaries",
        default=None,
        help="Optional path to custom function summaries JSON file.",
    )
    parser.add_argument(
        "--markdown",
        default=None,
        help="Optional path to write compact Markdown view.",
    )
    parser.add_argument(
        "--max-nodes",
        type=int,
        default=200,
        help="Maximum nodes per trace graph.",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=1500,
        help="Maximum worklist steps per trace graph.",
    )
    return parser.parse_args(argv)


def _run_queries(args: argparse.Namespace) -> Dict[str, Any]:
    raw_query = json.loads(Path(args.query).read_text(encoding="utf-8"))

    summaries = SummaryRegistry(load_defaults=True)
    if args.summaries:
        summaries.load_from_json(args.summaries)

    ctx = DecompileCache(max_size=128)
    config = TraceConfig(max_nodes=args.max_nodes, max_steps=args.max_steps)
    tracer = IntraBackwardTracer(ctx=ctx, summaries=summaries, config=config)

    ida_ver = ".".join(str(x) for x in compat.get_ida_version())

    if isinstance(raw_query, dict) and isinstance(raw_query.get("queries"), list):
        results: List[Dict[str, Any]] = []
        md_chunks: List[str] = []
        for idx, q in enumerate(raw_query["queries"]):
            qid = q.get("id", f"q{idx}")
            try:
                graph = tracer.trace(q)
                results.append(
                    {
                        "id": qid,
                        "ok": True,
                        "trace": graph.to_dict(),
                    }
                )
                md_chunks.append(f"## {qid}\n\n{graph.to_markdown()}\n")
            except Exception as exc:
                results.append(
                    {
                        "id": qid,
                        "ok": False,
                        "error": str(exc),
                        "traceback": traceback.format_exc(),
                    }
                )
                md_chunks.append(f"## {qid}\n\nERROR: `{exc}`\n")
        if args.markdown:
            Path(args.markdown).write_text("\n".join(md_chunks), encoding="utf-8")
        return {
            "ok": True,
            "mode": "batch",
            "ida_version": ida_ver,
            "results": results,
        }

    # Single query mode
    try:
        graph = tracer.trace(raw_query)
        if args.markdown:
            Path(args.markdown).write_text(graph.to_markdown(), encoding="utf-8")
        return {
            "ok": True,
            "mode": "single",
            "ida_version": ida_ver,
            "trace": graph.to_dict(),
        }
    except Exception as exc:
        return {
            "ok": False,
            "mode": "single",
            "ida_version": ida_ver,
            "error": str(exc),
            "traceback": traceback.format_exc(),
        }


def main() -> int:
    out_path: Optional[Path] = None
    try:
        args = _parse_args(_get_cli_argv())
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        compat.require_ida()
        ida_auto.auto_wait()
        if not compat.init_hexrays():
            raise RuntimeError("Hex-Rays decompiler plugin is not available.")

        payload = _run_queries(args)
        out_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return 0
    except Exception as exc:
        err_payload = {
            "ok": False,
            "error": str(exc),
            "traceback": traceback.format_exc(),
        }
        if out_path is not None:
            out_path.write_text(
                json.dumps(err_payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        else:
            sys.stderr.write(json.dumps(err_payload, indent=2) + "\n")
        return 1


if __name__ == "__main__":
    exit_code = main()
    if IN_IDA and ida_pro is not None:
        ida_pro.qexit(exit_code)
    sys.exit(exit_code)
