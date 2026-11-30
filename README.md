# binTracer

**binTracer** is an IDA Pro (8.x & 9.x) Hex-Rays Microcode (`MMAT_LVARS`) backward data-flow tracing engine designed for AI Agent static vulnerability auditing.

## Architecture (M1: Intra-Procedural Precision Engine)

- **`bintracer/compat.py`**: IDA 8.x / 9.x compatibility layer (`ida_typeinf.udt_type_data_t` without `ida_struct`, thunk resolution, segment/memory reads, Hex-Rays init).
- **`bintracer/ida_ctx.py`**: `DecompileCache` preserving `cfunc_t` lifetime, EA-to-pseudocode line mapping, thunk/PLT/IAT unwrapping, and static read-only indirect call resolution.
- **`bintracer/core/state.py`**: Dual-track target representation combining Hex-Rays native `mlist_t` (byte-interval exact for registers, stack slots, and `lvar`s) with symbolic `MemPathTarget` (`*(base + offset)[size]`) and `GlobalTarget`.
- **`bintracer/core/alias.py`**: Intra-function pointer/offset normalization (`AliasIndex`) and `mop_a` address-taken local escape detection.
- **`bintracer/core/summaries.py`**: Symbol normalization and extensible built-in x86/x64 libc/POSIX/Win32 function summaries.
- **`bintracer/anchor.py` & `bintracer/core/intra_backward.py`**: Anchor resolver (`call_arg`, `var`, `return`, `global`) and CFG worklist backward slicer with branch guard extraction and explicit leaf termination reasons.
- **`bintracer/model/graph.py`**: Pure-Python `TraceGraph` JSON & Markdown output schema.
- **`bintracer/runtime/idat_cli.py`**: Headless `idat -A -S` CLI supporting single and batch queries.

## Query Schema

```json
{
  "kind": "call_arg",
  "func": "case_arith_chain",
  "callee": "sink_consume",
  "arg_idx": 0
}
```

Supported `kind` values:
- `call_arg`: `func` / `func_ea`, (`call_ea` or `callee` + `occurrence`), `arg_idx`
- `var`: `func` / `func_ea`, `var_name` (or `var_idx`), optional `insn_ea` / `line_no` / `field_offset` / `field_size`
- `return`: `func` / `func_ea`
- `global`: `func` / `func_ea`, `global_ea` / `global_name`, optional `size` / `insn_ea`

Batch mode wraps multiple queries in `{"queries": [ ... ]}`.

## Local Unit Tests (No IDA Required)

```bash
pytest tests/unit -v
```

## Server `idat` Usage (Linux, IDA 8.x / 9.x)

Run a single or batch trace against a binary or `.i64`:

```bash
# IDA 9.x
idat -A -L/tmp/ida.log -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --query query.json --out out.json --markdown out.md" target.i64

# IDA 8.x
idat64 -A -L/tmp/ida.log -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --query query.json --out out.json --markdown out.md" target.i64
```

Run the M1 integration test suite on the Linux server:

```bash
python3 tests/integration/run_idat_tests.py --opt -O1
# or specify IDA binary explicitly:
python3 tests/integration/run_idat_tests.py --idat /opt/ida-9.0/idat
```
