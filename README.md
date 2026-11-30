# binTracer

**binTracer** is an IDA Pro (8.x & 9.x) Hex-Rays Microcode (`MMAT_LVARS`) backward data-flow tracing engine designed for AI Agent static vulnerability auditing.

## Architecture

### M1: Intra-Procedural Precision Engine
- **`bintracer/compat.py`**: IDA 8.x / 9.x compatibility layer (`ida_typeinf.udt_type_data_t` without `ida_struct`, thunk resolution, segment/memory reads, Xref helpers, Hex-Rays init).
- **`bintracer/ida_ctx.py`**: `DecompileCache` preserving `cfunc_t` lifetime, EA-to-pseudocode line mapping, thunk/PLT/IAT unwrapping, static read-only indirect call resolution, and pseudocode window formatting.
- **`bintracer/core/state.py`**: Dual-track target representation combining Hex-Rays native `mlist_t` (byte-interval exact for registers, stack slots, and `lvar`s) with symbolic `MemPathTarget` (`*(base + offset)[size]`) and `GlobalTarget`.
- **`bintracer/core/alias.py`**: Intra-function pointer/offset normalization (`AliasIndex`) and `mop_a` address-taken local escape detection.
- **`bintracer/core/summaries.py`**: Symbol normalization and extensible built-in x86/x64 libc/POSIX/Win32 function summaries.
- **`bintracer/anchor.py` & `bintracer/core/intra_backward.py`**: Anchor resolver (`call_arg`, `var`, `return`, `out_param`, `global`) and CFG worklist backward slicer with branch guard extraction and explicit leaf termination reasons.

### M2: Context-Sensitive Inter-Procedural Engine & Agent Oracle
- **`bintracer/core/inter.py`**: `InterProceduralTracer` with Call-String (`CallStack`) context sensitivity (callee returns pop back strictly to the matching caller site), upward caller fan-out, out-parameter & cross-function struct-pointer field tracking, global write-site discovery (`writes_only`), recursion cycle detection, incremental `expand_node()`, and dynamic `compute_function_summary()`.
- **`bintracer/core/oracle.py`**: Pluggable neuro-symbolic `OracleResolver` (`NullOracle`, `CallbackOracle`, `SubprocessOracle`, `OpenAICompatOracle`) wrapped by `GuardedOracle` (memoization, budget cap, confidence threshold, and IDB ground-truth validation).
- **`bintracer/model/graph.py`**: Pure-Python `TraceGraph` JSON & Markdown output schema.
- **`bintracer/runtime/idat_cli.py`**: Headless `idat -A -S` CLI supporting `intra` and `inter` modes, single and batch queries, and `--oracle-cmd`.

## Query Schema

```json
{
  "kind": "call_arg",
  "func": "case_callee_return",
  "callee": "sink_consume_m2",
  "arg_idx": 0
}
```

Supported `kind` values:
- `call_arg`: `func` / `func_ea`, (`call_ea` or `callee` + `occurrence`), `arg_idx`, optional `deref_offset` / `deref_size`
- `var`: `func` / `func_ea`, `var_name` (or `var_idx`), optional `insn_ea` / `line_no` / `field_offset` / `field_size`
- `return`: `func` / `func_ea`
- `out_param`: `func` / `func_ea`, `arg_idx`, optional `field_offset` / `field_size`
- `global`: `func` / `func_ea`, `global_ea` / `global_name`, optional `size` / `insn_ea` / `writes_only`

Optional per-query inter-procedural overrides: `mode` (`"intra"`/`"inter"`), `max_depth`, `expand_callers`, `expand_callees`, `expand_outparams`, `expand_globals`, `use_oracle`.

Batch mode wraps multiple queries in `{"queries": [ ... ]}`.

## Local Unit Tests (No IDA Required)

```bash
pytest tests/unit -v
```

## Server `idat` Usage (Linux, IDA 8.x / 9.x)

Run an inter-procedural trace (with optional external Agent Oracle script):

```bash
# IDA 9.x
idat -A -L/tmp/ida.log -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --mode inter --max-depth 4 --query query.json --out out.json --markdown out.md" target.i64

# IDA 8.x with external SubprocessOracle
idat64 -A -L/tmp/ida.log -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --mode inter --oracle-cmd 'python3 /path/to/oracle.py' --query query.json --out out.json" target.i64
```

Run the M1 and M2 integration test suites on the Linux server:

```bash
python3 tests/integration/run_idat_tests.py --opt -O1
python3 tests/integration/run_idat_m2_tests.py --opt -O1
```
