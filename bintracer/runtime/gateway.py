"""Concurrent HTTP JSON API Gateway managing multi-binary idat_worker pools."""

from __future__ import annotations

import argparse
from collections import OrderedDict
import copy
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

from bintracer.core.oracle import (
    GuardedOracle,
    NullOracle,
    ObstacleContext,
    ObstacleKind,
    OracleResolver,
    SubprocessOracle,
)
from bintracer.runtime.rpc import NdjsonRpcClient, RpcError


_WORKER_SCRIPT = Path(__file__).resolve().parent / "idat_worker.py"


def find_idat_binary(explicit: Optional[str] = None) -> str:
    """Locate `idat64` (IDA 8.x x64) or `idat` (IDA 9.x)."""
    if explicit:
        return explicit
    for candidate in ("idat64", "idat"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "Could not find `idat` (IDA 9.x) or `idat64` (IDA 8.x) in PATH."
    )


def _canonical_key(tag: str, payload: Dict[str, Any]) -> str:
    return tag + ":" + json.dumps(payload, sort_keys=True, ensure_ascii=False)


@dataclass
class WorkerEndpoint:
    """Represents one backend RPC worker (managed `idat` process or external)."""

    worker_idx: int
    host: str
    port: int
    client: NdjsonRpcClient
    managed: bool = False
    process: Optional[subprocess.Popen] = None
    isolated_dir: Optional[Path] = None
    target_path: Optional[Path] = None
    restarts: int = 0
    requests_served: int = 0
    healthy: bool = True
    last_error: str = ""

    def status_dict(self) -> Dict[str, Any]:
        return {
            "worker_idx": self.worker_idx,
            "host": self.host,
            "port": self.port,
            "managed": self.managed,
            "pid": self.process.pid if self.process is not None else None,
            "healthy": self.healthy,
            "restarts": self.restarts,
            "requests_served": self.requests_served,
            "last_error": self.last_error,
        }


class BinaryWorkerPool:
    """Thread-safe pool of single-threaded workers for one binary / IDB."""

    def __init__(
        self,
        binary_id: str,
        binary_path: Optional[str] = None,
        workers: int = 1,
        endpoints: Optional[List[Tuple[str, int]]] = None,
        idat_bin: Optional[str] = None,
        summaries_path: Optional[str] = None,
        startup_timeout: float = 180.0,
        rpc_timeout: float = 120.0,
        queue_timeout: float = 120.0,
        cache_size: int = 256,
    ) -> None:
        self.binary_id = binary_id
        self.binary_path = binary_path
        self.idat_bin = idat_bin
        self.summaries_path = summaries_path
        self.startup_timeout = float(startup_timeout)
        self.rpc_timeout = float(rpc_timeout)
        self.queue_timeout = float(queue_timeout)
        self.cache_size = max(0, int(cache_size))

        self._meta_lock = threading.Lock()
        self._avail_cond = threading.Condition(self._meta_lock)
        self._idle_set: Set[int] = set()
        self._all_workers: List[WorkerEndpoint] = []
        self._trace_routes: Dict[str, int] = {}
        self._closed = False

        self._cache_lock = threading.Lock()
        self._cache: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

        if endpoints:
            for idx, (h, p) in enumerate(endpoints):
                client = NdjsonRpcClient(h, int(p), timeout=self.rpc_timeout)
                client.connect()
                ep = WorkerEndpoint(
                    worker_idx=idx,
                    host=h,
                    port=int(p),
                    client=client,
                    managed=False,
                )
                self._all_workers.append(ep)
                self._idle_set.add(idx)
        elif binary_path:
            n_workers = max(1, int(workers))
            resolved_idat = find_idat_binary(self.idat_bin)
            self.idat_bin = resolved_idat
            src_path = Path(binary_path).resolve()
            if not src_path.exists():
                raise FileNotFoundError(f"Binary/IDB not found: {src_path}")
            for idx in range(n_workers):
                ep = self._spawn_managed_worker(idx, src_path, n_workers > 1)
                self._all_workers.append(ep)
                self._idle_set.add(idx)
        else:
            raise ValueError("Either `binary_path` or `endpoints` must be provided.")

    def _spawn_managed_worker(
        self, worker_idx: int, src_path: Path, isolate: bool
    ) -> WorkerEndpoint:
        assert self.idat_bin is not None
        work_dir = Path(tempfile.mkdtemp(prefix=f"bintracer_{self.binary_id}_w{worker_idx}_"))
        if isolate:
            target_path = work_dir / src_path.name
            shutil.copy2(str(src_path), str(target_path))
        else:
            target_path = src_path

        ready_file = work_dir / "worker.ready.json"
        ida_log = work_dir / "ida_worker.log"
        summaries_arg = (
            f' --summaries "{self.summaries_path}"' if self.summaries_path else ""
        )
        script_arg = (
            f'{_WORKER_SCRIPT} --host 127.0.0.1 --port 0 '
            f'--ready-file "{ready_file}"{summaries_arg}'
        )
        cmd = [
            self.idat_bin,
            "-A",
            f"-L{ida_log}",
            f"-S{script_arg}",
            str(target_path),
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        deadline = time.monotonic() + self.startup_timeout
        ready_info: Optional[Dict[str, Any]] = None
        while time.monotonic() < deadline:
            if ready_file.exists():
                try:
                    ready_info = json.loads(ready_file.read_text(encoding="utf-8"))
                    break
                except Exception:
                    pass
            if proc.poll() is not None:
                err_txt = proc.stderr.read() if proc.stderr else ""
                log_txt = (
                    ida_log.read_text(encoding="utf-8", errors="replace")[-1000:]
                    if ida_log.exists()
                    else ""
                )
                shutil.rmtree(str(work_dir), ignore_errors=True)
                raise RuntimeError(
                    f"idat_worker exited early (rc={proc.returncode}): {err_txt}\n{log_txt}"
                )
            time.sleep(0.1)

        if ready_info is None:
            proc.kill()
            shutil.rmtree(str(work_dir), ignore_errors=True)
            raise TimeoutError(
                f"Timed out waiting for idat_worker {self.binary_id}#{worker_idx} ready file"
            )

        host = str(ready_info["host"])
        port = int(ready_info["port"])
        client = NdjsonRpcClient(host, port, timeout=self.rpc_timeout)
        client.connect()
        return WorkerEndpoint(
            worker_idx=worker_idx,
            host=host,
            port=port,
            client=client,
            managed=True,
            process=proc,
            isolated_dir=work_dir,
            target_path=target_path,
        )

    def _restart_worker_locked(self, ep: WorkerEndpoint) -> WorkerEndpoint:
        """Restart a crashed managed worker; caller must NOT hold external refs."""
        if not ep.managed or self.binary_path is None:
            ep.healthy = False
            raise ConnectionError(
                f"External worker {self.binary_id}#{ep.worker_idx} disconnected"
            )
        ep.client.close()
        if ep.process is not None and ep.process.poll() is None:
            try:
                ep.process.terminate()
                ep.process.wait(timeout=3)
            except Exception:
                ep.process.kill()
        if ep.isolated_dir is not None:
            shutil.rmtree(str(ep.isolated_dir), ignore_errors=True)

        # Remove stale trace routes owned by dead worker.
        for tid in [
            k for k, v in self._trace_routes.items() if v == ep.worker_idx
        ]:
            self._trace_routes.pop(tid, None)

        src_path = Path(self.binary_path).resolve()
        isolate = len(self._all_workers) > 1
        new_ep = self._spawn_managed_worker(ep.worker_idx, src_path, isolate)
        new_ep.restarts = ep.restarts + 1
        self._all_workers[ep.worker_idx] = new_ep
        return new_ep

    def _acquire_worker(
        self, target_worker_idx: Optional[int] = None
    ) -> WorkerEndpoint:
        deadline = time.monotonic() + self.queue_timeout
        with self._avail_cond:
            while True:
                if self._closed:
                    raise RuntimeError(f"Pool {self.binary_id!r} is closed.")
                if target_worker_idx is not None:
                    if target_worker_idx in self._idle_set:
                        self._idle_set.remove(target_worker_idx)
                        return self._all_workers[target_worker_idx]
                elif self._idle_set:
                    widx = min(self._idle_set)
                    self._idle_set.remove(widx)
                    return self._all_workers[widx]

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out waiting for idle worker in pool {self.binary_id!r}"
                    )
                self._avail_cond.wait(timeout=min(remaining, 0.5))

    def _release_worker(self, ep: WorkerEndpoint) -> None:
        with self._avail_cond:
            self._all_workers[ep.worker_idx] = ep
            if not self._closed:
                self._idle_set.add(ep.worker_idx)
            self._avail_cond.notify_all()

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        target_worker_idx: Optional[int] = None,
        retry_on_disconnect: bool = True,
    ) -> Tuple[Dict[str, Any], int]:
        """Execute one RPC call on an idle worker. Returns `(result, worker_idx)`."""
        ep = self._acquire_worker(target_worker_idx=target_worker_idx)
        try:
            try:
                res = ep.client.call(method, params)
                ep.requests_served += 1
                ep.healthy = True
                ep.last_error = ""
                return (res, ep.worker_idx)
            except (OSError, ConnectionError) as exc:
                ep.last_error = str(exc)
                ep.healthy = False
                if not retry_on_disconnect or not ep.managed or self._closed:
                    raise
                ep = self._restart_worker_locked(ep)
                res = ep.client.call(method, params)
                ep.requests_served += 1
                ep.healthy = True
                return (res, ep.worker_idx)
        finally:
            self._release_worker(ep)

    def broadcast(
        self, method: str, params: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Execute `method` sequentially across every worker in the pool."""
        with self._meta_lock:
            count = len(self._all_workers)
        results: List[Dict[str, Any]] = []
        for idx in range(count):
            res, _widx = self.call(method, params, target_worker_idx=idx)
            results.append(res)
        return results

    def register_trace_route(self, trace_id: str, worker_idx: int) -> None:
        with self._meta_lock:
            self._trace_routes[trace_id] = worker_idx

    def get_trace_route(self, trace_id: str) -> Optional[int]:
        with self._meta_lock:
            return self._trace_routes.get(trace_id)

    def cache_get(self, key: str) -> Optional[Dict[str, Any]]:
        if self.cache_size <= 0:
            return None
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit is None:
                return None
            self._cache.move_to_end(key)
            return copy.deepcopy(hit)

    def cache_put(self, key: str, value: Dict[str, Any]) -> None:
        if self.cache_size <= 0:
            return
        with self._cache_lock:
            self._cache[key] = copy.deepcopy(value)
            self._cache.move_to_end(key)
            while len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)

    def cache_clear(self) -> None:
        with self._cache_lock:
            self._cache.clear()

    def status(self) -> Dict[str, Any]:
        with self._meta_lock:
            return {
                "binary_id": self.binary_id,
                "binary_path": self.binary_path,
                "worker_count": len(self._all_workers),
                "idle_count": len(self._idle_set),
                "tracked_traces": len(self._trace_routes),
                "cache_items": len(self._cache),
                "workers": [w.status_dict() for w in self._all_workers],
            }

    def shutdown(self) -> None:
        with self._avail_cond:
            self._closed = True
            workers = list(self._all_workers)
            self._idle_set.clear()
            self._avail_cond.notify_all()

        for ep in workers:
            try:
                ep.client.call("shutdown", {})
            except Exception:
                pass
            ep.client.close()
            if ep.managed and ep.process is not None:
                if ep.process.poll() is None:
                    try:
                        ep.process.terminate()
                        ep.process.wait(timeout=3)
                    except Exception:
                        ep.process.kill()
            if ep.isolated_dir is not None:
                shutil.rmtree(str(ep.isolated_dir), ignore_errors=True)


class BinTracerGateway:
    """Concurrent HTTP JSON Gateway routing multi-Agent calls to WorkerPools."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        oracle: Optional[OracleResolver] = None,
        oracle_budget: int = 10,
        max_oracle_rounds: int = 2,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.max_oracle_rounds = max(1, int(max_oracle_rounds))
        if isinstance(oracle, GuardedOracle):
            self.oracle = oracle
        else:
            self.oracle = GuardedOracle(
                inner=oracle if oracle is not None else NullOracle(),
                max_calls=oracle_budget,
                func_validator=None,  # Validated against IDB inside idat_worker
            )

        self._pools_lock = threading.RLock()
        self._pools: Dict[str, BinaryWorkerPool] = {}
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._serve_thread: Optional[threading.Thread] = None

    def register_pool(self, pool: BinaryWorkerPool) -> None:
        with self._pools_lock:
            old = self._pools.get(pool.binary_id)
            if old is not None and old is not pool:
                old.shutdown()
            self._pools[pool.binary_id] = pool

    def unregister_pool(self, binary_id: str) -> bool:
        with self._pools_lock:
            pool = self._pools.pop(binary_id, None)
        if pool is not None:
            pool.shutdown()
            return True
        return False

    def _get_pool(self, binary_id: Optional[str]) -> BinaryWorkerPool:
        bid = binary_id or "default"
        with self._pools_lock:
            pool = self._pools.get(bid)
            if pool is not None:
                return pool
            if bid == "default" and len(self._pools) == 1:
                return next(iter(self._pools.values()))
        raise KeyError(f"Unknown binary_id: {bid!r}")

    def start(self, blocking: bool = False) -> Tuple[str, int]:
        if self._httpd is not None:
            addr = self._httpd.server_address
            return (str(addr[0]), int(addr[1]))

        gateway = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> Dict[str, Any]:
                clen = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                if not raw.strip():
                    return {}
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON request body must be an object.")
                return data

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                if path == "/v1/health":
                    self._send_json(200, gateway.handle_health())
                    return
                if path == "/v1/workers":
                    self._send_json(200, gateway.handle_workers())
                    return
                self._send_json(404, {"ok": False, "error": f"Unknown path: {path}"})

            def do_DELETE(self) -> None:
                path = urlparse(self.path).path
                prefix = "/v1/binaries/"
                if path.startswith(prefix):
                    bid = unquote(path[len(prefix) :]).strip("/")
                    removed = gateway.unregister_pool(bid)
                    if not removed:
                        self._send_json(
                            404, {"ok": False, "error": f"Unknown binary_id: {bid!r}"}
                        )
                        return
                    self._send_json(200, {"ok": True, "removed": bid})
                    return
                self._send_json(404, {"ok": False, "error": f"Unknown path: {path}"})

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                try:
                    body = self._read_json()
                    if path == "/v1/binaries":
                        res = gateway.handle_register_binary(body)
                    elif path == "/v1/trace":
                        res = gateway.handle_trace(body)
                    elif path == "/v1/expand":
                        res = gateway.handle_expand(body)
                    elif path == "/v1/sinks":
                        res = gateway.handle_sinks(body)
                    elif path == "/v1/pseudocode":
                        res = gateway.handle_pseudocode(body)
                    elif path == "/v1/ir":
                        res = gateway.handle_dump_ir(body)
                    elif path == "/v1/summaries/register":
                        res = gateway.handle_register_summary(body)
                    elif path == "/v1/summaries/compute":
                        res = gateway.handle_compute_summary(body)
                    else:
                        self._send_json(
                            404, {"ok": False, "error": f"Unknown path: {path}"}
                        )
                        return
                    self._send_json(200, {"ok": True, **res})
                except KeyError as exc:
                    self._send_json(
                        404, {"ok": False, "code": "NotFound", "error": str(exc)}
                    )
                except ValueError as exc:
                    self._send_json(
                        400, {"ok": False, "code": "BadRequest", "error": str(exc)}
                    )
                except RpcError as exc:
                    status = (
                        404
                        if exc.code in ("TraceNotFound", "NodeNotFound")
                        else 400
                        if exc.code in ("InvalidParams", "MethodNotFound", "ValueError")
                        else 502
                    )
                    self._send_json(
                        status,
                        {
                            "ok": False,
                            "code": exc.code,
                            "error": exc.message,
                        },
                    )
                except TimeoutError as exc:
                    self._send_json(
                        504, {"ok": False, "code": "Timeout", "error": str(exc)}
                    )
                except Exception as exc:
                    self._send_json(
                        500,
                        {
                            "ok": False,
                            "code": type(exc).__name__,
                            "error": str(exc),
                        },
                    )

        class _ReusableHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 128

        self._httpd = _ReusableHTTPServer((self.host, self.port), _Handler)
        addr = self._httpd.server_address
        bound = (str(addr[0]), int(addr[1]))
        self.port = bound[1]

        if blocking:
            self._httpd.serve_forever()
        else:
            self._serve_thread = threading.Thread(
                target=self._httpd.serve_forever,
                name="bintracer-gateway-http",
                daemon=True,
            )
            self._serve_thread.start()
        return bound

    def shutdown(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._serve_thread is not None:
            self._serve_thread.join(timeout=3.0)
            self._serve_thread = None
        with self._pools_lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for pool in pools:
            pool.shutdown()

    def handle_health(self) -> Dict[str, Any]:
        with self._pools_lock:
            bids = sorted(self._pools.keys())
        return {
            "ok": True,
            "binaries": bids,
            "oracle": self.oracle.stats(),
        }

    def handle_workers(self) -> Dict[str, Any]:
        with self._pools_lock:
            pools = {bid: p.status() for bid, p in self._pools.items()}
        return {"ok": True, "pools": pools}

    def handle_register_binary(self, body: Dict[str, Any]) -> Dict[str, Any]:
        bid = str(body.get("binary_id") or "default")
        endpoints_raw = body.get("endpoints")
        endpoints = (
            [(str(e[0]), int(e[1])) for e in endpoints_raw]
            if endpoints_raw
            else None
        )
        pool = BinaryWorkerPool(
            binary_id=bid,
            binary_path=body.get("binary_path"),
            workers=int(body.get("workers", 1)),
            endpoints=endpoints,
            idat_bin=body.get("idat_bin"),
            summaries_path=body.get("summaries"),
        )
        self.register_pool(pool)
        return {"pool": pool.status()}

    def handle_trace(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        query = dict(body.get("query") or {})
        if not query:
            query = {
                k: v
                for k, v in body.items()
                if k not in ("binary_id", "include_markdown", "use_cache")
            }
        include_md = bool(body.get("include_markdown", False))
        use_cache = bool(body.get("use_cache", True))
        use_oracle = bool(query.get("use_oracle", True))

        ckey = _canonical_key(
            "trace",
            {
                "query": query,
                "include_markdown": include_md,
                "use_oracle": use_oracle,
            },
        )
        if use_cache:
            cached = pool.cache_get(ckey)
            if cached is not None:
                cached["cache_hit"] = True
                return cached

        res, widx = pool.call(
            "trace",
            {"query": query, "include_markdown": include_md},
        )
        trace_id = str(res["trace_id"])
        pool.register_trace_route(trace_id, widx)

        if (
            use_oracle
            and not isinstance(self.oracle.inner, NullOracle)
            and res.get("obstacles")
        ):
            res = self._run_oracle_rounds(
                pool=pool,
                worker_idx=widx,
                trace_id=trace_id,
                res=res,
                include_md=include_md,
            )

        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        res["cache_hit"] = False
        if use_cache:
            pool.cache_put(ckey, res)
        return res

    def _run_oracle_rounds(
        self,
        pool: BinaryWorkerPool,
        worker_idx: int,
        trace_id: str,
        res: Dict[str, Any],
        include_md: bool,
    ) -> Dict[str, Any]:
        cur = res
        for _ in range(self.max_oracle_rounds):
            obstacles = cur.get("obstacles") or []
            if not obstacles:
                break
            progressed = False
            for obs_item in obstacles:
                node_id = str(obs_item["node_id"])
                obs = obs_item.get("obstacle") or {}
                kind = ObstacleKind(str(obs.get("kind", "indirect_call")))
                octx = ObstacleContext(
                    kind=kind,
                    func_ea=int(obs["func_ea"], 16)
                    if isinstance(obs.get("func_ea"), str)
                    else int(obs.get("func_ea", 0)),
                    func_name=str(obs.get("func_name", "")),
                    insn_ea=int(obs["insn_ea"], 16)
                    if isinstance(obs.get("insn_ea"), str)
                    else obs.get("insn_ea"),
                    pseudocode_snippet=str(obs.get("pseudocode_snippet", "")),
                    micro_op=str(obs.get("micro_op", "")),
                    target_expr=str(obs.get("target_expr", "")),
                    callee_name=str(obs.get("callee_name", "")),
                    callee_ea=int(obs["callee_ea"], 16)
                    if isinstance(obs.get("callee_ea"), str)
                    else obs.get("callee_ea"),
                    callee_pseudocode=str(obs.get("callee_pseudocode", "")),
                    hints=dict(obs.get("hints") or {}),
                )

                resolution_payload: Optional[Dict[str, Any]] = None
                if kind == ObstacleKind.INDIRECT_CALL:
                    ic_res = self.oracle.resolve_indirect_call(octx)
                    if ic_res is not None and (ic_res.target_eas or ic_res.target_names):
                        resolution_payload = {
                            "target_eas": list(ic_res.target_eas),
                            "target_names": list(ic_res.target_names),
                            "confidence": ic_res.confidence,
                            "reasoning": ic_res.reasoning,
                        }
                elif kind == ObstacleKind.OPAQUE_CALL:
                    op_res = self.oracle.infer_function_summary(octx)
                    if op_res is not None:
                        s = op_res.summary
                        resolution_payload = {
                            "summary": {
                                "name": s.name,
                                "aliases": list(s.aliases),
                                "ret_deps": list(s.ret_deps),
                                "ret_is_source": s.ret_is_source,
                                "ret_const": s.ret_const,
                                "out_params": [
                                    {
                                        "dst_arg": r.dst_arg,
                                        "src_args": list(r.src_args),
                                        "size_arg": r.size_arg,
                                        "is_source": r.is_source,
                                        "const_value": r.const_value,
                                        "src_is_deref": r.src_is_deref,
                                        "note": r.note,
                                    }
                                    for r in s.out_params
                                ],
                                "note": s.note,
                            },
                            "confidence": op_res.confidence,
                            "reasoning": op_res.reasoning,
                        }

                if resolution_payload is None:
                    continue

                cur, _ = pool.call(
                    "apply_oracle",
                    {
                        "trace_id": trace_id,
                        "node_id": node_id,
                        "obstacle_kind": kind.value,
                        "resolution": resolution_payload,
                        "extra_depth": 2,
                        "include_markdown": include_md,
                    },
                    target_worker_idx=worker_idx,
                    retry_on_disconnect=False,
                )
                progressed = True
            if not progressed:
                break
        return cur

    def handle_expand(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        trace_id = str(body["trace_id"])
        node_id = str(body["node_id"])
        extra_depth = int(body.get("extra_depth", 1))
        include_md = bool(body.get("include_markdown", False))

        widx = pool.get_trace_route(trace_id)
        if widx is None:
            raise RpcError("TraceNotFound", f"Unknown trace_id: {trace_id!r}")

        res, _ = pool.call(
            "expand_node",
            {
                "trace_id": trace_id,
                "node_id": node_id,
                "extra_depth": extra_depth,
                "include_markdown": include_md,
            },
            target_worker_idx=widx,
            retry_on_disconnect=False,
        )
        if (
            bool(body.get("use_oracle", True))
            and not isinstance(self.oracle.inner, NullOracle)
            and res.get("obstacles")
        ):
            res = self._run_oracle_rounds(
                pool=pool,
                worker_idx=widx,
                trace_id=trace_id,
                res=res,
                include_md=include_md,
            )
        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        return res

    def handle_sinks(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        params = {
            "categories": body.get("categories"),
            "func": body.get("func"),
            "func_ea": body.get("func_ea"),
            "max_findings": int(body.get("max_findings", 200)),
        }
        use_cache = bool(body.get("use_cache", True))
        ckey = _canonical_key("find_sinks", params)
        if use_cache:
            cached = pool.cache_get(ckey)
            if cached is not None:
                cached["cache_hit"] = True
                return cached
        res, widx = pool.call("find_sinks", params)
        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        res["cache_hit"] = False
        if use_cache:
            pool.cache_put(ckey, res)
        return res

    def handle_pseudocode(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        params = {
            "func": body.get("func"),
            "func_ea": body.get("func_ea"),
        }
        use_cache = bool(body.get("use_cache", True))
        ckey = _canonical_key("get_pseudocode", params)
        if use_cache:
            cached = pool.cache_get(ckey)
            if cached is not None:
                cached["cache_hit"] = True
                return cached
        res, widx = pool.call("get_pseudocode", params)
        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        res["cache_hit"] = False
        if use_cache:
            pool.cache_put(ckey, res)
        return res

    def handle_dump_ir(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        params = {
            "func": body.get("func"),
            "func_ea": body.get("func_ea"),
            "max_blocks": int(body.get("max_blocks", 128)),
            "max_insns_per_block": int(body.get("max_insns_per_block", 128)),
        }
        use_cache = bool(body.get("use_cache", True))
        ckey = _canonical_key("dump_function_ir", params)
        if use_cache:
            cached = pool.cache_get(ckey)
            if cached is not None:
                cached["cache_hit"] = True
                return cached
        res, widx = pool.call("dump_function_ir", params)
        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        res["cache_hit"] = False
        if use_cache:
            pool.cache_put(ckey, res)
        return res

    def handle_register_summary(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        summary_dict = body.get("summary")
        if not isinstance(summary_dict, dict):
            raise ValueError("`summary` must be a JSON object.")
        results = pool.broadcast("register_summary", {"summary": summary_dict})
        pool.cache_clear()
        return {
            "binary_id": pool.binary_id,
            "workers_updated": len(results),
            "registered": results[0].get("registered") if results else None,
        }

    def handle_compute_summary(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pool = self._get_pool(body.get("binary_id"))
        params = {
            "func": body.get("func"),
            "func_ea": body.get("func_ea"),
        }
        res, widx = pool.call("compute_summary", params)
        # Keep multi-worker pools consistent by registering computed summary across all workers.
        if len(pool._all_workers) > 1 and isinstance(res.get("summary"), dict):
            pool.broadcast("register_summary", {"summary": res["summary"]})
        pool.cache_clear()
        res["binary_id"] = pool.binary_id
        res["worker_idx"] = widx
        return res


def _parse_binary_spec(spec: str) -> Tuple[str, str]:
    if "=" in spec:
        bid, path = spec.split("=", 1)
        return (bid.strip(), path.strip())
    return ("default", spec.strip())


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bintracer-gateway",
        description="Run binTracer concurrent HTTP JSON Gateway.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Binary/IDB spec as `binary_id=/path/to/target.i64` or `/path/to/target.i64`.",
    )
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--idat", default=None, help="Path to idat / idat64.")
    parser.add_argument("--summaries", default=None)
    parser.add_argument("--oracle-cmd", default=None)
    parser.add_argument("--oracle-budget", type=int, default=10)
    args = parser.parse_args(argv)

    oracle: OracleResolver = (
        SubprocessOracle(shlex.split(args.oracle_cmd))
        if args.oracle_cmd
        else NullOracle()
    )
    gw = BinTracerGateway(
        host=args.host,
        port=args.port,
        oracle=oracle,
        oracle_budget=args.oracle_budget,
    )

    try:
        for spec in args.binary:
            bid, path = _parse_binary_spec(spec)
            pool = BinaryWorkerPool(
                binary_id=bid,
                binary_path=path,
                workers=args.workers,
                idat_bin=args.idat,
                summaries_path=args.summaries,
            )
            gw.register_pool(pool)
        bound = gw.start(blocking=False)
        print(
            f"[binTracer Gateway] listening on http://{bound[0]}:{bound[1]} "
            f"(binaries={gw.handle_health()['binaries']})",
            flush=True,
        )
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        gw.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
