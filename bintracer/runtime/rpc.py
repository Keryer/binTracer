"""Lightweight NDJSON over TCP RPC server (single-thread safe) and client."""

from __future__ import annotations

import json
import select
import socket
import threading
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple
import uuid


class RpcError(RuntimeError):
    """Application-level error returned by an RPC worker."""

    def __init__(
        self, code: str, message: str, remote_traceback: str = ""
    ) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.remote_traceback = remote_traceback


class NdjsonRpcServer:
    """Strictly single-threaded select-based NDJSON RPC server.

    Safe to run directly on IDA's main thread while serving persistent or
    short-lived TCP connections sequentially.
    """

    def __init__(
        self,
        host: str,
        port: int,
        handler: Callable[[str, Dict[str, Any]], Dict[str, Any]],
    ) -> None:
        self.host = host
        self.port = int(port)
        self.handler = handler
        self._sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self.bound_address: Tuple[str, int] = (self.host, self.port)

    def bind(self) -> Tuple[str, int]:
        if self._sock is not None:
            return self.bound_address
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(32)
        sock.setblocking(False)
        self._sock = sock
        addr = sock.getsockname()
        self.bound_address = (str(addr[0]), int(addr[1]))
        return self.bound_address

    def request_stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def serve_forever(
        self, on_ready: Optional[Callable[[str, int], None]] = None
    ) -> None:
        host, port = self.bind()
        if on_ready is not None:
            on_ready(host, port)

        assert self._sock is not None
        clients: Dict[socket.socket, bytearray] = {}

        try:
            while not self._stop_event.is_set():
                read_list: List[socket.socket] = [self._sock] + list(clients.keys())
                try:
                    readable, _, _ = select.select(read_list, [], [], 0.2)
                except (OSError, ValueError):
                    break

                for s in readable:
                    if s is self._sock:
                        try:
                            conn, _addr = self._sock.accept()
                            conn.setblocking(False)
                            clients[conn] = bytearray()
                        except OSError:
                            continue
                    else:
                        self._drain_client(s, clients)
        finally:
            for cs in list(clients.keys()):
                try:
                    cs.close()
                except OSError:
                    pass
            clients.clear()
            self.close()

    def _drain_client(
        self, conn: socket.socket, clients: Dict[socket.socket, bytearray]
    ) -> None:
        buf = clients.get(conn)
        if buf is None:
            return
        try:
            chunk = conn.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            self._drop_client(conn, clients)
            return

        if not chunk:
            self._drop_client(conn, clients)
            return

        buf.extend(chunk)
        while True:
            nl = buf.find(b"\n")
            if nl < 0:
                break
            line_bytes = bytes(buf[:nl]).strip()
            del buf[: nl + 1]
            if not line_bytes:
                continue
            resp = self._dispatch_line(line_bytes)
            wire = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            try:
                conn.setblocking(True)
                conn.sendall(wire)
                conn.setblocking(False)
            except OSError:
                self._drop_client(conn, clients)
                return
            if self._stop_event.is_set():
                return

    @staticmethod
    def _drop_client(
        conn: socket.socket, clients: Dict[socket.socket, bytearray]
    ) -> None:
        clients.pop(conn, None)
        try:
            conn.close()
        except OSError:
            pass

    def _dispatch_line(self, line_bytes: bytes) -> Dict[str, Any]:
        req_id: Optional[str] = None
        try:
            req = json.loads(line_bytes.decode("utf-8"))
            req_id = req.get("id")
            method = str(req["method"])
            params = req.get("params") or {}
            if not isinstance(params, dict):
                raise ValueError("`params` must be a JSON object.")
            result = self.handler(method, params)
            return {"id": req_id, "ok": True, "result": result}
        except RpcError as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "traceback": exc.remote_traceback,
                },
            }
        except Exception as exc:
            return {
                "id": req_id,
                "ok": False,
                "error": {
                    "code": type(exc).__name__,
                    "message": str(exc),
                    "traceback": traceback.format_exc(),
                },
            }


class NdjsonRpcClient:
    """Thread-safe persistent NDJSON TCP client."""

    def __init__(self, host: str, port: int, timeout: float = 120.0) -> None:
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._rx_buf = bytearray()

    def connect(self) -> None:
        with self._lock:
            self._ensure_connected_locked()

    def _ensure_connected_locked(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self._sock = sock
        self._rx_buf.clear()
        return sock

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._rx_buf.clear()

    def call(
        self, method: str, params: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        req_id = uuid.uuid4().hex
        payload = {
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        wire = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")

        with self._lock:
            sock = self._ensure_connected_locked()
            try:
                sock.sendall(wire)
                line = self._readline_locked(sock)
            except OSError:
                self._close_locked()
                raise

        resp = json.loads(line.decode("utf-8"))
        if not resp.get("ok"):
            err = resp.get("error") or {}
            raise RpcError(
                code=str(err.get("code", "RpcError")),
                message=str(err.get("message", "Unknown RPC error")),
                remote_traceback=str(err.get("traceback", "")),
            )
        result = resp.get("result")
        return result if isinstance(result, dict) else {"value": result}

    def _readline_locked(self, sock: socket.socket) -> bytes:
        while True:
            nl = self._rx_buf.find(b"\n")
            if nl >= 0:
                line = bytes(self._rx_buf[:nl]).strip()
                del self._rx_buf[: nl + 1]
                if line:
                    return line
                continue
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionResetError("RPC server closed connection")
            self._rx_buf.extend(chunk)
