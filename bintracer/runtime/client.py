"""Thread-safe Python HTTP Client SDK for the binTracer Gateway."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
from urllib.parse import quote, urlparse
import urllib.request


class BinTracerClientError(RuntimeError):
    """HTTP or Gateway application error returned by `BinTracerClient`."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        message: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(f"HTTP {status_code} [{error_code}]: {message}")
        self.status_code = status_code
        self.error_code = error_code
        self.payload = payload or {}


class BinTracerClient:
    """Thread-safe client for concurrent AI Agents querying `BinTracerGateway`."""

    def __init__(
        self,
        base_url: str,
        default_binary_id: str = "default",
        timeout: float = 120.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.default_binary_id = default_binary_id
        self.timeout = float(timeout)
        hostname = (urlparse(self.base_url).hostname or "").lower()
        if hostname in ("127.0.0.1", "localhost", "::1"):
            self._opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({})
            )
        else:
            self._opener = urllib.request.build_opener()

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = (
            json.dumps(body, ensure_ascii=False).encode("utf-8")
            if body is not None
            else None
        )
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url=url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(raw_err)
            except json.JSONDecodeError:
                err_json = {"error": raw_err}
            raise BinTracerClientError(
                status_code=int(exc.code),
                error_code=str(err_json.get("code", "HTTPError")),
                message=str(err_json.get("error", str(exc))),
                payload=err_json,
            ) from exc

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/health")

    def workers(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/workers")

    def register_binary(
        self,
        binary_id: str,
        binary_path: Optional[str] = None,
        workers: int = 1,
        endpoints: Optional[List[Tuple[str, int]]] = None,
        idat_bin: Optional[str] = None,
        summaries: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "binary_id": binary_id,
            "workers": int(workers),
        }
        if binary_path is not None:
            payload["binary_path"] = binary_path
        if endpoints is not None:
            payload["endpoints"] = [[h, int(p)] for h, p in endpoints]
        if idat_bin is not None:
            payload["idat_bin"] = idat_bin
        if summaries is not None:
            payload["summaries"] = summaries
        return self._request("POST", "/v1/binaries", payload)

    def unregister_binary(self, binary_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/v1/binaries/{quote(binary_id, safe='')}")

    def trace(
        self,
        query: Dict[str, Any],
        binary_id: Optional[str] = None,
        include_markdown: bool = False,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/trace",
            {
                "binary_id": binary_id or self.default_binary_id,
                "query": query,
                "include_markdown": include_markdown,
                "use_cache": use_cache,
            },
        )

    def expand_node(
        self,
        trace_id: str,
        node_id: str,
        extra_depth: int = 1,
        binary_id: Optional[str] = None,
        include_markdown: bool = False,
        use_oracle: bool = True,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/expand",
            {
                "binary_id": binary_id or self.default_binary_id,
                "trace_id": trace_id,
                "node_id": node_id,
                "extra_depth": int(extra_depth),
                "include_markdown": include_markdown,
                "use_oracle": use_oracle,
            },
        )

    def find_sinks(
        self,
        binary_id: Optional[str] = None,
        categories: Optional[List[str]] = None,
        func: Optional[str] = None,
        max_findings: int = 200,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "binary_id": binary_id or self.default_binary_id,
            "max_findings": int(max_findings),
            "use_cache": use_cache,
        }
        if categories is not None:
            payload["categories"] = list(categories)
        if func is not None:
            payload["func"] = func
        return self._request("POST", "/v1/sinks", payload)

    def get_pseudocode(
        self,
        func: Optional[str] = None,
        func_ea: Optional[Any] = None,
        binary_id: Optional[str] = None,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "binary_id": binary_id or self.default_binary_id,
            "use_cache": use_cache,
        }
        if func is not None:
            payload["func"] = func
        if func_ea is not None:
            payload["func_ea"] = func_ea
        return self._request("POST", "/v1/pseudocode", payload)

    def dump_function_ir(
        self,
        func: Optional[str] = None,
        func_ea: Optional[Any] = None,
        binary_id: Optional[str] = None,
        max_blocks: int = 128,
        max_insns_per_block: int = 128,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "binary_id": binary_id or self.default_binary_id,
            "max_blocks": int(max_blocks),
            "max_insns_per_block": int(max_insns_per_block),
            "use_cache": use_cache,
        }
        if func is not None:
            payload["func"] = func
        if func_ea is not None:
            payload["func_ea"] = func_ea
        return self._request("POST", "/v1/ir", payload)

    def register_summary(
        self,
        summary: Dict[str, Any],
        binary_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/summaries/register",
            {
                "binary_id": binary_id or self.default_binary_id,
                "summary": summary,
            },
        )

    def compute_summary(
        self,
        func: Optional[str] = None,
        func_ea: Optional[Any] = None,
        binary_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "binary_id": binary_id or self.default_binary_id,
        }
        if func is not None:
            payload["func"] = func
        if func_ea is not None:
            payload["func_ea"] = func_ea
        return self._request("POST", "/v1/summaries/compute", payload)
