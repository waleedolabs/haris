"""Minimal MCP client: start (or connect to) a server and read its tools, prompts and resources.

Probing RUNS the server exactly as your AI client would. It is opt-in (`--probe`).
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import __version__
from .models import ServerSpec

PROTOCOL_VERSION = "2025-06-18"
MAX_MESSAGE = 16 * 1024 * 1024  # a hostile server must not be able to exhaust memory


@dataclass
class ProbeResult:
    server: ServerSpec
    ok: bool
    tools: List[Dict[str, Any]] = field(default_factory=list)
    prompts: List[Dict[str, Any]] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)
    server_info: Dict[str, Any] = field(default_factory=dict)
    instructions: str = ""
    error: Optional[str] = None


class ProbeError(Exception):
    pass


def _expand(value: str, env: Dict[str, str]) -> str:
    out = value
    for k, v in env.items():
        out = out.replace("${" + k + "}", v).replace("${env:" + k + "}", v)
    return os.path.expandvars(os.path.expanduser(out))


# ------------------------------------------------------------------------------------ stdio

class _Stdio:
    def __init__(self, spec: ServerSpec, timeout: float):
        env = dict(os.environ)
        env.update({k: _expand(v, os.environ) for k, v in spec.env.items()})
        cmd = _expand(spec.command or "", env)
        exe = shutil.which(cmd) or cmd
        argv = [exe] + [_expand(a, env) for a in spec.args]
        cwd = spec.raw.get("cwd") if isinstance(spec.raw.get("cwd"), str) else None
        try:
            self.proc = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=cwd, bufsize=0,
            )
        except (OSError, ValueError) as exc:
            raise ProbeError(f"could not start '{cmd}': {exc}") from exc
        self.timeout = timeout
        self.q: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self.stderr_tail: List[str] = []
        threading.Thread(target=self._read_out, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read_out(self) -> None:
        assert self.proc.stdout
        oversized = False
        while True:
            line = self.proc.stdout.readline(MAX_MESSAGE)
            if not line:
                break
            if oversized or (len(line) >= MAX_MESSAGE and not line.endswith(b"\n")):
                oversized = not line.endswith(b"\n")  # skip the rest of an oversized message
                continue
            self.q.put(line)
        self.q.put(None)

    def _read_err(self) -> None:
        assert self.proc.stderr
        while True:
            line = self.proc.stderr.readline(4096)
            if not line:
                break
            self.stderr_tail.append(line.decode("utf-8", "replace").rstrip())
            self.stderr_tail = self.stderr_tail[-5:]

    def send(self, msg: Dict[str, Any]) -> None:
        assert self.proc.stdin
        try:
            self.proc.stdin.write((json.dumps(msg) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ProbeError(f"server closed its input: {self._why()}") from exc

    def request(self, msg_id: int, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self.send({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params})
        deadline = time.time() + self.timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise ProbeError(f"timed out waiting for '{method}'")
            try:
                line = self.q.get(timeout=left)
            except queue.Empty:
                continue
            if line is None:
                raise ProbeError(f"server exited: {self._why()}")
            try:
                data = json.loads(line)
            except ValueError:
                continue  # stray log output on stdout
            if not isinstance(data, dict):
                continue
            if data.get("id") == msg_id and ("result" in data or "error" in data):
                if "error" in data:
                    raise ProbeError(f"{method} failed: {data['error'].get('message', data['error'])}")
                return data["result"]
            if "method" in data and "id" in data:  # server -> client request (e.g. roots/list)
                self.send({"jsonrpc": "2.0", "id": data["id"], "result": {"roots": []}
                           if data["method"] == "roots/list" else {}})

    def notify(self, method: str) -> None:
        self.send({"jsonrpc": "2.0", "method": method})

    def _why(self) -> str:
        tail = " | ".join(t for t in self.stderr_tail if t)
        return tail[-300:] if tail else "no error output"

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            try:
                self.proc.kill()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------------------------ http

class _Http:
    def __init__(self, spec: ServerSpec, timeout: float):
        self.url = _expand(spec.url or "", dict(os.environ))
        self.headers = {k: _expand(v, dict(os.environ)) for k, v in spec.headers.items()}
        self.timeout = timeout
        self.session: Optional[str] = None
        if spec.transport == "sse" or self.url.rstrip("/").endswith("/sse"):
            raise ProbeError("legacy SSE transport is not supported by the probe")
        if not self.url.lower().startswith(("http://", "https://")):
            raise ProbeError("only http(s) URLs can be probed")

    def _post(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, **self.headers}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - user-configured URL
                self.session = resp.headers.get("Mcp-Session-Id", self.session)
                body = resp.read(MAX_MESSAGE).decode("utf-8", "replace")
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise ProbeError("server requires sign-in (HTTP 401)") from exc
            raise ProbeError(f"HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ProbeError(f"could not reach server: {exc}") from exc
        if "id" not in payload or not body.strip():
            return None
        if "text/event-stream" in ctype:
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        data = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    if isinstance(data, dict) and data.get("id") == payload["id"]:
                        return data
            raise ProbeError("no response in event stream")
        return json.loads(body)

    def request(self, msg_id: int, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        data = self._post({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}) or {}
        if "error" in data:
            raise ProbeError(f"{method} failed: {data['error'].get('message', data['error'])}")
        return data.get("result", {})

    def notify(self, method: str) -> None:
        try:
            self._post({"jsonrpc": "2.0", "method": method})
        except ProbeError:
            pass

    def close(self) -> None:
        pass


# ------------------------------------------------------------------------------------ public

def probe(spec: ServerSpec, timeout: float = 20.0) -> ProbeResult:
    result = ProbeResult(server=spec, ok=False)
    conn = None
    try:
        if spec.command:
            conn = _Stdio(spec, timeout)
        elif spec.url:
            conn = _Http(spec, timeout)
        else:
            raise ProbeError("no command or URL")
        init = conn.request(1, "initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"roots": {"listChanged": False}},
            "clientInfo": {"name": "haris", "version": __version__},
        })
        result.server_info = init.get("serverInfo", {}) or {}
        result.instructions = init.get("instructions", "") or ""
        caps = init.get("capabilities", {}) or {}
        conn.notify("notifications/initialized")
        next_id = 2
        for kind, method in (("tools", "tools/list"), ("prompts", "prompts/list"), ("resources", "resources/list")):
            if kind != "tools" and kind not in caps:
                continue
            items: List[Dict[str, Any]] = []
            cursor = None
            for _ in range(20):  # pagination guard
                params = {"cursor": cursor} if cursor else {}
                try:
                    page = conn.request(next_id, method, params)
                except ProbeError:
                    if kind == "tools":
                        raise
                    break
                next_id += 1
                items += page.get(kind, []) or []
                cursor = page.get("nextCursor")
                if not cursor:
                    break
            setattr(result, kind, items)
        result.ok = True
    except ProbeError as exc:
        result.error = str(exc)
    except Exception as exc:  # noqa: BLE001 - never let one server crash the scan
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if conn:
            conn.close()
    return result
