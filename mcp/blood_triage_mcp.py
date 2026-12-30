#!/usr/bin/env python3
"""Read-only Blood Triage tools over newline-delimited JSON-RPC. Python 3.10+."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from targets import input_text, local_path, model_url, scanner_env  # noqa: E402

SERVER = {"name": "blood-triage", "version": "0.5.0"}
MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2024-11-05")
META = "io.modelcontextprotocol/"
MAX_LINE = 65536
MAX_OUTPUT = 2 * 1024 * 1024
MAX_PENDING = 8
CAPABILITIES = {"tools": {"listChanged": False}}
POLICY = {
    "fail_on": {"type": "string", "enum": ["info", "warning", "error"], "default": "warning"},
    "max_files": {"type": "integer", "minimum": 1, "maximum": 128, "default": 16},
}
BUDGET = {"type": "integer", "minimum": 64, "maximum": 98304, "default": 98304,
          "description": "HTTP response body budget in KiB per remote input"}
LINK = {"type": "string", "maxLength": 4096, "description": "Public HTTPS Hugging Face or Ollama model link"}
OPERAND = {"type": "string", "maxLength": 4096, "description": "Model link, including URL@revision, or path below --root"}


def tool(name, description, required, props):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "required": required, "properties": {**POLICY, **props},
                            "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False,
                            "openWorldHint": name != "scan_local_path"}}


TOOLS = [
    tool("scan_model", "Preflight a public model and return a Model Security BOM. No inference or code loading.",
         ["url"], {"url": LINK, "max_model_kib": BUDGET}),
    tool("diff_model", "Compare two model packages. Report new and resolved findings and coverage.",
         ["before", "after"], {"before": OPERAND, "after": OPERAND, "max_model_kib": BUDGET}),
    tool("verify_lock", "Check a model lockfile below --root and enforce its policy, pins and digests.",
         ["path"], {"path": {"type": "string", "maxLength": 4096}, "max_model_kib": BUDGET,
                    "fail_on": {"type": "string", "enum": ["warning", "error"], "default": "warning"}}),
    tool("scan_local_path", "Statically scan a model package or release binary below the configured root.",
         ["path"], {"path": {"type": "string", "maxLength": 4096},
                    "kind": {"type": "string", "enum": ["model", "binary"], "default": "model"}}),
]


class ToolError(Exception):
    """Only locally defined messages without input values may reach the client."""


def command(config, name, args):
    schema = next(t["inputSchema"] for t in TOOLS if t["name"] == name)
    if not isinstance(args, dict) or set(args) - schema["properties"].keys() or not all(k in args for k in schema["required"]):
        raise ToolError("Missing or unexpected tool arguments")
    files = args.get("max_files", 16)
    level = args.get("fail_on", "warning")
    if type(files) is not int or not 1 <= files <= 128 or level not in POLICY["fail_on"]["enum"]:
        raise ToolError("Invalid file budget or severity")
    flags = ["--fail-on", level]
    limits = ["--max-model-files", str(files)]
    if "max_model_kib" in args:
        cap = args["max_model_kib"]
        if type(cap) is not int or not BUDGET["minimum"] <= cap <= BUDGET["maximum"]:
            raise ToolError("Invalid remote byte budget")
        limits += ["--max-model-kib", str(cap)]

    def remote(url):
        if config.offline:
            raise ToolError("Network tools are disabled")
        return model_url(url)

    def local(value):
        return str(local_path(value, config.root))

    def operand(value):
        return remote(value) if "://" in input_text(value) else local(value)

    try:
        if name == "scan_model":
            return [config.binary, "model", "--bom", *flags, *limits, remote(args["url"])]
        if name == "diff_model":
            return [config.binary, "diff-model", "--json", *flags, *limits,
                    operand(args["before"]), operand(args["after"])]
        path = local(args["path"])
        if name == "verify_lock":
            if level == "info" or not Path(path).is_file():
                raise ToolError("Expected a regular lockfile and fail_on warning or error")
            offline = ["--offline"] if config.offline else []
            return [config.binary, "verify-lock", "--json", *offline, *flags, *limits, "--", path]
        if args.get("kind", "model") == "binary":
            if "max_files" in args:
                raise ToolError("max_files applies only to model packages")
            return [config.binary, "scan", "--json", *flags, "--", path]
        if args.get("kind", "model") != "model":
            raise ToolError("Expected kind model or binary")
        return [config.binary, "model", "--bom", *flags, *limits, "--", path]
    except (OSError, ValueError, RuntimeError):
        raise ToolError("Invalid public model link or inaccessible path. Check the URL and the server's --root.") from None


def terminate(proc):
    # Isolate the scanner so cancellation can terminate the entire operation.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def run_scanner(cmd, timeout, cancelled):
    if cancelled.is_set():
        raise ToolError("Cancelled")
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=scanner_env(), start_new_session=True)
    data = bytearray()
    try:
        with proc.stdout, selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while True:
                if cancelled.is_set():
                    raise ToolError("Cancelled")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ToolError("Scan timed out. Narrow the selection or increase --timeout.")
                if not selector.select(min(0.1, remaining)):
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_OUTPUT:
                    raise ToolError("Report exceeds 2 MiB. Narrow the selection.")
        # A scanner may close stdout before exiting. Keep the same deadline
        # and cancellation behavior while waiting for its exit status.
        while True:
            if cancelled.is_set():
                raise ToolError("Cancelled")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ToolError("Scan timed out. Narrow the selection or increase --timeout.")
            try:
                status = proc.wait(timeout=min(0.1, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        if proc.poll() is None:
            terminate(proc)
    if status not in (0, 1, 2):
        raise ToolError("Scanner terminated unexpectedly")
    report = json.loads(data)
    if not isinstance(report, dict) or report.get("schema") not in {
            "blood-triage/bom/v1", "blood-triage/diff-model/v1", "blood-triage/verify-lock/v1", "blood-triage/v1"}:
        raise ToolError("Expected a supported Blood Triage JSON report")
    return {"exit_code": status, "report": report}


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Non-JSON numeric constant")


class Server:
    def __init__(self, config, pool):
        self.config = config
        self.pool = pool
        self.legacy = None
        self.pending = {}
        self.idle = threading.Event()
        self.idle.set()
        self.lock = threading.RLock()

    def send(self, ident, **payload):
        with self.lock:
            sys.stdout.write(encode({"jsonrpc": "2.0", "id": ident, **payload}) + "\n")
            sys.stdout.flush()

    def error(self, ident, code, message, **extra):
        self.send(ident, error={"code": code, "message": message, **extra})

    def result(self, ident, version, result):
        if version == MODERN:
            result = {**result, "resultType": "complete", "_meta": {META + "serverInfo": SERVER}}
        self.send(ident, result=result)

    def call(self, ident, version, name, args, cancelled):
        try:
            cmd = command(self.config, name, args)
            value = run_scanner(cmd, self.config.timeout, cancelled)
            response = {"isError": value["exit_code"] == 2, "content": [{"type": "text", "text": encode(value)}]}
            if version != "2024-11-05":
                response["structuredContent"] = value
        except (ToolError, ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
            text = str(exc) if isinstance(exc, ToolError) else "Scanner unavailable or invalid JSON output"
            response = {"isError": True, "content": [{"type": "text", "text": text}]}
        with self.lock:
            self.pending.pop(ident, None)
            if not self.pending:
                self.idle.set()
            if not cancelled.is_set():
                self.result(ident, version, response)

    def handle(self, request):
        if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or
                not isinstance(request.get("method"), str)):
            return self.error(None, -32600, "Invalid Request")
        ident = request.get("id")
        method = request["method"]
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/cancelled" and isinstance(params, dict):
                key = params.get("requestId")
                with self.lock:
                    if type(key) in (str, int) and key in self.pending:
                        self.pending[key].set()
            return
        if type(ident) not in (int, str):
            return self.error(None, -32600, "Invalid request ID")
        with self.lock:
            if ident in self.pending:
                return self.error(ident, -32600, "Duplicate active request ID")
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return self.error(ident, -32602, "Invalid params")
        if method == "initialize":
            version = params.get("protocolVersion")
            self.legacy = version if version in LEGACY else LEGACY[0]
            return self.result(ident, self.legacy, {"protocolVersion": self.legacy, "serverInfo": SERVER,
                                                   "capabilities": CAPABILITIES})
        meta = params.get("_meta", {})
        if META + "protocolVersion" in meta or method == "server/discover" or not self.legacy:
            version = meta.get(META + "protocolVersion")
            if not isinstance(version, str) or not isinstance(meta.get(META + "clientCapabilities"), dict):
                return self.error(ident, -32602, "Supply MCP request metadata or initialize a legacy session")
            if version != MODERN:
                return self.error(ident, -32022, "Unsupported protocol version",
                                  data={"supported": [MODERN, *LEGACY], "requested": version})
        else:
            version = self.legacy
        if method == "server/discover":
            return self.result(ident, version, {"supportedVersions": [MODERN, *LEGACY], "capabilities": CAPABILITIES})
        if method == "ping":
            return self.result(ident, version, {})
        if method == "tools/list":
            return self.result(ident, version, {"tools": TOOLS})
        if method != "tools/call":
            return self.error(ident, -32601, "Method not found")
        name = params.get("name")
        if name not in [tool["name"] for tool in TOOLS]:
            return self.error(ident, -32602, "Unknown tool")
        with self.lock:
            if len(self.pending) >= MAX_PENDING:
                return self.result(ident, version, {"isError": True, "content": [
                    {"type": "text", "text": "Queue full. Try again after a scan finishes."}]})
            cancelled = threading.Event()
            self.idle.clear()
            self.pending[ident] = cancelled
            self.pool.submit(self.call, ident, version, name, params.get("arguments", {}), cancelled)

    def serve(self, source):
        while line := source.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = source.readline(MAX_LINE + 1)
                self.error(None, -32600, "Request exceeds 64 KiB")
                continue
            try:
                request = json.loads(line.decode("utf-8"), object_pairs_hook=reject_duplicates,
                                     parse_constant=reject_constant)
            except (ValueError, RecursionError):
                self.error(None, -32700, "Parse error")
                continue
            self.handle(request)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=HERE.parent / "build" / "blood-triage")
    parser.add_argument("--root", type=Path, help="Enable local inspection only below this trusted directory")
    parser.add_argument("--offline", action="store_true", help="Deny all network tools")
    parser.add_argument("--timeout", type=int, default=120, help="Scanner time limit in seconds (1–600)")
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if args.root is not None:
        args.root = args.root.resolve()
        if not args.root.is_dir() or args.root == args.root.parent:
            parser.error("--root must be an existing directory other than the filesystem root")
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    with ThreadPoolExecutor(max_workers=1) as pool:
        server = Server(args, pool)
        try:
            server.serve(sys.stdin.buffer)
            # Finish a bounded, already buffered response on EOF. A client
            # disconnect must not leave network scans running indefinitely.
            server.idle.wait(timeout=1.5)
        except (KeyboardInterrupt, BrokenPipeError):
            pass
        finally:
            with server.lock:
                for cancelled in server.pending.values():
                    cancelled.set()


if __name__ == "__main__":
    main()
