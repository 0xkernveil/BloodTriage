"""Black-box stdio MCP transport tests using real scanner processes and synthetic data."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from mock_registry import mock_registry
from support import BINARY, ROOT, model

SCRIPT = ROOT / "mcp" / "blood_triage_mcp.py"
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


class Client:
    def __init__(self, process):
        self.p = process
        self.serial = 0

    def send(self, message):
        line = message if isinstance(message, bytes) else json.dumps(message).encode()
        self.p.stdin.write(line + b"\n")
        self.p.stdin.flush()

    def read(self):
        if not select.select([self.p.stdout], [], [], 8)[0]:
            raise AssertionError("MCP response timed out")
        line = self.p.stdout.readline()
        assert b"secret-marker" not in line
        return json.loads(line)

    def request(self, method, **params):
        self.serial += 1
        self.send({"jsonrpc": "2.0", "id": self.serial, "method": method, "params": params})
        response = self.read()
        assert response["jsonrpc"] == "2.0" and response["id"] == self.serial
        return response

    def call(self, name, args):
        return self.request("tools/call", name=name, arguments=args)["result"]


@contextmanager
def client(*args, binary=BINARY, initialize=True):
    process = subprocess.Popen([sys.executable, "-I", SCRIPT, "--binary", binary, *args], bufsize=0,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    c = Client(process)
    try:
        if initialize:
            response = c.request("initialize", protocolVersion="2025-11-25", capabilities={})["result"]
            assert response["serverInfo"]["name"] == "blood-triage"
            c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        yield c
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
            assert process.returncode == 0
            assert not process.stderr.read(4096)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()


class McpTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.root = self.work / "allowed"
        self.root.mkdir()
        (self.root / "clean.gguf").write_bytes(model() + bytes(32))
        (self.root / "-review me.gguf").write_bytes(model("secret-marker __globals__") + bytes(32))

    def test_discovery_legacy_and_modern_handshakes(self):
        with client(initialize=False) as c:
            self.assertEqual(c.request("server/discover")["error"]["code"], -32602)
            meta = {**META, "io.modelcontextprotocol/protocolVersion": "unknown"}
            self.assertEqual(c.request("server/discover", _meta=meta)["error"]["code"], -32022)
            modern = c.request("server/discover", _meta=META)["result"]
            self.assertEqual(modern["supportedVersions"], ["2026-07-28", "2025-11-25", "2025-06-18", "2024-11-05"])
            self.assertEqual(modern["resultType"], "complete")
            self.assertIn("io.modelcontextprotocol/serverInfo", modern["_meta"])
            tools = c.request("tools/list", _meta=META)["result"]["tools"]
            self.assertEqual({t["name"] for t in tools}, {"scan_model", "diff_model", "scan_local_path", "verify_lock"})
            self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
            self.assertTrue(all(not t["inputSchema"]["additionalProperties"] for t in tools))
            for version in ("2024-11-05", "2025-06-18", "2025-11-25"):
                init = c.request("initialize", protocolVersion=version)["result"]
                self.assertEqual(init["protocolVersion"], version)
                self.assertEqual(c.request("tools/list")["result"]["tools"], tools)
            self.assertEqual(c.request("ping")["result"], {})
            self.assertEqual(c.request("other")["error"]["code"], -32601)
            self.assertEqual(c.request("tools/call", name="other")["error"]["code"], -32602)

    def test_batch_revision_falls_back_and_batch_is_rejected(self):
        with client(initialize=False) as c:
            init = c.request("initialize", protocolVersion="2025-03-26")["result"]
            self.assertEqual(init["protocolVersion"], "2025-11-25")
            c.send([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in (10, 11)])
            response = c.read()
            self.assertIsNone(response["id"])
            self.assertEqual(response["error"]["code"], -32600)
            self.assertEqual(c.request("ping")["result"], {})

    def test_wire_failures_do_not_corrupt_next_request(self):
        with client() as c:
            for line, code in [(b"{", -32700), (b'{"jsonrpc":"2.0","id":0,"id":1}', -32700),
                               (b"\xff", -32700), (b"[1]", -32600), (b"x" * 70000, -32600)]:
                c.send(line)
                self.assertEqual(c.read()["error"]["code"], code)
            c.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": {}}})
            self.assertEqual(c.request("ping")["result"], {})

    def test_real_scan_binary_diff_policy_and_incomplete(self):
        for d in ("old", "new"):
            (self.root / d).mkdir()
            (self.root / d / "weights.gguf").write_bytes(model() + bytes(32))
        (self.root / "new" / "config.json").write_text('{"trust_remote_code":true}')
        with client("--root", self.root, "--offline") as c:
            value = c.call("scan_local_path", {"path": "-review me.gguf"})
            self.assertFalse(value["isError"])
            report = value["structuredContent"]
            self.assertEqual(report, json.loads(value["content"][0]["text"]))
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["report"]["schema"], "blood-triage/bom/v1")
            binary = c.call("scan_local_path", {"path": "clean.gguf", "kind": "binary"})
            self.assertEqual(binary["structuredContent"]["report"]["schema"], "blood-triage/v1")
            result = c.call("diff_model", {"before": "old", "after": "new"})["structuredContent"]
            self.assertEqual(result["exit_code"], 1)
            self.assertEqual(result["report"]["new_findings"][0]["id"], "model.trust_requested")
            incomplete = c.call("scan_local_path", {"path": "new", "max_files": 1})
            self.assertTrue(incomplete["isError"])
            self.assertEqual(incomplete["structuredContent"]["exit_code"], 2)
            self.assertTrue(c.call("scan_model", {"url": "https://hf.co/o/r"})["isError"])

    def test_local_root_and_argument_boundaries(self):
        (self.root / "symlink").symlink_to(self.work)
        with client() as c:
            self.assertTrue(c.call("scan_local_path", {"path": str(self.root)})["isError"])
        with client("--root", self.root) as c:
            for value in ("../", "..", "/", str(self.work), "symlink/allowed", "file:///test",
                          "https://hf.co/o/r", "\x00", "--help", None, [], {}, 0):
                self.assertTrue(c.call("scan_local_path", {"path": value})["isError"])
            for args in [{}, {"path": "clean.gguf", "binary": "other"}, {"path": ".", "max_files": True},
                         {"path": ".", "fail_on": []}, {"path": ".", "kind": "shell"},
                         {"path": ".", "max_files": 129}, {"path": ".", "max_files": 0}]:
                self.assertTrue(c.call("scan_local_path", args)["isError"])
            self.assertTrue(c.call("diff_model", {"before": "clean.gguf", "after": "../"})["isError"])
            self.assertEqual(c.request("ping")["result"], {})

    def test_untrusted_or_local_byte_budgets_are_refused(self):
        with client("--root", self.root) as c:
            for n in (63, 98305, "512", True, 128.0, {}, None):
                body = c.call("diff_model", {"before": "clean.gguf", "after": "clean.gguf", "max_model_kib": n})
                self.assertTrue(body["isError"])
                self.assertIn("byte budget", body["content"][0]["text"])
            self.assertTrue(c.call("scan_local_path", {"path": "clean.gguf", "max_model_kib": 65})["isError"])

    def test_rejects_non_registry_destinations_and_secrets(self):
        with client() as c:
            for url in ("http://127.0.0.1/x", "https://[::1]/m", "https://example.com/a.gguf",
                        "https://user:secret-marker@hf.co/a/b", "https://hf.co:443/a/b", "https://hf.co/../r",
                        "https://hf.co/a/b?token=secret-marker", "https://huggingface.co.other.org/a/b",
                        "https://hf.co/a/b/tree/v1/%2e%2e", "https://hf.co/a/b/resolve/v1/a%2Fb.gguf",
                        "https://ollama.com/a/b#secret-marker", "https://hf.co/api/models", "file:///x", "--help"):
                self.assertTrue(c.call("scan_model", {"url": url})["isError"])

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_registry_and_mixed_diff_without_credentials(self):
        rev = "c" * 40
        raw = (self.root / "clean.gguf").read_bytes()
        manifest = json.dumps({"sha": rev, "siblings": [{"rfilename": "clean.gguf"}]}).encode()
        pages = {"/api/models/o/r/revision/stable?expand=sha&expand=siblings": manifest,
                 "/api/models/o/r/revision/stable?blobs=true": manifest,
                 f"/o/r/resolve/{rev}/clean.gguf": (raw, len(raw))}
        with mock_registry(pages) as srv, patch.dict(os.environ, HF_TOKEN="secret-marker", NO_PROXY="", no_proxy=""):
            with client("--root", self.root) as c:
                url = "https://hf.co/o/r@stable"
                result = c.request("tools/call", _meta=META, name="scan_model", arguments={"url": url})["result"]
                self.assertEqual(result["structuredContent"]["report"]["revision"], rev)
                result = c.call("diff_model", {"before": "clean.gguf", "after": url})["structuredContent"]
                self.assertEqual(result["exit_code"], 0)
                self.assertFalse(result["report"]["changed"])
                self.assertTrue(all(call[3] is None for call in srv.calls))
                self.assertEqual(len(srv.calls), 4)
                budget = c.call("scan_model", {"url": url, "max_model_kib": 64})
                self.assertTrue(budget["isError"])
                bom = budget["structuredContent"]["report"]
                self.assertEqual(bom["limits"]["remote_bundle_bytes"], 65536)
                self.assertTrue(bom["coverage"]["budget_exhausted"])
                diff = c.call("diff_model", {"before": "clean.gguf", "after": url, "max_model_kib": 64})
                self.assertEqual(diff["structuredContent"]["exit_code"], 2)
                self.assertFalse(diff["structuredContent"]["report"]["comparable"])
                self.assertEqual(len(srv.calls), 6)

    def stub(self, script):
        executable = self.work / "test-scanner"
        executable.write_text(f"#!{sys.executable}\n" + script)
        executable.chmod(0o700)
        return executable

    def test_output_limits_and_private_diagnostics(self):
        for script, phrase in [("print('x' * 2200000)", "2 MiB"),
                               ("print('secret-marker')", "invalid JSON"),
                               ("import sys\nprint('secret-marker',file=sys.stderr)\nsys.exit(5)", "unexpectedly")]:
            with client("--root", self.root, binary=self.stub(script)) as c:
                response = c.call("scan_local_path", {"path": "clean.gguf"})
                self.assertTrue(response["isError"])
                self.assertIn(phrase, response["content"][0]["text"])

    def test_timeout_after_scanner_closes_output(self):
        sleeper = self.stub("import os,time\nos.close(1)\ntime.sleep(10)\n")
        with client("--root", self.root, "--timeout", "1", binary=sleeper) as c:
            response = c.call("scan_local_path", {"path": "clean.gguf"})
            self.assertTrue(response["isError"])
            self.assertIn("timed out", response["content"][0]["text"])
            self.assertEqual(c.request("ping")["result"], {})

    def test_timeout_reaps_child(self):
        pid = self.work / "started"
        sleeper = self.stub(f"import os,time,pathlib\npathlib.Path({str(pid)!r}).write_text(str(os.getpid()))\n"
                            "time.sleep(10)\n")
        with client("--root", self.root, "--timeout", "1", binary=sleeper) as c:
            result = c.call("scan_local_path", {"path": "clean.gguf"})
            self.assertIn("timed out", result["content"][0]["text"])
            self.assertRaises(ProcessLookupError, os.kill, int(pid.read_text()), 0)

    def test_cancellation_reaps_child(self):
        self.check_cancellation(close_stdout=False)

    def test_cancellation_after_scanner_closes_output(self):
        self.check_cancellation(close_stdout=True)

    def check_cancellation(self, close_stdout):
        pid = self.work / "started"
        sleeper = self.stub(f"""import os, pathlib, time
pid = pathlib.Path({str(pid)!r})
tmp = pid.with_suffix(".tmp")
tmp.write_text(str(os.getpid()))
if {close_stdout}:
    os.close(1)
tmp.rename(pid)
time.sleep(10)
""")
        # Neither the scanner timeout nor a normal exit can satisfy the reap deadline.
        with client("--root", self.root, "--timeout", "15", binary=sleeper) as c:
            c.send({"jsonrpc": "2.0", "id": "cancel", "method": "tools/call",
                    "params": {"name": "scan_local_path", "arguments": {"path": "clean.gguf"}}})
            deadline = time.monotonic() + 2
            while not pid.exists() and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertTrue(pid.exists())
            child = int(pid.read_text())
            os.kill(child, 0)
            c.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "cancel"}})
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(.02)
            self.assertRaises(ProcessLookupError, os.kill, child, 0)
            self.assertEqual(c.request("ping")["result"], {})
