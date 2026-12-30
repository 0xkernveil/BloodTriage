"""Exercise the native HTTP transport, including responses a range client must reject."""
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from unittest.mock import patch
from pathlib import Path
import re
import struct
import tempfile
import threading
import unittest
from urllib.parse import quote

from support import BINARY, cli, ids, model, text, string


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        srv = self.server
        srv.paths.append(self.path)
        if isinstance(srv.mode, bytes):
            self.wfile.write(srv.mode)
            return
        if srv.observe:
            srv.observe(self.headers)
        if srv.redirect_to:
            self.send_response(302)
            self.send_header("Location", srv.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if srv.mode.isdigit():
            self.send_error(int(srv.mode))
            return
        if self.path.startswith("/redirect"):
            srv.redirects += 1
            self.send_response(302)
            self.send_header("Location", f"/fixture{srv.redirects}?signature=do-not-log")
            self.end_headers()
            return
        match = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if not match:
            self.send_error(400)
            return
        start, stop = map(int, match.groups())
        stop = min(srv.size - 1, stop)
        length = stop - start + 1
        srv.calls.append((start, stop, self.headers.get("If-Range")))
        if start and self.path.startswith("/fixture1?"):
            if srv.mode == "splice":
                self.send_response(302)
                self.send_header("Location", "/fixture2")
                self.end_headers()
                return
            if srv.mode.startswith("expire"):
                self.send_error(401 if srv.mode == "expire-401" else 403)
                return
        if length > 8 * 2**20 or start > stop:
            self.send_error(416)
            return
        body = bytearray(length)
        prefix = srv.prefix
        if self.path.startswith("/fixture2?") and srv.mode == "expire":
            # A second resolution serves another valid model of identical size
            # and ETag, with a different value spanning the range boundary.
            prefix = prefix.replace(b"a" * 70000, b"Z" * 70000)
        for offset, chunk in [(0, prefix), (srv.size - len(srv.tail), srv.tail)]:
            lo, hi = max(start, offset), min(stop + 1, offset + len(chunk))
            if lo < hi:
                body[lo - start:hi - start] = chunk[lo - offset:hi - offset]
        mode = srv.mode
        if mode == "final-redirect":
            # A redirect without Location is the final response, whatever its body says.
            self.send_response(302)
            self.end_headers()
            self.wfile.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/4\r\n\r\nGGUF")
            return
        self.send_response(200 if mode in ("full", "unbounded") else 206)
        if mode == "unbounded":
            self.send_header("Content-Length", str(srv.size))
            self.end_headers()
            return
        total = srv.size
        if mode != "missing":
            self.send_header("Content-Range", f"bytes {start + (mode == 'wrong')}-{stop}/{total}")
        if mode == "short":
            body = body[:-1]
        if mode == "encoding":
            self.send_header("Content-Encoding", "gzip")
        if mode != "no-tag":
            tag = '"v2"' if mode == "changed" and start else '"v1"'
            self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def endpoint(*, prefix=None, payload_size=8 * (1 << 30), tail=b"", mode="ok", tls=None, observe=None, redirect_to=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.observe = observe
        server.redirect_to = redirect_to
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.prefix = prefix or model(count=payload_size // 4)
        server.tail = tail
        server.size = len(server.prefix) + payload_size + len(tail)
        server.mode = mode
        server.calls = []
        server.paths = []
        server.redirects = 0
        server.url = ("https" if tls else "http") + f"://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


class HTTPTests(unittest.TestCase):
    def inspect(self, endpoint, expected=0, path="/fixture", extra=()):
        url = endpoint.url + path + "?token=do-not-log#fragment"
        run = cli("range", "--json", *extra, url, expected=expected)
        self.assertNotIn(b"do-not-log", run.stdout + run.stderr)
        return json.loads(run.stdout)["reports"][0]

    def test_metadata_requires_complete_identity_response(self):
        for extra in (b"Content-Range: bytes 0-1/4", b"Content-Encoding: gzip",
                      b"Content-Encoding: identity\r\nContent-Encoding: gzip"):
            raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + extra + b"\r\n\r\n{}"
            with self.subTest(extra=extra), endpoint(mode=raw) as srv:
                doc = json.loads(cli("model", "--bom", srv.url + "/config.json", expected=2).stdout)
                self.assertFalse(doc["coverage"]["complete_for_selection"])
                self.assertEqual(doc["coverage"]["full_file_hashes"], 0)
                self.assertIsNone(doc["files"][0]["sha256"])
                self.assertIn("http.headers", ids(doc["files"][0]))

    def test_chunked_and_fixed_metadata_budget(self):
        for body in (b"Content-Length: 65537\r\n\r\n",
                     b"Transfer-Encoding: chunked\r\n\r\n10001\r\n" + bytes(65537) + b"\r\n0\r\n\r\n"):
            with self.subTest(header=body[:25]), endpoint(mode=b"HTTP/1.1 200 OK\r\n" + body) as srv:
                doc = json.loads(cli("model", "--bom", "--max-model-kib", "64",
                                     srv.url + "/config.json", expected=2).stdout)
                self.assertIn("limit.bundle_bytes", ids(doc["files"][0]))
                self.assertTrue(doc["coverage"]["budget_exhausted"])
                self.assertFalse(doc["coverage"]["complete_for_selection"])

    def test_interim_headers_counted(self):
        body = model() + bytes(32)
        size = len(body)
        head = (b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                b"HTTP/1.1 206 Partial Content\r\n"
                + f"Content-Length: {size}\r\nContent-Range: bytes 0-{size-1}/{size}\r\n\r\n".encode())
        with endpoint(mode=head + body) as srv:
            transfer = self.inspect(srv)["transfer"]
            self.assertEqual(transfer["response_header_bytes"], len(head))
            self.assertEqual(transfer["body_bytes"], size)

    def test_complete_read_records_digest_even_if_gguf_magic_is_invalid(self):
        raw = b"wrong format"
        with endpoint(prefix=raw, payload_size=0) as srv:
            result = self.inspect(srv, expected=1, path="/bad.gguf")
        self.assertIn("gguf.magic", ids(result))
        self.assertEqual(result["scope"], "full")
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())

    def test_sparse_8gib_with_trailer_and_redirect(self):
        with endpoint(tail=b"MZ demo only") as srv:
            result = self.inspect(srv, path="/redirect")
            self.assertEqual(srv.calls, [(0, 65535, None), (srv.size - 12, srv.size - 1, '"v1"')])
            self.assertEqual(result["bytes_read"], 65548)
            self.assertEqual(result["range_requests"], 2)
            self.assertEqual(result["model"]["trailing_bytes"], 12)
            self.assertEqual(result["model"]["trailing_sample_sha256"], hashlib.sha256(srv.tail).hexdigest())
            self.assertIn("gguf.trailing_magic", ids(result))
            self.assertEqual(result["scope"], "header+trailer")
            self.assertIsNone(result["sha256"])

    def test_signed_redirect_never_writes_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TMPDIR=tmp):
            configs = []

            def observe(_):
                configs.append([(p.stat().st_mode & 0o777, p.read_text()) for p in Path(tmp).iterdir()])

            with endpoint(tail=b"MZ demo only", observe=observe) as srv:
                self.inspect(srv, path="/redirect")
                self.assertTrue(all(not files for files in configs))
                self.assertEqual(srv.paths[-2:], ["/fixture1?signature=do-not-log"] * 2)
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_redirect_limit(self):
        with endpoint() as srv:
            srv.redirect_to = srv.url + "/loop"
            self.assertIn("http.transport", ids(self.inspect(srv, 2)))
            self.assertEqual(len(srv.paths), 6)

    def test_scanner_needs_no_curl(self):
        self.assertNotIn(b"/usr/bin/curl", BINARY.read_bytes())
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, PATH=tmp):
            marker = Path(tmp, "called")
            trap = Path(tmp, "curl")
            trap.write_text("#!/bin/sh\n: > " + str(marker) + "\nexit 1\n")
            trap.chmod(0o700)
            with endpoint() as srv:
                self.inspect(srv)
            self.assertFalse(marker.exists())

    def test_large_header_extends_without_overlapping_body_reads(self):
        prefix = model(count=1 << 31, extra=[text("test.large", "a" * 70000)])
        with endpoint(prefix=prefix) as srv:
            result = self.inspect(srv)
            self.assertEqual(srv.calls, [(0, 65535, None), (65536, 1048575, '"v1"')])
            self.assertEqual(result["bytes_read"], 1048576)
            self.assertEqual(result["status"], "ok")

    def test_small_response_and_no_credentials(self):
        with endpoint(payload_size=32, mode="no-tag") as srv:
            result = self.inspect(srv)
            self.assertEqual(result["sha256"], hashlib.sha256(srv.prefix + bytes(32)).hexdigest())
            self.assertEqual(result["scope"], "full")
            self.assertEqual(result["path"], srv.url + "/fixture")

    def test_sarif_percent_encodes_remote_utf8_without_double_escaping(self):
        with endpoint(tail=b"MZ") as srv:
            path = "/αβγδεζ%20αβγδ.gguf"
            run = cli("range", "--sarif", srv.url + path + "?token=do-not-log")
            results = json.loads(run.stdout)["runs"][0]["results"]
            self.assertTrue(results)
            for result in results:
                uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                self.assertEqual(uri, srv.url + quote(path, safe="/%"))

    def test_non_range_and_bad_range_responses(self):
        for mode, cause in [
            ("full", "http.status"), ("missing", "http.range"), ("wrong", "http.range"),
            ("short", "http.range"), ("encoding", "http.range"), ("unbounded", "http.transport"),
            ("changed", "http.changed"), ("no-tag", "http.validator"),
            ("final-redirect", "http.status"),
        ]:
            with self.subTest(mode=mode), endpoint(mode=mode, tail=b"MZ") as srv:
                report = self.inspect(srv, expected=2)
                self.assertIn(cause, ids(report))
                self.assertEqual(report["status"], "error")
                self.assertIsNone(report["sha256"])
                self.assertLessEqual(len(srv.calls), 2)

    def test_header_budget_and_wrong_magic(self):
        prefix = model(count=1 << 31, extra=[text("test.large", "a" * 1100000)])
        with endpoint(prefix=prefix) as srv:
            report = self.inspect(srv, 2, extra=("--max-header-mib", "1"))
            self.assertEqual(report["bytes_read"], 1 << 20)
            self.assertIn("limit.header", ids(report))
        with endpoint(prefix=b"not a model") as srv:
            self.assertIn("gguf.magic", ids(self.inspect(srv, 1)))
            self.assertEqual(len(srv.calls), 1)

    def test_only_explicit_http_requests(self):
        with endpoint() as srv:
            url = srv.url + "/model?key=do-not-log"
            for args in [("scan", url), ("diff", url, url)]:
                run = cli(*args, expected=2)
                self.assertNotIn(b"do-not-log", run.stdout + run.stderr)
            cli("range", "--full", srv.url, expected=2)
            self.assertFalse(srv.calls)
        for url in ["file:///tmp/x", "ftp://example.invalid", "https://person:token@example.invalid"]:
            result = cli("range", url, expected=2)
            self.assertNotIn(b"person:token", result.stdout + result.stderr)

    def test_explicit_remote_diff_has_two_independent_validators(self):
        prefix = model("new version", count=1 << 31)
        with endpoint() as old, endpoint(prefix=prefix) as new:
            run = cli("diff", "--range", "--json", old.url + "/old?secret=hidden",
                      new.url + "/new?secret=hidden", expected=1)
            self.assertNotIn(b"hidden", run.stdout)
            d = json.loads(run.stdout)
            self.assertIn("gguf.chat_template", {c["kind"] for c in d["changes"]})
            self.assertEqual(len(old.calls), 1)
            self.assertEqual(len(new.calls), 1)

    def test_pinned_location_does_not_follow_a_second_redirect(self):
        for mode, cause in [("ok", None), ("splice", "http.status")]:
            with self.subTest(mode=mode), endpoint(mode=mode, tail=b"MZ") as srv:
                report = self.inspect(srv, 2 if cause else 0, path="/redirect")
                self.assertEqual(srv.redirects, 1)
                self.assertEqual(srv.paths[1:], ["/fixture1?signature=do-not-log"] * 2)
                if cause:
                    self.assertIn(cause, ids(report))

    def test_expired_pinned_url_never_splices_another_object(self):
        # The second range would complete the whole file and produce a mixed SHA.
        prefix = model(count=8, extra=[text("large", "a" * 70000)])
        for mode in ("expire", "expire-401"):
            with self.subTest(mode=mode), endpoint(mode=mode, prefix=prefix, payload_size=32) as srv:
                report = self.inspect(srv, 2, path="/redirect")
                self.assertEqual(srv.redirects, 1)
                self.assertEqual(srv.paths[1:], ["/fixture1?signature=do-not-log"] * 2)
                self.assertEqual(srv.calls[1:], [(65536, srv.size-1, '"v1"')])
                self.assertEqual(report["range_requests"], 2)
                self.assertEqual(report["bytes_read"], 65536)
                self.assertEqual(report["status"], "error")
                self.assertIn("http.status", ids(report))
                self.assertIsNone(report["sha256"])

    def test_model_suffix_must_match_remote_bytes(self):
        safe = struct.pack("<Q", 2) + b"{}"
        for path, prefix, payload, cause in [("/wrong.GGUF", safe, 0, "gguf.magic"),
                                             ("/wrong.safetensors", model(), 32, "safetensors.header")]:
            with self.subTest(path=path), endpoint(prefix=prefix, payload_size=payload) as srv:
                r = self.inspect(srv, 1, path=path)
                self.assertEqual(r["status"], "invalid")
                self.assertIn(cause, ids(r))
                self.assertEqual(len(srv.calls), 1)
        with endpoint(prefix=safe, payload_size=0) as srv:
            cli("range", srv.url + "/ok?file=wrong.gguf#wrong.gguf")

    def test_status_diagnostics(self):
        for mode, message in [("full", "ignored Range"), ("401", "authentication"),
                              ("403", "expired"), ("404", "not found"), ("416", "unsatisfiable")]:
            with self.subTest(mode=mode), endpoint(mode=mode) as srv:
                report = self.inspect(srv, 2)
                self.assertIn("http.status", ids(report))
                self.assertIn(message, report["findings"][0]["message"])

    def test_adaptive_tokenizer_probe(self):
        for n, mib in [(32000, 1), (151936, 6)]:
            tokens = string("tokenizer.ggml.tokens") + struct.pack("<IIQ", 9, 8, n) + string("token") * n
            prefix = model(count=1 << 31, extra=[tokens, text("extra", "x" * (4 << 20 if mib == 6 else 0))])
            with endpoint(prefix=prefix) as srv:
                r = self.inspect(srv)
                self.assertEqual(r["range_requests"], 2)
                self.assertEqual(srv.calls[1], (65536, (mib << 20) - 1, '"v1"'))

    def test_invalid_metadata_skips_trailer(self):
        with endpoint(prefix=model(b"\xff", count=1 << 31), tail=b"MZ") as srv:
            result = self.inspect(srv, 1)
            self.assertIn("gguf.template_encoding", ids(result))
            self.assertEqual(len(srv.calls), 1)

    def test_overlapping_range_completes_digest(self):
        payload = 65504 - len(model())
        tail = b"MZ" + bytes(62)
        with endpoint(prefix=model(count=payload // 4), payload_size=payload, tail=tail) as srv:
            r = self.inspect(srv)
            self.assertEqual(srv.calls[1], (65536, 65567, '"v1"'))
            self.assertEqual(r["scope"], "full")
            self.assertEqual(r["bytes_read"], srv.size)
            self.assertEqual(r["sha256"], hashlib.sha256(srv.prefix + bytes(payload) + tail).hexdigest())
            self.assertEqual(r["model"]["trailing_sample_sha256"], hashlib.sha256(tail).hexdigest())

    def test_multi_url_keeps_order_and_isolates_errors(self):
        with endpoint(tail=b"MZ") as first, endpoint(mode="404") as bad, endpoint() as last:
            urls = [first.url.upper() + "/a", bad.url + "/b", last.url + "/c"]
            run = cli("range", "--json", *urls, expected=2)
            result = json.loads(run.stdout)
            self.assertEqual([r["path"] for r in result["reports"]], urls)
            self.assertEqual(result["summary"]["reports"], 3)
            self.assertEqual(result["summary"]["errors"], 1)
            self.assertEqual(result["summary"]["review"], 1)
            nd = cli("range", "--ndjson", *urls, expected=2)
            self.assertEqual([json.loads(line) for line in nd.stdout.splitlines()], result["reports"])
            self.assertIn(b"3 reports", cli("range", *urls, expected=2).stdout)
            sarif = json.loads(cli("range", "--sarif", *urls, expected=2).stdout)
            self.assertEqual(sarif["runs"][0]["results"][-1]["ruleId"], "http.status")

    @patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:0", "https_proxy": "http://127.0.0.1:0"})
    def test_secret_redaction(self):
        for url in ["HTTPS://example.invalid/a?token=SECRET#frag", "FTP://SECRET@host/a?token=SECRET",
                    "HTTPs:/SECRET@host/p?token=SECRET", "hTTp://SECRET@host/x", "https:///SECRET?x"]:
            for args in [("scan", url), ("range", url), ("diff", "--range", url, "missing")]:
                with self.subTest(args=args):
                    result = cli(*args, "--json", expected=2)
                    self.assertNotIn(b"SECRET", result.stdout + result.stderr)
        for fmt in ["text", "ndjson", "sarif"]:
            result = cli("diff", "--range", "--format", fmt, "FTP://SECRET@host", "HTTP:/a?SECRET", expected=2)
            self.assertNotIn(b"SECRET", result.stdout + result.stderr)

    def test_malformed_uri_never_becomes_a_local_report_path(self):
        for url in ["file:/tmp/a?token=SECRET", "ftp:/user:SECRET@host/a", "//name:SECRET@host/x"]:
            for args in [("scan", url), ("range", url), ("diff", "--range", url, "missing"),
                         ("diff", "--range", "missing", url)]:
                for fmt in ["text", "json", "ndjson", "sarif"]:
                    with self.subTest(args=args, fmt=fmt):
                        result = cli(*args, "--format", fmt, expected=2)
                        self.assertNotIn(b"SECRET", result.stdout + result.stderr)
