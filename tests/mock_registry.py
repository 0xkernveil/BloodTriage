"""Offline HTTPS registry. The loopback proxy terminates CONNECT locally.

No DNS override, production endpoint switch or disabled certificate checks.
Only synthetic manifests and a sparse zero-filled file exist on this server.
"""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
from unittest.mock import patch


class Registry(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_CONNECT(self):
        if self.path not in ("huggingface.co:443", "registry.ollama.ai:443"):
            return self.send_error(403)
        self.send_response_only(200)
        self.end_headers()
        self.wfile.flush()
        self.connection.settimeout(4)
        with self.server.tls.wrap_socket(self.connection, server_side=True) as conn:
            Registry(conn, self.client_address, self.server)

    def do_GET(self):
        site = self.headers["Host"]
        requested = self.headers.get("Range")
        self.server.calls.append((site, self.path, requested, self.headers.get("Authorization")))
        item = self.server.pages.get(self.path)
        if item is None:
            return self.send_error(404)
        if isinstance(item, int):
            return self.send_error(item)
        if isinstance(item, tuple):
            prefix, size = item
            m = re.fullmatch(r"bytes=(\d+)-(\d+)", requested or "")
            if not m:
                return self.send_error(400)
            start, end = map(int, m.groups())
            end = min(end, size - 1)
            if start > end or end - start >= 2**21:
                return self.send_error(416)
            body = prefix[start:end + 1].ljust(end - start + 1, b"\x00")
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("ETag", '"fixture"')
        else:
            body = item
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def mock_registry(pages):
    with tempfile.TemporaryDirectory() as tmp:
        cert = Path(tmp, "cert.pem")
        key = Path(tmp, "key.pem")
        conf = Path(tmp, "test.cnf")
        conf.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n"
                        "[ext]\nsubjectAltName=DNS:huggingface.co,DNS:registry.ollama.ai\n"
                        "basicConstraints=critical,CA:FALSE\n")
        subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-config", conf, "-days", "1", "-subj", "/CN=offline fixture",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), Registry) as srv:
            srv.calls = []
            srv.pages = pages
            srv.tls = tls
            proxy = f"http://127.0.0.1:{srv.server_port}"
            thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            try:
                with patch.dict(os.environ, https_proxy=proxy, HTTPS_PROXY=proxy, CURL_CA_BUNDLE=str(cert),
                                ALL_PROXY=proxy, all_proxy=proxy):
                    yield srv
            finally:
                srv.shutdown()
                thread.join(3)
