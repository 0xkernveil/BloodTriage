"""A local read-only origin for reproducible Range tests. No internet in timed calls."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading
import time


class RangeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, fmt, *args):
        pass

    def do_HEAD(self):
        self.respond(False)

    def do_GET(self):
        self.respond(True)

    def respond(self, send):
        srv = self.server
        if self.path != "/model.gguf":
            self.send_error(404)
            return
        total = srv.model.stat().st_size
        lo, hi = 0, total - 1
        interval = self.headers.get("Range")
        if interval:
            match = re.fullmatch(r"bytes=(\d+)-(\d*)", interval)
            if not match:
                self.send_error(416)
                return
            lo, stop = match.groups()
            lo, hi = int(lo), min(hi, int(stop) if stop else hi)
            if hi < lo:
                self.send_error(416)
                return
        if send and hi - lo + 1 > 32 << 20:
            self.send_error(413, "request over 32 MiB")
            return
        srv.calls.append({"method": self.command, "first": lo, "last": hi,
                          "bytes": hi-lo+1 if send else 0,
                          "if_range": self.headers.get("If-Range") is not None})
        if srv.delay_ms:
            time.sleep(srv.delay_ms / 1000)
        self.send_response(206 if interval else 200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("ETag", '"bench-1"')
        self.send_header("Content-Length", str(hi - lo + 1))
        if interval:
            self.send_header("Content-Range", f"bytes {lo}-{hi}/{total}")
        self.end_headers()
        if send:
            with srv.model.open("rb") as f:
                f.seek(lo)
                body = f.read(hi - lo + 1)
                if not srv.mib_s:
                    self.wfile.write(body)
                    return
                # Pace cumulative body bytes, without accumulating per-sleep jitter.
                started = time.monotonic()
                chunk = 128 << 10
                for pos in range(0, len(body), chunk):
                    end = min(len(body), pos + chunk)
                    due = started + end / (srv.mib_s * 1024**2)
                    if due > time.monotonic():
                        time.sleep(max(0, due - time.monotonic()))
                    self.wfile.write(body[pos:end])


@contextmanager
def origin(model, delay_ms, mib_s=0):
    with ThreadingHTTPServer(("127.0.0.1", 0), RangeHandler) as server:
        server.model = model
        server.delay_ms = delay_ms
        server.mib_s = mib_s
        server.calls = []
        server.url = f"http://127.0.0.1:{server.server_port}/model.gguf"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)
