"""Independent byte fixtures for ONNX metadata, without ONNX or a runtime."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from support import cli, ids
from test_http import endpoint


def varint(n):
    encoded = bytearray()
    while n >= 128:
        encoded.append((n & 127) | 128)
        n >>= 7
    return bytes(encoded) + bytes([n])


def number(tag, n):
    return varint(tag << 3) + varint(n)


def head(tag, length):
    return varint((tag << 3) | 2) + varint(length)


def message(tag, payload):
    if isinstance(payload, str):
        payload = payload.encode()
    return head(tag, len(payload)) + payload


def pair(key, value):
    return message(13, message(1, key) + message(2, value))


def external(path, extra=b""):
    return pair("location", path) + extra + number(14, 1)


def model(graph=b"", extra=b""):
    return number(1, 9) + message(7, graph) + extra


def graph_with_gap(length, tail):
    # A large length-delimited payload followed by an independently encoded node.
    data = head(9, length)
    tensor = head(5, len(data) + length) + data
    return number(1, 9) + head(7, len(tensor) + length + len(tail)) + tensor


class GraphTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "folder" / "graph.onnx"
        self.path.parent.mkdir()

    def inspect(self, data, *args, expected=0, directory=False):
        self.path.write_bytes(data)
        return self.scan(self.root if directory else self.path, *args, expected=expected)

    def scan(self, target, *args, expected):
        p = cli("model", "--json", *args, target, expected=expected)
        self.assertNotIn(b"secret-marker", p.stdout + p.stderr)
        return json.loads(p.stdout)["reports"][0]

    def test_inventory_and_external_storage(self):
        data = model(message(5, external("weights.data", pair("offset", "0") + pair("length", "4"))))
        report = self.inspect(data)
        self.assertEqual(ids(report), {"onnx.graph", "onnx.external_only"})
        self.assertEqual(report["sha256"], hashlib.sha256(data).hexdigest())
        self.assertIn("onnx.external_missing", ids(self.inspect(data, expected=1, directory=True)))
        sibling = self.path.with_name("weights.data")
        sibling.write_bytes(b"test")
        self.assertEqual(ids(self.inspect(data, directory=True)), {"onnx.graph"})
        sibling.unlink()
        sibling.symlink_to(self.path)
        self.assertIn("onnx.external_missing", ids(self.inspect(data, expected=1, directory=True)))

    def test_nested_paths_never_followed_or_printed(self):
        with endpoint() as other:
            for path in ["../secret-marker", "x%2Fy", "/tmp/file", "file:///thing", "drive:\\x", "a?b",
                         "foo\\bar", "\x00file", "\u202ef", other.url + "/secret-marker"]:
                attr = message(11, message(5, external(path)))
                node = message(4, "Example") + message(5, attr)
                data = model(message(1, node))
                self.assertIn("onnx.external_path", ids(self.inspect(data, expected=1)))
            self.assertEqual(other.calls, [])

    def test_sparse_function_training_and_attribute_tensors(self):
        tensor = external("../secret-marker")
        sparse = message(1, tensor)
        graph = message(15, sparse)
        for data in [
            model(graph),
            model(extra=message(20, message(2, graph))),
            model(extra=message(25, message(11, message(22, sparse)))),
            model(extra=message(25, message(7, message(4, "Example") + message(5, message(10, tensor))))),
            model(message(1, message(4, "Example") + message(5, message(6, graph)))),
        ]:
            self.assertIn("onnx.external_path", ids(self.inspect(data, expected=1)))

    def test_operators_are_interpreted_in_their_own_fields(self):
        def node(domain):
            return message(1, message(4, "Identity") + message(7, domain))
        standard = node("") + node("ai.onnx") + node("ai.onnx.ml")
        data = model(standard + message(5, message(9, node("secret-marker"))))
        self.assertEqual(ids(self.inspect(data)), {"onnx.graph"})
        self.assertEqual(self.inspect(model(node("com.microsoft")))["status"], "ok")
        marked = self.inspect(model(node("secret-marker")), "--fail-on", "warning", expected=1)
        self.assertEqual(ids(marked), {"onnx.graph", "onnx.custom_domain"})

    def test_incomplete_or_ambiguous_metadata(self):
        for tensor in [pair("location", "file"), number(14, 1), number(14, 2),
                       external("a", pair("location", "b")), external("a", message(9, b"data")),
                       external("a", pair("length", "-1")), external("a", pair("offset", "x")),
                       external("a", pair("length", str(2**63 - 1)) + pair("offset", "10")),
                       external("a", pair("length", "4") * 2), message(13, message(2, "x") * 2)]:
            self.assertEqual(self.inspect(model(message(5, tensor)), expected=1)["status"], "invalid")
        for malformed in [b"", b"\x00", b"\x82" * 20, b"\xff" * 9 + b"\x02", number(1, 1), message(7, b""),
                          model(message(1, b"")), model(message(5, b"\x4a\x01") + message(6, b"x")),
                          model() + message(7, b""), model() + head(20, 2**64 - 1),
                          model(b"\xff" * 10), model(b"\x09\xff"), model(b"\x02\x00"), model(b"\x0b")]:
            self.assertEqual(self.inspect(malformed, expected=1)["status"], "invalid")

    def test_prefixes_depth_and_window_boundary(self):
        data = model(message(1, message(4, "Example")) + message(5, external("test.data")))
        for i in range(len(data)):
            self.assertEqual(self.inspect(data[:i], expected=1)["status"], "invalid")
        nested = b""
        for _ in range(13):
            nested = message(1, message(4, "Example") + message(5, message(6, nested)))
        self.assertIn("limit.onnx", ids(self.inspect(model(nested), expected=2)))
        for delta in [0, 5, 65, 75, 96, 123, 332]:
            graph = message(2, bytes(262144 - delta)) + message(5, external("../" + "a" * 384))
            self.assertIn("onnx.external_path", ids(self.inspect(model(graph), expected=1)))

    def test_sparse_remote_skips_embedded_bytes_and_pins_etag(self):
        tail = message(5, external("../secret-marker"))
        span = 64 * 2**20
        prefix = graph_with_gap(span, tail)
        with endpoint(prefix=prefix, payload_size=span, tail=tail) as srv:
            result = self.scan(srv.url + "/model.onnx", expected=1)
            self.assertEqual(result["scope"], "metadata")
            self.assertIn("onnx.external_path", ids(result))
            self.assertEqual(result["bytes_read"], 262144 + len(tail))
            self.assertEqual(srv.calls, [(0, 262143, None), (len(prefix) + span, srv.size - 1, '"v1"')])
        for mode, finding in [("changed", "http.changed"), ("no-tag", "http.validator")]:
            with endpoint(prefix=prefix, payload_size=span, tail=tail, mode=mode) as srv:
                report = self.scan(srv.url + "/model.onnx", expected=2)
                self.assertIn(finding, ids(report))
                self.assertNotIn("onnx.graph", ids(report))

    def test_small_graph_fits_minimum_remote_budget(self):
        raw = model(message(1, message(4, "Identity")))
        with endpoint(prefix=raw, payload_size=0) as srv:
            result = self.scan(srv.url + "/model.onnx", "--max-model-kib", "64", expected=0)
            self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(srv.calls, [(0, len(raw) - 1, None)])

    def test_limits_and_local_full_digest(self):
        data = model(message(5, message(9, bytes(4 * 2**20))) + message(1, message(4, "Identity")))
        report = self.inspect(data)
        self.assertLess(report["bytes_read"], 300000)
        self.assertIsNone(report["sha256"])
        report = self.inspect(data, "--merkle")
        self.assertEqual(report["scope"], "full")
        self.assertEqual(report["sha256"], hashlib.sha256(data).hexdigest())
        self.assertIsNotNone(report["merkle_sha256"])
        data = model(message(1, message(4, "Identity")) * 100000)
        self.assertIn("limit.onnx", ids(self.inspect(data, "--max-header-mib", "1", expected=2)))
        with endpoint(prefix=data, payload_size=0) as srv:
            result = self.scan(srv.url + "/model.onnx", "--max-header-mib", "1", expected=2)
            self.assertIn("limit.onnx", ids(result))
            self.assertLessEqual(result["bytes_read"], 2**20)
