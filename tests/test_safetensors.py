"""Independent Safetensors wire fixtures, including packed and empty tensors."""
import hashlib
import io
import tarfile
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from support import cli, ids, one, scan
from test_gguf import root
from test_http import endpoint


def entry(dtype="U8", shape=(1,), offsets=(0, 1)):
    return dict(dtype=dtype, shape=shape, data_offsets=offsets)


def wire(header):
    raw = header if isinstance(header, bytes) else json.dumps(header, separators=(",", ":")).encode()
    return struct.pack("<Q", len(raw)) + raw


class SafetensorsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "model.SAFETENSORS"

    def test_digest_histogram_scalars_padding_and_reordered_ranges(self):
        metadata = {"key": "opaque"}
        blob = wire({"__metadata__": metadata, "z": entry("F16", [2], [1, 5]),
                     "b": entry("U8", [], [0, 1]), "x": entry("F16", [0], [1, 1])})
        path = self.base / "model"
        path.write_bytes(blob + bytes(5))
        r = one(path)
        self.assertEqual(r["format"], "Safetensors")
        m = r["model"]
        self.assertEqual(m["version"], 0)
        self.assertEqual(m["tensor_types"], [{"name": "F16", "count": 2, "bytes": 4},
                                             {"name": "U8", "count": 1, "bytes": 1}])
        self.assertEqual(m["header_sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(m["tensor_table_sha256"], hashlib.sha256(blob[8:]).hexdigest())
        self.assertEqual(m["metadata_sha256"], hashlib.sha256(wire(metadata)[8:]).hexdigest())
        self.assertEqual(m["data_offset"], len(blob))
        self.assertEqual(m["expected_size"], len(blob)+5)
        self.assertIn(b"Safetensors  3 tensors  1 metadata", cli(path).stdout)

    def test_dtypes(self):
        for names, width in [("BOOL U8 I8 F8_E5M2 F8_E4M3 F8_E8M0 F8_E4M3FNUZ F8_E5M2FNUZ", 8), ("I16 U16 F16 BF16", 16),
                             ("I32 U32 F32", 32), ("I64 U64 F64 C64", 64),
                             ("F4 U4", 4), ("F6_E2M3 F6_E3M2", 6)]:
            for tag in names.split():
                with self.subTest(tag=tag):
                    self.path.write_bytes(wire({"t": entry(tag, [8], [0, width])}) + bytes(width))
                    self.assertEqual(one(self.path)["model"]["tensor_types"][0]["bytes"], width)

    def test_malformed_headers(self):
        for data in [b"bad", bytes(8), struct.pack("<Q", 100000001), wire(b'{"\xff":{}}'),
                     wire(b" {}"), wire(b"{}\t"), wire(b"{}{}"), wire(b'{"__metadata__":[]}'),
                     wire(b'{"__metadata__":{"x":2}}'), wire({"x"*4097: entry()}),
                     wire(br'{"__metadata__":{},"\u005f_metadata__":{}}'),
                     wire(b'{"a":{"shape":[],"dtype":"U8","dtype":"I8","data_offsets":[0,1]}}'),
                     *[wire({"t": bad}) for bad in [
                         entry("FLOAT"), entry(shape=[-1]), entry(shape=[1]*65), entry(shape=[1.0]),
                         entry(shape=[2**63, 2]), entry(shape=[2**64]), entry("F64", [2**63]),
                         entry("U4"), entry("F6_E3M2"), entry(offsets=[1, 0]), entry(offsets=[0]),
                         entry(offsets=[0, 1, 2]), entry(offsets=[0, 2]), {"shape": []}]]]:
            with self.subTest(data=data[:80]):
                self.path.write_bytes(data)
                r = one(self.path, expected=1)
                self.assertIn("safetensors.header", ids(r))
                self.assertIsNone(r["model"])

    def test_zero_dimension_does_not_mask_overflow(self):
        for shape in [[2**64-1, 2, 0], [0, 2**64-1], [2**61, 0]]:
            self.path.write_bytes(wire({"t": entry(shape=shape, offsets=[0, 0])}))
            self.assertEqual(one(self.path, expected=1)["status"], "invalid")
        self.path.write_bytes(wire({"t": entry("U4", [0, 3], [0, 0])}))
        self.assertEqual(one(self.path)["status"], "ok")

    def test_decoded_key_uniqueness_and_surrogates(self):
        empty = json.dumps(entry(shape=[0], offsets=[0, 0])).encode()
        for header in [br'{"__metadata__":{"a":"x","a":"y"}}',
                       br'{"__metadata__":{"a":"x","\u0061":"y"}}',
                       br'{"a":%s,"\u0061":%s}' % (empty, empty),
                       br'{"\ud800":%s}' % empty,
                       br'{"__metadata__":{"x":"\ud800"}}',
                       br'{"__metadata__":{"\udfff":"x"}}',
                       br'{"__metadata__":{"\ud83d\ude00":"x","' + "😀".encode() + b'":"y"}}']:
            with self.subTest(header=header):
                self.path.write_bytes(wire(header))
                r = one(self.path, expected=1)
                self.assertEqual(r["status"], "invalid")
                self.assertIn("safetensors.header", ids(r))
        self.path.write_bytes(wire(br'{"__metadata__":{"\ud83d\ude00":"\\ud800"}}'))
        self.assertEqual(one(self.path)["status"], "ok")

    def test_limits_and_layout(self):
        for data, reason in [(struct.pack("<Q", 13)+b"{}", "truncated_header"),
                             (wire({"t": entry()}), "truncated"),
                             (wire({"a": entry(), "b": entry()}) + b"x", "overlap"),
                             (wire({"t": entry(offsets=[1, 2])}) + b"ab", "gap")]:
            self.path.write_bytes(data)
            self.assertIn("safetensors." + reason, ids(one(self.path, expected=1)))
        self.path.write_bytes(wire(b"{}" + bytes(1 << 20)))
        self.assertIn("limit.header", ids(one(self.path, "--max-header-mib", "1", expected=2)))

    def test_archive_and_trailer_magic(self):
        path = self.base / "models.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("a", wire({"t": entry()}) + b"x")
            archive.writestr("b.safetensors", wire({}) + b"MZ" + bytes(5000))
            archive.writestr("c.SAFETENSORS", b"bad")
        reports = scan(path, expected=1)["reports"]
        self.assertEqual([r["status"] for r in reports], ["ok", "invalid", "invalid", "ok"])
        self.assertEqual(ids(reports[1]), {"safetensors.trailing_magic", "safetensors.trailing_bytes"})
        self.assertEqual(reports[1]["model"]["trailing_sample_sha256"], hashlib.sha256(b"MZ"+bytes(4094)).hexdigest())

    def test_stream_hash_and_local_diff(self):
        n = 2 << 20
        blob = wire({"weight": entry("U8", [n], [0, n])}) + bytes(n)
        self.path.write_bytes(blob)
        other = self.base / "other"
        other.write_bytes(blob[:-1] + b"x")
        self.assertIsNone(one(self.path)["sha256"])
        m = one(self.path, "--merkle")
        self.assertEqual(m["sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(m["merkle_sha256"], root([blob[i:i+2**20] for i in range(0, len(blob), 2**20)]).hex())
        self.assertIn(b"Weights were not compared", cli("diff", self.path, other).stdout)
        d = json.loads(cli("diff", "--full", "--json", self.path, other, expected=1).stdout)
        self.assertFalse(d["content_equal"])

    def test_exact_remote_prefix_and_diff(self):
        n = 2 << 20
        blob = wire({"t": entry("U8", [n], [0, n]), "__metadata__": {"k": "a"*70000}})
        self.path.write_bytes(wire({"t": entry("I8", [n], [0, n])}) + bytes(n))
        with endpoint(prefix=blob, payload_size=n) as srv:
            result = json.loads(cli("range", "--json", srv.url).stdout)["reports"][0]
            self.assertEqual(srv.calls, [(0, 65535, None), (65536, len(blob)-1, '"v1"')])
            self.assertEqual(result["bytes_read"], len(blob))
            self.assertEqual(result["model"]["header_sha256"], hashlib.sha256(blob).hexdigest())
            d = json.loads(cli("diff", "--range", "--json", self.path, srv.url, expected=1).stdout)
            self.assertIn("safetensors.tensor_type", {c["kind"] for c in d["changes"]})
            self.assertTrue(d["comparable"])
            self.assertEqual(srv.calls[:2], srv.calls[2:])

    def test_remote_invalid_header_and_trailer(self):
        n = 1 << 20
        with endpoint(prefix=wire({"t": entry("U8", [n], [0, n])}), payload_size=n, tail=b"MZ") as srv:
            r = json.loads(cli("range", "--json", srv.url, expected=1).stdout)["reports"][0]
            self.assertEqual(ids(r), {"safetensors.trailing_bytes", "safetensors.trailing_magic"})
            self.assertEqual(srv.calls[1], (srv.size-2, srv.size-1, '"v1"'))
        with endpoint(prefix=wire({"a": entry("BAD")}), tail=b"MZ") as srv:
            cli("range", srv.url + "/a.safetensors", expected=1)
            self.assertEqual(len(srv.calls), 1)

    def test_tar_skips_non_object_but_recognizes_unnamed_model(self):
        path = self.base / "models.tar"
        with tarfile.open(path, "w") as archive:
            for name, blob in [("good", wire({})), ("other", wire(b"{x"))]:
                info = tarfile.TarInfo(name)
                info.size = len(blob)
                archive.addfile(info, io.BytesIO(blob))
        reports = scan(path)["reports"]
        self.assertEqual([r["format"] for r in reports], ["Safetensors", "TAR"])
        self.assertEqual(reports[-1]["archive"]["skipped"], 1)

    def test_remote_header_limit_prevents_extension(self):
        with endpoint(prefix=wire(b"{}" + b" " * (1 << 20))) as srv:
            result = cli("range", "--json", "--max-header-mib", "1", srv.url, expected=2)
            self.assertIn("limit.header", ids(json.loads(result.stdout)["reports"][0]))
            self.assertEqual(len(srv.calls), 1)
