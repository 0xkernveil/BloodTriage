"""Independent wire fixtures. No NumPy, Keras, TensorFlow, Torch or pickle runtime."""
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
import warnings
from unittest.mock import patch
import zipfile

from support import cli, ids
from test_http import endpoint
from test_diff_model import diff, kinds


def npy(descr="<f4", shape=(1,), payload=b"\0" * 4, *, version=1, header=None):
    if header is None:
        header = repr({"descr": descr, "fortran_order": False, "shape": shape})
    text = header.encode("utf-8" if version == 3 else "latin-1")
    code = "<H" if version == 1 else "<I"
    text += b" " * (-(8 + struct.calcsize(code) + len(text) + 1) % 64) + b"\n"
    return b"\x93NUMPY" + bytes((version, 0)) + struct.pack(code, len(text)) + text + payload


def archive(items, method=zipfile.ZIP_DEFLATED, descriptor=False, wide=False):
    class Stream(io.BytesIO):
        def seek(self, *_):
            raise io.UnsupportedOperation

    raw = Stream() if descriptor else io.BytesIO()
    with zipfile.ZipFile(raw, "w", method) as z, warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        for name, value in items:
            if wide:
                with z.open(name, "w", force_zip64=True) as entry:
                    entry.write(value)
            else:
                z.writestr(name, value)
    return raw.getvalue()


def keras(*layers):
    return json.dumps({"module": "keras", "class_name": "Sequential", "registered_name": "Sequential",
                       "config": {"layers": list(layers)}}).encode()


def sample_formats():
    for version in [1, 2, 3]:
        yield "numeric.npy", npy(version=version)
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        yield "arrays.npz", archive([("numbers.npy", npy())], method, wide=True)
        yield "model.keras", archive([("metadata.json", b"{}"), ("config.json", keras())], method)
    yield "adapter_config.json", b'{"peft_type":"LORA","revision":null}'


class ModelFormats(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, name, data):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        return file

    def inspect(self, name, data, expected=0, *args):
        result = cli("model", "--json", *args, self.put(name, data), expected=expected)
        self.assertNotIn(b"secret-marker", result.stdout + result.stderr)
        return json.loads(result.stdout)["reports"][0]

    def test_numeric_scalars_records_and_objects(self):
        for version in [1, 2, 3]:
            for dtype, shape, n in [("<i8", (), 8), ("|b1", (1, 2), 2), (">c16", (2,), 32),
                                    ("|S3", (0,), 0), ("<U3", (2, 1), 24), ("<M8[ns]", (1,), 8),
                                    ([("O", "<f4"), ("label", "|S1", (3,))], (1,), 7)]:
                with self.subTest(version=version, dtype=dtype):
                    r = self.inspect("x.NPY", npy(dtype, shape, bytes(n), version=version))
                    self.assertEqual((r["format"], r["status"]), ("NumPy NPY", "ok"))
            for descr in ["|O", "O", "object", ">O8", "|O4", [("a", "O")],
                          [(("title", "name"), [("x", "|O")], (2,))]]:
                r = self.inspect("x.npy", npy(descr, payload=b"secret-marker", version=version), 1,
                                 "--fail-on", "warning")
                self.assertEqual(ids(r), {"numpy.object_dtype"})
        escaped = r"{'descr':'|\x4f','shape':(), 'fortran_order': True,}"
        self.assertIn("numpy.object_dtype", ids(self.inspect("x.npy", npy(header=escaped))))

    def test_npy_invalid_and_budget(self):
        for data in [b"not an array", npy(version=4), npy()[:-1], npy() + b"x",
                     npy(shape=(2**64,)), npy(shape=(2**63, 2)), npy([]),
                     npy(header="{'descr': 'O'}"), npy(header="{'descr': call(), 'shape': (), 'fortran_order': False}"),
                     npy(header="{'descr': '<f4', 'descr':'O', 'shape': (1,), 'fortran_order': False}"),
                     npy(header="{'descr': '<f4', 'shape': (1,), 'fortran_order': True} extra"),
                     npy(header="{'descr': '<f4', 'shape': (1), 'fortran_order': True}"),
                     npy(header="{'descr': 'O', 'shape': (1,), 'fortran_order': False}", payload=b"")]:
            with self.subTest(data=data[:100]):
                self.assertEqual(self.inspect("bad.npy", data, 1)["status"], "invalid")
        huge = b"\x93NUMPY\x02\0" + struct.pack("<I", 300000) + bytes(300000)
        r = self.inspect("big.npy", huge, 2)
        self.assertEqual(ids(r), {"limit.numpy"})
        self.assertEqual(r["bytes_read"], 262144)

    def test_npz_mixed_members_buffered_and_sparse(self):
        for sparse in (False, True):
            numeric = npy("|u1", (3 * 2**20,), bytes(3 * 2**20)) if sparse else npy()
            method = zipfile.ZIP_STORED if sparse else zipfile.ZIP_DEFLATED
            for other, signal in [(npy("|O", payload=b"N."), "numpy.object_dtype"),
                                  (b"\x80\x04N.", "numpy.unclassified_member")]:
                with self.subTest(sparse=sparse, signal=signal):
                    raw = archive([("numbers.npy", numeric), ("extra", other)], method)
                    r = self.inspect("mixed.npz", raw, 1, "--fail-on", "warning")
                    self.assertEqual(r["status"], "review")
                    self.assertEqual(r["scope"] == "metadata", sparse)
                    self.assertEqual(r["archive"]["scanned"], 2)
                    self.assertIn(signal, ids(r))

    def test_npz_compression_crc_object_and_unsafe_names(self):
        for method in [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]:
            entries = [("a.npy", npy()), ("b.npy", npy("|O", payload=b"N."))]
            for wide in (False, True):
                r = self.inspect("arrays.npz", archive(entries, method, wide=wide))
                self.assertEqual(r["archive"]["scanned"], 2)
                self.assertEqual(ids(r), {"numpy.object_dtype"})
        for items in [[("m.npy", b"oops")], [("../m.npy", npy())], [("m.txt", npy())],
                      [("m.npy", npy()), ("m.npy", npy())]]:
            self.assertEqual(self.inspect("arrays.npz", archive(items), 1)["status"], "invalid")
        raw = bytearray(archive([("a.npy", npy())], zipfile.ZIP_STORED))
        raw[raw.find(b"NUMPY")] ^= 1
        self.assertIn("zip.invalid", ids(self.inspect("corrupt.npz", raw, 1)))
        raw = archive([("a.npy", bytes(2100000))])
        self.assertIn("limit.model_zip", ids(self.inspect("bomb.npz", raw, 2)))

    def test_keras_builtin_and_nested_custom_objects(self):
        dense = {"module": "keras.layers", "class_name": "Dense", "registered_name": None,
                 "config": {"name": "Lambda", "activation": "relu", "comment": "private secret-marker"}}
        fn = {"module": "builtins", "class_name": "function", "config": "relu", "registered_name": "function"}
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            clean = archive([("config.json", keras(dense, fn)), ("model.weights.h5", b"Lambda")], method)
            self.assertEqual(ids(self.inspect("demo.keras", clean)), set())
            nested = {"class_name": "Lambda", "module": "tensorflow.keras.layers",
                      "config": {"function": {"class_name": "__lambda__", "config": {"code": "secret-marker"}}}}
            custom = {"class_name": "UserLayer", "module": "kerasx.example",
                      "registered_name": "package>secret-marker"}
            case = archive([("config.json", keras(nested, custom, dict(fn, config="eval")))], method)
            r = self.inspect("demo.keras", case, 1, "--fail-on", "warning")
            self.assertEqual(ids(r), {"keras.lambda", "keras.external_module", "keras.custom_object",
                                       "keras.builtin_function"})
            self.assertEqual(len(r["findings"]), 4)
            self.assertEqual(r["archive"]["scanned"], 1)
        for data in [b"", b"PK\x03\x04", archive([("nested/config.json", keras())]),
                     archive([("config.json", b'{"config":[],"config":{}}')]),
                     archive([("config.json", b'{"class_name": 1}')]), archive([("config.json", b"[]")]),
                     archive([("config.json", keras()), ("config.json", keras())])]:
            self.assertEqual(self.inspect("broken.keras", data, 1)["status"], "invalid")

    def test_torchscript_members_and_sensitive_globals(self):
        safe = [("a/data.pkl", b"N."), ("a/decode/helper.py", b"# comment"),
                ("a/code/ignore.py.debug_pkl", b"x")]
        self.assertEqual(ids(self.inspect("model.pt", archive(safe))), {"pickle.serialization"})
        files = safe + [("a/code/torch/layer.py", b"# secret-marker\n"),
                        ("a/constants.pkl", b"cos\nsystem\n.")]
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            r = self.inspect("model.pth", archive(files, method, descriptor=True))
            self.assertTrue({"torchscript.code", "torchscript.constants", "pickle.risky_global"} <= ids(r))
            self.assertEqual(r["format"], "TorchScript")
            self.assertEqual(r["archive"]["scanned"], 3)
        r = self.inspect("code.pt", archive([("code/layer.py", b"# test")]))
        self.assertIn("torchscript.code", ids(r))
        self.assertIn("torchscript.constants", ids(self.inspect("constants.pt", archive([("constants.pkl", b"N.")]))))

    def test_sparse_archive_selection_and_corruption(self):
        padding = bytes(3 * 2**20)
        for name, members, finding in [
            ("model.keras", [("model.weights.h5", padding), ("config.json", keras({"class_name": "Lambda"}))],
             "keras.lambda"),
            ("model.pt", [("a/data/0", padding), ("a/data.pkl", b"N."), ("a/code/layer.py", b"# secret-marker"),
                          ("a/constants.pkl", b"N.")], "torchscript.code"),
            ("data.npz", [("a.npy", npy("|u1", (len(padding),), padding)), ("b.npy", npy("|O", payload=b"N."))],
             "numpy.object_dtype"),
        ]:
            for wide in (False, True):
                raw = archive(members, zipfile.ZIP_STORED, descriptor=wide, wide=wide)
                r = self.inspect(name, raw)
                self.assertIn(finding, ids(r))
                self.assertEqual(r["scope"], "metadata")
                self.assertLess(r["bytes_read"], len(raw) // 3)
                self.assertIsNone(r["sha256"])
                self.assertIn("model.zip_metadata", ids(r))
            self.assertIn("model.zip_directory", ids(self.inspect(name, raw[:-1], 1)))
        raw = bytearray(archive([("padding", padding), ("config.json", keras())], zipfile.ZIP_STORED))
        for pos in [raw.index(b"PK\x05\x06") + 12, raw.index(b"PK\x01\x02") + 42,
                    raw.index(b"config.json"), raw.index(b"Sequential")]:
            broken = raw.copy()
            broken[pos] ^= 1
            self.assertEqual(self.inspect("m.keras", broken, 1)["status"], "invalid")

    def test_zip64_trailers_directory_bounds_and_budget(self):
        parts = [("model.weights.h5", bytes(2**20)), ("config.json", keras({"class_name": "Lambda"}))]
        with patch.object(zipfile, "ZIP64_LIMIT", 2048):
            for streamed in (False, True):
                raw = archive(parts, zipfile.ZIP_STORED, descriptor=streamed, wide=True)
                self.assertIn(b"PK\x06\x06", raw)
                self.assertIn("keras.lambda", ids(self.inspect("deep.keras", raw)))
                for offset in (raw.index(b"PK\x06\x06") + 48, raw.index(b"PK\x06\x07") + 8):
                    broken = bytearray(raw)
                    struct.pack_into("<Q", broken, offset, 2**64 - 1)
                    self.assertIn("model.zip_directory", ids(self.inspect("deep.keras", broken, 1)))
        raw = archive([("pad", bytes(2**20))] + [(f"arr{i}.npy", npy()) for i in range(70)], zipfile.ZIP_STORED)
        r = self.inspect("budget.npz", raw, 2)
        self.assertIn("limit.model_zip", ids(r))
        self.assertLessEqual(r["bytes_read"], 2**21)
        raw = archive([("large.npy", bytes(2100000))], zipfile.ZIP_DEFLATED)
        self.assertEqual(self.inspect("inflate.npz", raw, 2)["archive"]["scanned"], 0)

    def test_large_compressed_metadata_after_inert_storage(self):
        with io.BytesIO() as raw:
            with zipfile.ZipFile(raw, "w") as z:
                z.writestr("padding", bytes(3 * 2**20))
                z.writestr("config.json", keras({"class_name": "__lambda__"}), zipfile.ZIP_DEFLATED)
            r = self.inspect("compressed.keras", raw.getvalue())
            self.assertIn("keras.lambda", ids(r))
            self.assertEqual(r["archive"]["scanned"], 1)
            bad = bytearray(raw.getvalue())
            bad[bad.index(b"config.json") + 12] ^= 0x40
            self.assertIn("zip.invalid", ids(self.inspect("compressed.keras", bad, 1)))

    def test_small_remote_array_fits_minimum_budget(self):
        raw = npy()
        with endpoint(prefix=raw, payload_size=0) as srv:
            doc = json.loads(cli("model", "--bom", "--max-model-kib", "64", srv.url + "/x.npy").stdout)
            self.assertEqual(doc["coverage"]["bytes_read"], len(raw))
            self.assertEqual(doc["coverage"]["full_file_hashes"], 1)

    def test_small_remote_checkpoints_fit_minimum_budget(self):
        for name, raw in [("model.pt", archive([("data.pkl", b"N.")])),
                          ("model.bin", archive([("data.pkl", b"N.")])),
                          ("model.keras", archive([("config.json", keras())])),
                          ("arrays.npz", archive([("a.npy", npy())]))]:
            with self.subTest(name=name), endpoint(prefix=raw, payload_size=0) as srv:
                doc = json.loads(cli("model", "--bom", "--max-model-kib", "64", srv.url + "/" + name).stdout)
                self.assertEqual(doc["coverage"]["full_file_hashes"], 1)
                self.assertEqual(doc["coverage"]["transfer"]["body_bytes"], len(raw))

    def test_clipped_remote_array_header_is_incomplete(self):
        header = repr({"descr": "<f4", "fortran_order": False, "shape": (1,)}) + " " * 70000
        raw = npy(version=2, header=header)
        with endpoint(prefix=raw, payload_size=0) as srv:
            doc = json.loads(cli("model", "--bom", "--max-model-kib", "64", srv.url + "/x.npy", expected=2).stdout)
            self.assertEqual(ids(doc["files"][0]), {"limit.bundle_bytes"})
            self.assertEqual(doc["coverage"]["bytes_read"], 65536)
            self.assertFalse(doc["coverage"]["complete_for_selection"])

    def test_remote_sparse_index_and_validator(self):
        for name, components, signal in [
            ("demo.keras", [("config.json", keras({"class_name": "Lambda"}))], "keras.lambda"),
            ("demo.pth", [("code/torch.py", b"# marker"), ("constants.pkl", b"N.")], "torchscript.code"),
            ("demo.npz", [("obj", npy("|O", payload=b"N."))], "numpy.object_dtype"),
        ]:
            padding = ("unread", bytes(2**20))
            if name.endswith(".npz"):
                padding = ("numbers.npy", npy("|u1", (3 * 2**20,), bytes(3 * 2**20)))
            raw = archive([padding, *components], zipfile.ZIP_STORED)
            with endpoint(prefix=raw, payload_size=0) as srv:
                r = json.loads(cli("model", "--json", srv.url + "/" + name).stdout)["reports"][0]
                self.assertIn(signal, ids(r))
                self.assertLess(r["bytes_read"], min(len(raw) // 2, 600 * 1024))
                self.assertEqual(srv.calls[0], (0, 131071, None))
                self.assertEqual(srv.calls[1], (len(raw) - 131072, len(raw) - 1, '"v1"'))
                self.assertTrue(all(x[2] == '"v1"' for x in srv.calls[1:]))
            with endpoint(prefix=raw, payload_size=0, mode="changed") as srv:
                r = json.loads(cli("model", "--json", srv.url + "/" + name, expected=2).stdout)["reports"][0]
                self.assertIn("http.changed", ids(r))

    def test_new_weight_kinds_in_revision_diff(self):
        self.put("a/m.npy", npy())
        self.put("b/m.npy", npy())
        for file, data in [("script.py", b"# sample"), ("m.onnx", b"\x08\x08\x3a\x00"),
                           ("m.pkl", b"N."), ("m.keras", archive([("config.json", keras())])),
                           ("extra.npy", npy("|O", payload=b"N.")), ("extra.npz", archive([("a.npy", npy())]))]:
            self.put("b/" + file, data)
        doc = diff(self.root / "a", self.root / "b", "--fail-on", "warning")
        self.assertEqual(kinds(doc), {"file.added"})
        self.assertEqual({c["after"] for c in doc["changes"]},
                         {"Python", "ONNX", "Pickle candidate", "Keras", "NumPy NPY", "NumPy NPZ"})
        self.assertIn("numpy.object_dtype", {f["id"] for f in doc["new_findings"]})
