"""Small wire, superblock, metadata and topology fixtures. No model runtime."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

from support import cli, ids
from test_onnx import message, number
from test_http import endpoint


def saved(op="Const", asset=None):
    node = message(2, op)
    graph = message(1, message(2, "Identity")) + message(2, message(1, message(3, node)))
    meta = message(2, graph)
    if asset:
        meta += message(6, message(2, asset))
    return number(1, 1) + message(2, meta)


def hdf(config=b"", version=2):
    b = bytearray(128)
    b[:8] = b"\x89HDF\r\n\x1a\n"
    b[8] = version
    base = 12 if version >= 2 else 24
    b[base-3:base-1] = b"\x08\x08" if version >= 2 else bytes(2)
    if version < 2:
        b[13:15] = b"\x08\x08"
    if config:
        b += b"model_config\0" + config + b"\0"
    struct.pack_into("<Q", b, base+16, len(b))
    struct.pack_into("<Q", b, base+(24 if version >= 2 else 40), 100)
    return bytes(b)


def ir(kind="Const", offset=0, size=4):
    return (f'<net version="11"><layers><layer type="{kind}" id="0">'
            f'<data size="{size}" offset="{offset}"/></layer></layers></net>').encode()


class GraphFormatTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "model"
        self.folder.mkdir()

    def put(self, name, data):
        p = self.folder / name
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_bytes(data)
        return p

    def scan(self, path, expected=0):
        return json.loads(cli("model", "--json", path, expected=expected).stdout)["reports"][0]

    def test_unrelated_assets_are_not_weights(self):
        self.put("docs/assets/example.jpg", b"picture")
        self.put("assets/example.jpg", b"picture")
        self.put("variables/index", b"unrelated")
        for root in (self.folder, self.folder / "docs"):
            doc = json.loads(cli("model", "--bom", root, expected=2).stdout)
            self.assertIn("model.no_weights", ids(doc))
            self.assertFalse(doc["coverage"]["complete_for_selection"])
            self.assertEqual(doc["weight_formats"], [])
            self.assertEqual(doc["files"], [])
        self.put("nested/saved_model.pb", saved())
        self.put("nested/assets/images/example.jpg", b"picture")
        doc = json.loads(cli("model", "--bom", self.folder).stdout)
        self.assertEqual({f["name"]: f["weight"] for f in doc["files"]},
                         {"nested/saved_model.pb": True, "nested/assets/images/example.jpg": False})

    def test_multiple_hdf_configs_compare_by_record(self):
        data = hdf(b'{"class_name":"Dense"}\0{"class_name":"Model"}')
        self.put("model.h5", data)
        old = self.root / "old"
        old.mkdir()
        (old / "model.h5").write_bytes(data)
        same = json.loads(cli("diff-model", "--json", old, self.folder).stdout)
        self.assertFalse(same["changed"])
        self.assertEqual(same["changes"], [])
        self.put("model.h5", data.replace(b"Model", b"Dense"))
        diff = json.loads(cli("diff-model", "--json", old, self.folder, expected=1).stdout)
        kinds = {c["kind"] for c in diff["changes"]}
        self.assertIn("file.changed", kinds)
        self.assertTrue(any(k.startswith("keras.config") for k in kinds))

    def test_const_requires_own_data_extent(self):
        self.put("net.bin", bytes(4))
        for other in (b'<layer type="Parameter"><data offset="0" size="0"/></layer>',
                      b'<layer type="Const"><data offset="0" size="4"/></layer>'):
            for missing in (b'<layer type="Const"/>', b'<layer type="Const"><data/></layer>',
                            b'<layer type="Const"><output><data offset="0" size="0"/></output></layer>'):
                self.put("net.xml", b'<net><layers>' + missing + other +
                         b'<data offset="0" size="0"/></layers></net>')
                self.assertIn(b"openvino.structure", cli("model", self.folder, expected=1).stdout)
        self.put("net.xml", ir().replace(b"</layers>", b'<layer type="Const"><data offset="4" size="1"/>'
                                                       b'</layer></layers>'))
        self.assertIn(b"openvino.bounds", cli("model", self.folder, expected=1).stdout)

    def test_unknown_opset_is_reported(self):
        for version in ("opset1", "opsetUnknown", "opset999", "opset0"):
            self.put("net.xml", f'<net><layer type="Parameter" version="{version}"/></net>'.encode())
            doc = json.loads(cli("model", "--bom", self.folder).stdout)
            self.assertEqual("openvino.custom_layer" in ids(doc["files"][0]), version != "opset1")

    def test_savedmodel_ops_assets_and_variables(self):
        p = self.put("saved_model.pb", saved("EagerPyFunc", "words.txt"))
        self.assertIn("savedmodel.asset_missing", ids(self.scan(p)))
        self.put("assets/words.txt", b"vocabulary")
        self.put("variables/variables.index", b"data")
        self.put("variables/variables.data-00000-of-00001", b"tensor")
        bom = json.loads(cli("model", "--bom", self.folder).stdout)
        self.assertEqual(bom["coverage"]["full_file_hashes"], 4)
        self.assertIn("savedmodel.risky_op", {f["id"] for f in bom["external_code"]})
        self.assertIn("savedmodel.asset", ids(next(f for f in bom["files"] if f["name"] == p.name)))
        p.write_bytes(saved("UnknownKernel"))
        self.assertIn("savedmodel.custom_op", ids(self.scan(p)))
        p.write_bytes(saved(asset="../outside"))
        self.assertIn("savedmodel.asset_path", ids(self.scan(p, 1)))
        for b in [b"", b"\x12\xff", saved()[:-1], message(2, b"")]:
            p.write_bytes(b)
            self.assertIn("savedmodel.structure", ids(self.scan(p, 1)))

    def test_hdf5_superblock_and_keras(self):
        for version in (0, 2, 3):
            p = self.put("model.hdf5", hdf(b'{"class_name":"Lam\\u0062da"}', version))
            self.assertIn("keras.lambda", ids(self.scan(p)))
        p.write_bytes(hdf(b'{"class_name":"CompanyLayer"}'))
        self.assertIn("keras.custom_object", ids(self.scan(p)))
        p.write_bytes(hdf(b'{"class_name":'))
        self.assertIn("hdf5.config", ids(self.scan(p, 2)))
        for raw in [b"bad", hdf()[:30], hdf()[:-1], hdf(version=7)]:
            p.write_bytes(raw)
            self.assertIn("hdf5.superblock", ids(self.scan(p, 1)))

    def test_xml_and_weight_extents(self):
        p = self.put("net.xml", ir())
        self.assertIn("openvino.weights_missing", ids(self.scan(p, 2)))
        self.put("net.bin", bytes(4))
        self.assertIn(b"OpenVINO weights", cli("model", "--bom", self.folder).stdout)
        p.write_bytes(ir("Ext&#101;nsion"))
        self.assertIn(b"openvino.custom_layer", cli("model", "--sarif", self.folder).stdout)
        p.write_bytes(ir(offset=1))
        self.assertIn(b"openvino.bounds", cli("model", self.folder, expected=1).stdout)
        for raw in [ir(offset=2**64-1), ir()[:-1], ir().replace(b"</layer>", b"</bad>"),
                    b"<!DOCTYPE net>" + ir(), b"<net/>"]:
            p.write_bytes(raw)
            self.assertIn("openvino.structure", ids(self.scan(p, 1)))

    def test_coverage_diff_and_lock(self):
        self.put("saved_model.pb", saved())
        self.put("m.h5", hdf())
        self.put("net.xml", ir())
        p = self.put("net.bin", b"ABCD")
        lock = self.root / "models.lock.json"
        cli("lock", "init", lock, "model")
        cli("verify-lock", lock)
        p.write_bytes(b"ABCE")
        self.assertIn(b"lock.drift", cli("verify-lock", lock, expected=1).stdout)
        for name, data, rule in [("saved_model.pb", saved("PyFunc"), "savedmodel.risky_op"),
                                 ("m.h5", hdf(b'{"class_name":"Lambda"}'), "keras.lambda"),
                                 ("net.xml", ir("External"), "openvino.custom_layer")]:
            old = self.root / "old"
            old.mkdir(exist_ok=True)
            (old / name).write_bytes((self.folder / name).read_bytes())
            if name == "net.xml":
                (old / "net.bin").write_bytes(p.read_bytes())
            self.put(name, data)
            self.assertIn(rule.encode(), cli("diff-model", "--json", old, self.folder, expected=1).stdout)
        cli("lock", "update", lock)
        self.assertIn(b"policy.custom_code", cli("verify-lock", "--sarif", lock, expected=1).stdout)

    def test_remote_bounded_prefix(self):
        for name, raw, expected, rule in [("saved_model.pb", saved("PyFunc"), 0, "savedmodel.risky_op"),
                                          ("model.h5", hdf(), 0, "hdf5.metadata"),
                                          ("model.xml", ir(), 2, "openvino.weights_missing")]:
            with endpoint(prefix=raw, payload_size=0) as srv:
                self.assertIn(rule, ids(self.scan(srv.url + "/" + name, expected)))
                self.assertEqual(len(srv.calls), 1)
        with endpoint(prefix=saved(), payload_size=3*2**20) as srv:
            self.assertIn("limit.savedmodel", ids(self.scan(srv.url + "/saved_model.pb", 2)))
            self.assertEqual(srv.calls[0][:2], (0, 2**21-1))
