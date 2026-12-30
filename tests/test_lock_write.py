"""Independent lock authoring, drift, adapter and update checks."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from mock_registry import mock_registry
from support import BINARY, cli, model
from test_action import action_scan
from test_mcp import client


class AuthorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "models.lock.json"
        self.data = model() + bytes(32)
        (self.root / "m.gguf").write_bytes(self.data)

    def test_sorted_repeatable_and_adapter_roundtrip(self):
        folder = self.root / "dir"
        folder.mkdir()
        (folder / "z.gguf").write_bytes(self.data)
        (folder / "config.json").write_text("{}")
        cli("lock", "init", self.path, "m.gguf", "dir")
        other = self.root / "other.json"
        cli("lock", "init", other, "./dir", "./m.gguf")
        self.assertEqual(self.path.read_bytes(), other.read_bytes())
        row = json.loads(self.path.read_bytes())["models"][0]
        self.assertEqual(row["inventory"]["coverage"], "full")
        self.assertEqual([x["name"] for x in row["inventory"]["files"]], ["config.json", "z.gguf"])
        cli("verify-lock", "--offline", self.path)
        with client("--root", self.root, "--offline") as c:
            out = c.call("verify_lock", {"path": self.path.name})
            self.assertEqual(out["structuredContent"]["exit_code"], 0)
        self.assertEqual(action_scan.scan(self.root, "", "warning", "16", "", BINARY,
                                          self.root / "out.sarif", lockfile=self.path.name), 0)
        cli("lock", "init", self.path, "m.gguf", expected=2)
        cli("lock", "update", self.path)
        self.assertEqual(self.path.read_bytes(), other.read_bytes())

    def test_optional_pin_still_enforces_inventory(self):
        cli("lock", "init", self.path, "m.gguf")
        doc = json.loads(self.path.read_bytes())
        doc["policy"]["require_pinned_revision"] = False
        del doc["models"][0]["sha256"]
        self.path.write_text(json.dumps(doc))
        cli("verify-lock", self.path)
        (self.root / "m.gguf").write_bytes(self.data[:-1] + b"x")
        self.assertIn(b"lock.inventory_drift", cli("verify-lock", self.path, expected=1).stdout)

    def test_ollama_license_is_outside_lock_selection(self):
        layer = "sha256:" + hashlib.sha256(self.data).hexdigest()
        license_type = "application/vnd.ollama.image.license"
        manifest = {"schemaVersion": 2, "layers": [
            {"mediaType": "application/vnd.ollama.image.model", "size": len(self.data), "digest": layer},
            {"mediaType": license_type, "size": 1, "digest": "sha256:" + "a"*64}]}
        pages = {"/v2/library/m/manifests/latest": json.dumps(manifest).encode(),
                 f"/v2/library/m/blobs/{layer}": (self.data, len(self.data))}
        with mock_registry(pages):
            cli("lock", "init", self.path, "https://ollama.com/library/m")
            inv = json.loads(self.path.read_bytes())["models"][0]["inventory"]
            coverage = json.loads(cli("model", "--bom", "https://ollama.com/library/m").stdout)["coverage"]
            self.assertEqual((coverage["listed"], coverage["outside_selection"]), (2, 1))
            self.assertEqual((inv["listed"], inv["coverage"], inv["outside"]), (2, "partial", [license_type]))
            cli("verify-lock", self.path)

    def test_update_drift_and_preservation(self):
        cli("lock", "init", self.path, "m.gguf")
        before = self.path.read_bytes()
        (self.root / "m.gguf").unlink()
        cli("lock", "update", self.path, expected=2)
        self.assertEqual(self.path.read_bytes(), before)
        (self.root / "m.gguf").write_bytes(self.data + b"extra")
        self.assertIn(b"lock.drift", cli("verify-lock", self.path, expected=1).stdout)
        change = json.loads(cli("lock", "update", "--json", self.path).stdout)["changes"][0]
        self.assertEqual(change["before"], hashlib.sha256(self.data).hexdigest())
        self.assertNotEqual(change["before"], change["after"])
        cli("verify-lock", self.path)

    def test_reject_unsafe_and_incomplete(self):
        (self.root / "sym").symlink_to("m.gguf")
        for value in ("sym", "../m.gguf", "https://hf.co/o/r?secret=hidden", "https://example.invalid/foo"):
            cli("lock", "init", self.path, value, expected=2)
            self.assertFalse(self.path.exists())

    def test_hub_partial_inventory_and_pinned_update(self):
        pages = {}
        manifest = "/api/models/o/r/revision/{}?expand=sha&expand=siblings"

        def publish(rev):
            raw = json.dumps({"sha": rev, "siblings": [{"rfilename": name}
                             for name in ("config.json", "m.gguf", "unknown.dat")]}).encode()
            pages[manifest.format("main")] = pages[manifest.format(rev)] = raw
            pages[f"/o/r/resolve/{rev}/config.json"] = b"{}"
            pages[f"/o/r/resolve/{rev}/m.gguf"] = (model(count=2**20), 4194304 + len(model(count=2**20)))

        publish("a" * 40)
        with mock_registry(pages):
            cli("lock", "init", self.path, "https://hf.co/o/r")
            inv = json.loads(self.path.read_bytes())["models"][0]["inventory"]
            self.assertEqual(inv["coverage"], "partial")
            self.assertIsNone(inv["files"][1]["sha256"])
            self.assertEqual(inv["outside"], ["unknown.dat"])
            cli("verify-lock", self.path)
            pages[f"/o/r/resolve/{'a'*40}/config.json"] = b'{"a":1}'
            self.assertIn(b"lock.inventory_drift", cli("verify-lock", self.path, expected=1).stdout)
            publish("b" * 40)
            change = json.loads(cli("lock", "update", "--json", self.path).stdout)["changes"][0]
            self.assertEqual((change["before"], change["after"]), ("a"*40, "b"*40))
            cli("verify-lock", self.path)

    def test_ollama_manifest_update_and_failure(self):
        manifest = "/v2/library/m/manifests/latest"
        layer = "sha256:" + hashlib.sha256(self.data).hexdigest()
        raw = json.dumps({"schemaVersion": 2, "layers": [{
            "mediaType": "application/vnd.ollama.image.model", "size": len(self.data), "digest": layer
        }]}).encode()
        key = f"/v2/library/m/blobs/{layer}"
        pages = {manifest: raw, key: (self.data, len(self.data))}
        with mock_registry(pages):
            cli("lock", "init", self.path, "https://ollama.com/library/m")
            cli("verify-lock", self.path)
            pages[manifest] += b" "
            self.assertIn(b"lock.drift", cli("verify-lock", self.path, expected=1).stdout)
            updated = cli("lock", "update", self.path).stdout
            self.assertIn(hashlib.sha256(raw + b" ").hexdigest().encode(), updated)
            cli("verify-lock", self.path)
            before = self.path.read_bytes()
            pages[key] = 404
            cli("lock", "update", self.path, expected=2)
            self.assertEqual(self.path.read_bytes(), before)
