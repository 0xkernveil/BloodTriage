"""Check the gate against independently computed file, tree and registry identities."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

from mock_registry import mock_registry
from native import elf, mach, pe, universal
from support import BINARY, cli, ids, model, one
from test_action import action_scan
from test_mcp import client
from test_model_formats import archive, keras, npy
from test_safetensors import entry, wire


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class LockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "models.lock.json"
        self.data = model() + bytes(32)
        (self.root / "m.gguf").write_bytes(self.data)
        self.entry = {"path": "./m.gguf", "sha256": sha(self.data)}
        self.policy = {"allow_custom_code": False, "allow_pickle": False, "require_pinned_revision": True}

    def write(self, *models):
        doc = {"schema": "blood-triage/lock/v1", "policy": self.policy, "models": models}
        self.path.write_text(json.dumps(doc))
        return doc

    def check_lock(self, expected=0, *flags, mode="--json"):
        doc = json.loads(cli("verify-lock", mode, *flags, self.path, expected=expected).stdout)
        self.assertEqual(doc["schema"], "blood-triage/verify-lock/v1")
        self.assertEqual(doc["exit_code"], expected)
        return doc["models"]

    def test_digest_order_summary_and_exit_precedence(self):
        self.write(self.entry, dict(self.entry, name="changed", sha256="0" * 64), {"path": "m.gguf"},
                   {"path": "gone.gguf", "sha256": "1" * 64}, self.entry)
        rows = self.check_lock(2)
        self.assertEqual([row["exit_code"] for row in rows], [0, 1, 1, 2, 0])
        self.assertEqual(rows[1]["observed"], sha(self.data))
        self.assertEqual(rows[1]["name"], "changed")
        self.assertEqual(ids(rows[1]), {"lock.drift"})
        self.assertEqual(ids(rows[2]), {"lock.unpinned"})
        self.assertIn(b"2 passed  2 failed  1 incomplete", cli("verify-lock", self.path, expected=2).stdout)
        self.write(self.entry)
        self.assertEqual(self.check_lock(mode="--bom")[0]["bom"]["files"][0]["sha256"], sha(self.data))
        self.assertEqual(json.loads(cli("verify-lock", "--json", self.path.name, cwd=self.root).stdout)["exit_code"], 0)

    def test_full_hash_of_large_stored_npz_matches_sparse_inspection(self):
        payload = bytes(3 * 2**20)
        raw = archive([("numbers.npy", npy("|u1", (len(payload),), payload))], zipfile.ZIP_STORED)
        path = self.root / "numbers.npz"
        path.write_bytes(raw)
        self.assertEqual(json.loads(cli("model", "--bom", path).stdout)["status"], "ok")
        self.write({"path": path.name, "sha256": sha(raw)})
        row = self.check_lock(mode="--bom")[0]
        self.assertEqual(row["observed"], sha(raw))
        self.assertEqual(row["coverage"]["full_file_hashes"], 1)
        broken = bytearray(raw)
        broken[len(raw) // 2] ^= 1
        path.write_bytes(broken)
        self.assertIn("zip.invalid", ids(json.loads(cli("model", "--full", "--json", path,
                                                       expected=1).stdout)["reports"][0]))

    def test_directory_identity_and_custom_code(self):
        folder = self.root / "model"
        folder.mkdir()
        (folder / "m.gguf").write_bytes(self.data)
        for name, config in [("config.json", {"auto_map": {"A": "x.A"}}), ("config.json", {"trust_remote_code": True}),
                             ("config.json", {"peft_type": "LORA"}), ("adapter_config.json", {"peft_type": "LORA"})]:
            raw = json.dumps(config).encode()
            (folder / name).write_bytes(raw)
            digest = sha(f"{sha(raw)}  {name}\n{sha(self.data)}  m.gguf\n".encode())
            self.write({"path": "./model", "sha256": digest})
            row = self.check_lock(1)[0]
            self.assertEqual(row["observed"], digest)
            self.assertIn("policy.custom_code", ids(row))
            self.policy["allow_custom_code"] = True
            self.write({"path": "./model", "sha256": digest})
            self.check_lock()
            if "trust_remote_code" in config:
                self.check_lock(1, "--fail-on", "warning")
            self.policy["allow_custom_code"] = False
            (folder / name).unlink()
        (folder / "unknown.dat").write_bytes(b"unknown")
        self.assertIn("lock.incomplete", ids(self.check_lock(2)[0]))

    def test_plain_python_standalone_and_with_safetensors(self):
        folder = self.root / "model"
        folder.mkdir()
        source = b"def identity(x):\n    return x\n"
        weights = wire({"a": entry()}) + b"x"
        (folder / "helper.py").write_bytes(source)
        (folder / "model.safetensors").write_bytes(weights)
        tree = sha(f"{sha(source)}  helper.py\n{sha(weights)}  model.safetensors\n".encode())
        models = [{"path": "model/helper.py", "sha256": sha(source)}, {"path": "model", "sha256": tree}]
        for allowed in (False, True):
            self.policy["allow_custom_code"] = allowed
            self.write(*models)
            rows = self.check_lock(int(not allowed), "--fail-on", "warning", mode="--bom")
            for row, item in zip(rows, models, strict=True):
                self.assertEqual(row["observed"], item["sha256"])
                self.assertEqual(ids(row), set() if allowed else {"policy.custom_code"})
                self.assertEqual(row["bom"]["external_code"],
                                 [{"path": "helper.py", "id": "model.python", "level": "info"}])

    def test_extensionless_native_images(self):
        models = []
        for name, raw in [("elf", elf()), ("pe", pe()), ("mach", mach()), ("fat", universal())]:
            (self.root / name).write_bytes(raw)
            models.append({"path": name, "sha256": sha(raw)})
        self.write(*models)
        rows = self.check_lock(1, mode="--bom")
        for row, item in zip(rows, models, strict=True):
            self.assertEqual(row["observed"], item["sha256"])
            self.assertIn("policy.custom_code", ids(row))
            self.assertEqual(row["bom"]["external_code"],
                             [{"path": item["path"], "id": "model.native", "level": "warning"}])
            self.assertNotIn("model.native", ids(one(self.root / item["path"])))
        self.policy["allow_custom_code"] = True
        self.write(*models)
        for row in self.check_lock():
            self.assertIn("model.native", ids(row))
            self.assertNotIn("policy.custom_code", ids(row))

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_hub_gguf_quant_selection_preserves_adapter_weights(self):
        rev = "c" * 40
        catalog = f"/api/models/o/r/revision/{rev}?expand=sha&expand=siblings"
        adapter = "adapter_model-Q8_0.gguf"
        names = ["a-Q4.gguf", "a-Q5.gguf", adapter]
        pages = {catalog: json.dumps({"sha": rev, "siblings": [{"rfilename": n} for n in names]}).encode()}
        pages.update({f"/o/r/resolve/{rev}/{n}": (self.data, len(self.data)) for n in names})
        self.write({"source": "https://hf.co/o/r", "revision": rev})
        with mock_registry(pages):
            row = self.check_lock(1, "--max-model-files", "2", mode="--bom")[0]
        self.assertEqual(row["observed"], rev)
        self.assertEqual(ids(row), {"policy.custom_code"})
        self.assertEqual(row["coverage"]["outside_selection"], 1)
        self.assertEqual(row["coverage"]["unchecked_preview"][0]["name"], "a-Q5.gguf")
        self.assertEqual([f["name"] for f in row["bom"]["files"] if f["adapter_weight"]], [adapter])

    def test_pickle_policy_weights_containers_and_numeric_arrays(self):
        files = {"m.pkl": b"\x80\x04N.", "m.pt": archive([("m/data.pkl", b"\x80\x04N.")]),
                 "m.keras": archive([("config.json", keras()), ("metadata.json", b"{}")]),
                 "object.npy": npy("|O"), "object.npz": archive([("a.npy", npy("|O"))]), "numeric.npy": npy()}
        for name, raw in files.items():
            (self.root / name).write_bytes(raw)
        models = [{"path": name, "sha256": sha(data)} for name, data in files.items()]
        self.write(*models)
        rows = self.check_lock(1)
        for row in rows[:-1]:
            self.assertIn("policy.pickle", ids(row))
        self.assertEqual(rows[-1]["exit_code"], 0)
        self.policy["allow_pickle"] = True
        self.write(*models)
        self.check_lock()

    def test_schema_rejected_before_fetching_any_entry(self):
        doc = self.write({"source": "https://hf.co/o/r", "revision": "c" * 40})
        bad = [dict(doc, extra=True), dict(doc, schema="other"), dict(doc, models=[]),
               dict(doc, policy=dict(self.policy, allow_pickle=1)), dict(doc, policy={}),
               dict(doc, models=[self.entry] * 65)]
        for entry in [{"source": "https://invalid.invalid/a/b"}, {"path": "../bad"}, {"path": "/tmp/x"},
                      {"path": "m.gguf", "source": "https://hf.co/o/r"}, dict(self.entry, name=None),
                      dict(self.entry, sha256="bad"), dict(self.entry, revision="a" * 40)]:
            bad.append(dict(doc, models=[*doc["models"], entry]))
        with mock_registry({}) as server:
            for item in bad:
                self.path.write_text(json.dumps(item))
                self.assertEqual(ids(self.check_lock(2)[0]), {"lock.invalid"})
            self.assertFalse(server.calls)
        for raw in ['{"schema":1,"sch\\u0065ma":2}', "{}", "x" * (2**20 + 1), json.dumps(doc) + "null"]:
            self.path.write_text(raw)
            self.assertEqual(ids(self.check_lock(2)[0]), {"lock.invalid"})

    def test_optional_pins_still_detect_drift_and_conflicting_flags_are_rejected(self):
        self.policy["require_pinned_revision"] = False
        self.write({"path": "m.gguf"}, dict(self.entry, sha256="a" * 64))
        rows = self.check_lock(1)
        self.assertEqual(rows[0]["observed"], sha(self.data))
        self.assertEqual(rows[0]["exit_code"], 0)
        self.assertEqual(ids(rows[1]), {"lock.drift"})
        for flags in (("--json", "--sarif"), ("--bom", "--sarif"), ("--fail-on", "info"), ("--ndjson",)):
            cli("verify-lock", *flags, self.path, expected=2)

    def test_links_and_unsafe_components(self):
        link = self.root / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.write(dict(self.entry, path="link/m.gguf"))
        self.assertEqual(ids(self.check_lock(2)[0]), {"lock.path"})
        self.path.unlink()
        self.path.symlink_to(self.root / "m.gguf")
        self.assertEqual(ids(self.check_lock(2)[0]), {"lock.invalid"})

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_pinned_hub_and_manifest_drift_stop_before_asset_reads(self):
        rev = "c" * 40
        catalog = f"/api/models/o/r/revision/{rev}?expand=sha&expand=siblings"
        manifest = "/v2/library/m/manifests/latest"
        layer = "sha256:" + sha(self.data)
        raw = json.dumps({"schemaVersion": 2, "layers": [{"mediaType": "application/vnd.ollama.image.model",
                          "digest": layer, "size": len(self.data)}]}).encode()
        hub = {"source": "https://hf.co/o/r", "revision": rev}
        ollama = {"source": "https://ollama.com/library/m", "revision": "sha256:" + sha(raw)}
        self.write(hub, ollama)
        pages = {catalog: json.dumps({"sha": rev, "siblings": [{"rfilename": "m.gguf"}]}).encode(),
                 manifest: raw, f"/o/r/resolve/{rev}/m.gguf": (self.data, len(self.data)),
                 f"/v2/library/m/blobs/{layer}": (self.data, len(self.data))}
        with mock_registry(pages) as server:
            rows = self.check_lock()
            self.assertEqual([row["observed"] for row in rows], [rev, ollama["revision"]])
            server.calls.clear()
            pages[catalog] = pages[catalog].replace(rev.encode(), b"d" * 40)
            pages[manifest] = raw + b" "
            self.assertEqual([ids(row) for row in self.check_lock(1)], [{"lock.drift"}, {"lock.drift"}])
            self.assertEqual([req[1] for req in server.calls], [catalog, manifest])
            server.calls.clear()
            self.write(dict(hub, revision="main"), {"source": ollama["source"]})
            self.assertEqual([ids(row) for row in self.check_lock(1)], [{"lock.unpinned"}] * 2)
            self.assertFalse(server.calls)

    def test_mcp_root_and_offline(self):
        self.write(self.entry)
        args = {"path": self.path.name}
        with client() as c:
            self.assertTrue(c.call("verify_lock", args)["isError"])
        with client("--root", self.root, "--offline") as c:
            self.assertEqual(c.call("verify_lock", args)["structuredContent"]["exit_code"], 0)
            self.assertTrue(c.call("verify_lock", {"path": "../outside"})["isError"])
            self.write({"source": "https://hf.co/o/r", "revision": "a" * 40})
            self.assertEqual(c.call("verify_lock", args)["structuredContent"]["exit_code"], 2)

    def test_action_and_sarif_anchor(self):
        self.write(dict(self.entry, sha256="a" * 64))
        output = self.root / "result.sarif"
        args = ("warning", "16", "", BINARY, output)
        for target, lock in [("", ""), ("model", self.path.name), ("", "../outside")]:
            with self.assertRaises(ValueError):
                action_scan.scan(self.root, target, *args, lockfile=lock)
        self.assertEqual(action_scan.scan(self.root, "", *args, lockfile=self.path.name), 1)
        sarif = json.loads(output.read_bytes())
        self.assertEqual(sarif["version"], "2.1.0")
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "lock.drift")
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "./models.lock.json")
