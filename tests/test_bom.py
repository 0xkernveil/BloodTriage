"""Coverage, loader evidence, provenance, redaction and partial-hash semantics."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from mock_registry import mock_registry
from support import cli, header, model, tensor, text
from test_safetensors import entry, wire


def bom(path, *args, expected=0):
    run = cli("model", "--bom", *args, path, expected=expected)
    assert b"secret-marker" not in run.stdout + run.stderr
    doc = json.loads(run.stdout)
    assert doc["schema"] == "blood-triage/bom/v1"
    assert doc["scanner_version"] == "0.5.0"
    counts = Counter(f["level"] for source in [doc, *doc["files"]] for f in source["findings"])
    assert all(doc["summary"][level] == counts[level] for level in ("info", "warning", "error"))
    return doc


class BomTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_inventory_formats_provenance_and_coverage(self):
        (self.root / "config.json").write_text(json.dumps({
            "architectures": ["Qwen2ForCausalLM", "Qwen2ForCausalLM"], "chat_template": "{{secret-marker}}",
            "auto_map": {"AutoModel": "secret-marker--mod.N"}, "trust_remote_code": True}))
        (self.root / "adapter_config.json").write_text(json.dumps({
            "peft_type": "LORA", "base_model_name_or_path": "team/base", "revision": "c" * 40}))
        (self.root / "m.gguf").write_bytes(model(count=65536) + bytes(4 * 65536))
        (self.root / "adapter_model.safetensors").write_bytes(wire({"a": entry()}) + b"x")
        (self.root / "notes.txt").write_text("secret-marker")
        doc = bom(self.root, "--fail-on", "warning", expected=1)
        self.assertEqual((doc["revision"], doc["source_kind"], doc["status"]), ("local", "local", "review"))
        self.assertIsNone(doc["manifest_sha256"])
        self.assertEqual(doc["architectures"], ["Qwen2ForCausalLM", "llama"])
        self.assertEqual(doc["weight_formats"], ["GGUF", "Safetensors"])
        self.assertEqual({f["id"] for f in doc["external_code"]},
                         {"model.custom_code", "model.external_code", "model.trust_requested"})
        self.assertEqual(doc["summary"]["warning"], 3)
        files = {f["name"]: f for f in doc["files"]}
        self.assertTrue(files["adapter_config.json"]["adapter"]["pinned"])
        self.assertTrue(files["adapter_model.safetensors"]["adapter_weight"])
        self.assertIsNone(files["m.gguf"]["sha256"])
        self.assertEqual(len(files["m.gguf"]["header_sha256"]), 64)
        c = doc["coverage"]
        self.assertTrue(c["complete_for_selection"])
        self.assertEqual([c[k] for k in ("listed", "selected", "checked", "failed", "skipped",
                                         "outside_selection", "full_file_hashes", "partial_files")],
                         [5, 4, 4, 0, 0, 1, 3, 1])
        self.assertEqual(c["unchecked_preview"][0]["name"], "notes.txt")
        self.assertEqual(c["bytes_read"], sum(f["bytes_read"] for f in files.values()))
        self.assertIsNone(doc["limits"]["remote_bundle_bytes"])
        self.assertEqual(bom(self.root, "--json"), doc)
        partial = bom(self.root, "--max-model-files", "2", expected=2)
        self.assertEqual(partial["coverage"]["skipped"], 2)
        self.assertTrue(partial["coverage"]["budget_exhausted"])
        self.assertFalse(partial["coverage"]["complete_for_selection"])
        self.assertEqual(partial["limits"]["max_files"], 2)

    def test_untrusted_gguf_labels_are_not_rendered_as_change_kinds(self):
        p = self.root / "one.gguf"
        other = self.root / "two.gguf"
        key = "tokenizer.chat_template.bad\n\x1b[31msecret-marker"
        for path, template in [(p, "old"), (other, "new")]:
            path.mkdir()
            (path / "w.gguf").write_bytes(header(
                [text("general.architecture", "secret-marker /path"), text(key, template)], [tensor()]) + bytes(32))
        doc = bom(p)
        self.assertIsNone(doc["files"][0]["architecture"])
        self.assertEqual(doc["architectures"], [])
        label = "tokenizer.chat_template[" + hashlib.sha256(key.encode()).hexdigest() + "]"
        self.assertEqual(doc["files"][0]["fingerprints"][0]["key"], label)
        out = cli("diff-model", p, other, expected=1).stdout
        self.assertNotIn(b"secret-marker", out)
        self.assertNotIn(b"\x1b", out)
        self.assertIn((label + ".sha256").encode(), out)

    def test_bundled_scripts_and_python_calls_are_code_signals(self):
        (self.root / "model.gguf").write_bytes(model() + bytes(32))
        (self.root / "setup.sh").write_bytes(b"# setup")
        (self.root / "example.py").write_bytes(b"def example(text): return eval(text)")
        doc = bom(self.root)
        self.assertEqual({(s["path"], s["id"]) for s in doc["external_code"]},
                         {("setup.sh", "model.script"), ("example.py", "model.python"),
                          ("example.py", "model.python_exec")})

    def test_direct_and_failure_cases(self):
        path = self.root / "x.safetensors"
        path.write_bytes(wire({}))
        doc = bom(path)
        self.assertEqual(doc["files"][0]["name"], path.name)
        self.assertEqual(doc["coverage"]["checked"], 1)
        self.assertEqual(doc["files"][0]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertIsNone(doc["revision"])
        path.write_bytes(b"bad")
        self.assertEqual(bom(path, expected=1)["summary"]["error"], 1)
        failed = bom(self.root / "missing", expected=2)
        self.assertEqual(failed["files"], [])
        self.assertFalse(failed["coverage"]["complete_for_selection"])
        for args in [("model", "--bom", "a", "b"), ("scan", "--bom", "a"), ("model", "--sarif", "--bom", "a"),
                     ("diff-model", "--bom", "a", "b"), ("model", "--bom", "--ndjson", "a")]:
            cli(*args, expected=2)

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_transfer_caps_before_ranges_and_charges_rejected_responses(self):
        rev = "c" * 40
        manifest = json.dumps({"sha": rev, "siblings": [{"rfilename": "m.gguf"}]}).encode()
        raw = model(count=2**20)
        url = "https://hf.co/o/r"
        key = f"/o/r/resolve/{rev}/m.gguf"
        pages = {"/api/models/o/r/revision/main?expand=sha&expand=siblings": manifest,
                 key: (raw, len(raw) + 4 * 2**20)}
        with mock_registry(pages) as srv:
            doc = bom(url, "--max-model-kib", "64", expected=2)
            self.assertTrue(doc["coverage"]["budget_exhausted"])
            self.assertEqual(len(srv.calls), 1)
            self.assertEqual(doc["coverage"]["transfer"]["body_bytes"], len(manifest))
            doc = bom(url, "--max-model-kib", "65")
            transfer = doc["coverage"]["transfer"]
            self.assertEqual(transfer["requests"], 2)
            self.assertEqual(transfer["unmeasured_requests"], 0)
            self.assertEqual(transfer["body_bytes"], len(manifest) + 65536)
            self.assertGreater(transfer["response_header_bytes"], 0)
            srv.pages[key] = b"ignored range"
            doc = bom(url, "--max-model-kib", "65", expected=2)
            self.assertEqual(doc["coverage"]["bytes_read"], len(manifest))
            self.assertEqual(doc["coverage"]["transfer"]["body_bytes"], len(manifest) + len(b"ignored range"))
        for bad in ("63", "98305", "0", "999999999999999999999"):
            cli("model", "--bom", "--max-model-kib", bad, url, expected=2)

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_repeated_ollama_adapter_layers(self):
        prefix = model(count=2**20)
        total = len(prefix) + 4 * 2**20
        media = "application/vnd.ollama.image.adapter"
        layers = [{"mediaType": kind, "size": total, "digest": "sha256:" + digit * 64}
                  for digit, kind in zip("abc", ["application/vnd.ollama.image.model", media, media])]
        pages = {"/v2/library/test/manifests/latest": json.dumps({"schemaVersion": 2, "layers": layers}).encode()}
        for layer in layers:
            pages["/v2/library/test/blobs/" + layer["digest"]] = (prefix, total)
        with mock_registry(pages):
            files = bom("https://ollama.com/library/test")["files"]
        self.assertEqual([f["name"] for f in files if f["adapter_weight"]], [media, media + "#2"])
        self.assertEqual([f["name"] for f in files if any(x["id"] == "peft.weights" for x in f["findings"])],
                         [media, media + "#2"])

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_remote_revision_and_declared_layer_hash(self):
        sha = "a" * 40
        hub = json.dumps({"sha": sha, "siblings": [{"rfilename": "m.gguf"}]}).encode()
        digest = "f" * 64
        prefix = model(count=2**20)
        total = len(prefix) + 4 * 2**20
        manifest = json.dumps({"schemaVersion": 2, "layers": [
            {"mediaType": "application/vnd.ollama.image.model", "size": total, "digest": "sha256:" + digest}
        ]}).encode()
        pages = {"/api/models/o/r/revision/test?expand=sha&expand=siblings": hub,
                 f"/o/r/resolve/{sha}/m.gguf": (prefix, total),
                 "/v2/library/test/manifests/latest": manifest,
                 f"/v2/library/test/blobs/sha256:{digest}": (prefix, total)}
        with mock_registry(pages):
            h = bom("https://hf.co/o/r@test?auth=secret-marker")
            self.assertEqual(h["source_kind"], "huggingface")
            self.assertEqual(h["revision"], sha)
            self.assertEqual(h["manifest_sha256"], hashlib.sha256(hub).hexdigest())
            self.assertEqual(h["coverage"]["bytes_read"], len(hub) + 65536)
            self.assertEqual(h["limits"]["remote_bundle_bytes"], 96 * 2**20)
            o = bom("https://ollama.com/library/test")
            self.assertEqual(o["source_kind"], "ollama")
            self.assertEqual(o["revision"], "sha256:" + hashlib.sha256(manifest).hexdigest())
            self.assertEqual(o["files"][0]["declared_sha256"], digest)
            self.assertIsNone(o["files"][0]["sha256"])
            self.assertTrue(o["files"][0]["weight"])
            self.assertEqual(o["coverage"]["range_requests"], 1)
