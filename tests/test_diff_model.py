"""Package comparisons use stable relative names and never assume weight equality."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import os

from mock_registry import mock_registry
from support import cli, model
from test_safetensors import entry, wire


def diff(*args, expected=1):
    result = cli("diff-model", "--json", *args, expected=expected)
    assert b"private-marker" not in result.stdout + result.stderr
    doc = json.loads(result.stdout)
    assert doc["schema"] == "blood-triage/diff-model/v1"
    return doc


def kinds(doc, name=None):
    return {c["kind"] for c in doc["changes"] if name is None or c["subject"] == name}


class ModelDiffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old = Path(tmp.name, "old")
        self.new = Path(tmp.name, "new")
        for d in (self.old, self.new):
            d.mkdir()
            (d / "m.safetensors").write_bytes(wire({"a": entry()}) + b"x")

    def test_inventory_and_new_loaders(self):
        (self.old / "config.json").write_text('{"trust_remote_code":false}')
        (self.new / "config.json").write_text(json.dumps({
            "trust_remote_code": True, "auto_map": {"AutoModel": "private-marker--a.C"},
            "chat_template": "{{private-marker}}", "system_prompt": "private-marker"
        }))
        (self.new / "load.py").write_text("# private-marker")
        (self.old / "LICENSE.txt").write_text("private-marker")
        (self.new / "notes.txt").write_text("private-marker")
        doc = diff(self.old, self.new, "--fail-on", "warning")
        self.assertTrue(doc["comparable"] and doc["changed"])
        self.assertEqual(doc["before"]["revision"], "local")
        self.assertEqual(kinds(doc, "config.json"), {
            "file.changed", "file.size", "file.sha256", "auto_map.sha256", "trust_remote_code.sha256",
            "chat_template.sha256", "system_prompt.sha256"})
        self.assertEqual(kinds(doc, "load.py"), {"file.added"})
        self.assertEqual(kinds(doc, "notes.txt"), {"file.added"})
        self.assertEqual(kinds(doc, "LICENSE.txt"), {"file.removed"})
        self.assertEqual({f["id"] for f in doc["new_findings"]}, {
            "model.python", "model.custom_code", "model.external_code", "model.trust_requested"})
        diff(self.old, self.new, "--fail-on", "error", expected=0)
        diff(self.new, self.new, "--fail-on", "warning", expected=0)
        reverse = diff(self.new, self.old, "--fail-on", "warning", expected=0)
        self.assertEqual(reverse["resolved_findings"], doc["new_findings"])
        text = cli("diff-model", "-v", self.old, self.new, expected=1).stdout
        for expected in [b"new warning", b"auto_map.sha256", b"file.added", b"file.removed", b"file.changed"]:
            self.assertIn(expected, text)
        self.assertNotIn(b"private-marker", text)

    def test_new_and_removed_config_files_expose_loader_and_prompt_fields(self):
        (self.new / "config.json").write_text(json.dumps({
            "trust_remote_code": True, "auto_map": {"AutoModel": "private-marker.C"},
            "chat_template": "{{private-marker}}", "system_prompt": "private-marker"}))
        added = diff(self.old, self.new, "--fail-on", "warning")
        fields = {"auto_map.sha256", "trust_remote_code.sha256", "chat_template.sha256", "system_prompt.sha256"}
        self.assertEqual(kinds(added), {"file.added", *fields})
        removed = diff(self.new, self.old, "--fail-on", "warning", expected=0)
        self.assertEqual(kinds(removed), {"file.removed", *fields})
        self.assertTrue(all(c["before"] is None for c in added["changes"]))
        self.assertTrue(all(c["after"] is None for c in removed["changes"]))
        (self.new / "config.json").write_text('{"system_prompt":"private-marker"}')
        prompt = diff(self.old, self.new, "--fail-on", "warning")
        self.assertEqual(prompt["new_findings"], [])
        self.assertEqual(kinds(prompt), {"file.added", "system_prompt.sha256"})

    def test_peft_loader_change_with_unchanged_warning(self):
        for folder, library in [(self.old, "private-marker.one"), (self.new, "private-marker.two")]:
            (folder / "adapter_config.json").write_text(json.dumps({"auto_mapping": {"parent_library": library}}))
        doc = diff(self.old, self.new, "--fail-on", "warning")
        self.assertFalse(doc["new_findings"] or doc["resolved_findings"])
        change, = [c for c in doc["changes"] if c["kind"] == "peft.auto_mapping.sha256"]
        self.assertEqual(change["level"], "warning")
        for key, suffix in (("before", "one"), ("after", "two")):
            mapping = json.dumps({"parent_library": "private-marker." + suffix}).encode()
            self.assertEqual(change[key], hashlib.sha256(mapping).hexdigest())
        diff(self.new, self.new, "--fail-on", "warning", expected=0)

    def test_prompts_and_header_changes(self):
        for d, key in [(self.old, "a"), (self.new, "b")]:
            (d / "chat_template.jinja").write_text(f"private-marker {key}")
            (d / "m.gguf").write_bytes(model(key) + bytes(32))
            (d / "tokenizer_config.json").write_text(json.dumps({"chat_template": {"text": key}}))
            (d / "m.safetensors").write_bytes(wire({"__metadata__": {"note": key}, "t": entry()}) + b"x")
        doc = diff(self.old, self.new, "--fail-on", "warning")
        self.assertIn("prompt.sha256", kinds(doc, "chat_template.jinja"))
        self.assertIn("chat_template.sha256", kinds(doc, "tokenizer_config.json"))
        self.assertIn("tokenizer.chat_template.sha256", kinds(doc, "m.gguf"))
        self.assertIn("gguf.header_sha256", kinds(doc))
        self.assertIn("safetensors.metadata_sha256", kinds(doc))
        self.assertNotIn("safetensors.tensor_table_sha256", kinds(doc))
        (self.new / "m.safetensors").write_bytes(wire({"b": entry()}) + b"x")
        (self.new / "m.gguf").write_bytes(model(count=16) + bytes(64))
        changed = diff(self.old, self.new)
        self.assertIn("safetensors.tensor_table_sha256", kinds(changed))
        self.assertIn("gguf.tensor_table_sha256", kinds(changed))

    def test_no_invented_equality_or_disappearing_signals(self):
        for d, byte in [(self.old, b"x"), (self.new, b"y")]:
            (d / "m.safetensors").write_bytes(wire({"a": entry("U8", [80000], [0, 80000])}) + byte * 80000)
        doc = diff(self.old, self.new, expected=0)
        self.assertFalse(doc["changed"])
        self.assertIsNone(doc["after"]["files"][0]["sha256"])
        self.assertIn(b"cannot establish weight equality", cli("diff-model", self.old, self.new).stdout)
        (self.old / "config.json").write_text('{"trust_remote_code":true}')
        (self.new / "config.json").write_text("{")
        bad = diff(self.old, self.new, "--fail-on", "error")
        self.assertEqual(bad["resolved_findings"], [])
        self.assertIn("model.json", {f["id"] for f in bad["new_findings"]})
        partial = diff(self.old, self.new, "--max-model-files", "1", expected=2)
        self.assertFalse(partial["comparable"])
        self.assertFalse(partial["resolved_findings"] or partial["changes"])
        self.assertEqual(partial["before"]["bundle"]["skipped"], 1)
        missing = diff(self.old, self.new / "missing", expected=2)
        self.assertFalse(missing["comparable"])
        self.assertEqual(missing["after"]["findings"][0]["id"], "input.io")

    def test_mixed_prefix_coverage_is_not_a_file_change(self):
        from test_http import endpoint
        from test_model_formats import npy
        from test_onnx import graph_with_gap

        payload = bytes(300000)
        for name, raw in [("x.npy", npy("|u1", (len(payload),), payload)),
                          ("x.onnx", graph_with_gap(len(payload), b"") + payload)]:
            with self.subTest(name=name), endpoint(prefix=raw, payload_size=0) as srv:
                local = self.old / name
                local.write_bytes(raw)
                remote = srv.url + "/" + name
                for left, right, before, after in [(local, remote, "262144", "65536"),
                                                   (remote, local, "65536", "262144")]:
                    doc = diff(left, right, "--max-model-kib", "64", "--fail-on", "warning")
                    self.assertTrue(doc["comparable"] and doc["changed"])
                    self.assertEqual(doc["changes"], [{"kind": "coverage.prefix_bytes", "subject": name,
                                                       "before": before, "after": after, "level": "warning"}])
                self.assertEqual(srv.calls, [(0, 65535, None)] * 2)
                # With equal coverage, a changed payload byte is still evidence.
                self.assertFalse(diff(local, remote, expected=0)["changed"])
                local.write_bytes(raw[:1024] + b"x" + raw[1025:])
                self.assertEqual(kinds(diff(local, remote)), {"prefix.sha256", "file.changed"})

    def test_literal_names_order_and_usage(self):
        (self.new / "x\n\x1b.py").write_text("# private-marker")
        msg = cli("diff-model", self.old, self.new, expected=1).stdout
        self.assertNotIn(b"\x1b", msg)
        doc = diff("--", self.old, self.new)
        self.assertIn("file.added", kinds(doc))
        diff(self.old, self.new, "--fail-on", "warning", expected=0)
        for args in [[], ["a"], ["a", "b", "c"], ["--base", "a", "b"], ["--ndjson", "a", "b"],
                     ["--merkle", "a", "b"], ["--full", "a", "b"], ["--x86", "a", "b"],
                     ["--range", "a", "b"], ["--base", "v1", "--head", "v2", "https://hf.co/a/b@rev"]]:
            cli("diff-model", *args, expected=2)


@unittest.skipUnless(shutil.which("openssl") and Path("/usr/bin/curl").exists(), "needs TLS fixture tools")
class RegistryDiffTests(unittest.TestCase):
    old_id = "a" * 40
    new_id = "b" * 40
    size = 8 * 2**30
    root = "https://hf.co/o/r"

    def pages(self):
        pages = {}
        for rev, sha in [("old", self.old_id), ("new", self.new_id)]:
            config = b"{}" if rev == "old" else b'{"auto_map":{"AutoModel":"private-marker.X"}}'
            listing = [{"rfilename": name, "blobId": sha} for name in ("config.json", "m.gguf", "x.txt")]
            pages[f"/api/models/o/r/revision/{rev}?blobs=true"] = json.dumps({
                "id": "o/r", "sha": sha, "siblings": listing}).encode()
            pages[f"/o/r/resolve/{sha}/config.json"] = config
            prefix = model(count=self.size // 4)
            pages[f"/o/r/resolve/{sha}/m.gguf"] = (prefix, len(prefix) + self.size)
        return pages

    def test_pinned_commits_remote_names_and_bounded_weight_evidence(self):
        pages = self.pages()
        with mock_registry(pages) as srv, patch.dict(os.environ, TEST_TOKEN="private-marker"):
            doc = diff(self.root + "@old", self.root + "@new?secret=private-marker", "--bearer-env", "TEST_TOKEN")
            self.assertEqual(doc["before"]["revision"], self.old_id)
            self.assertEqual(doc["after"]["revision"], self.new_id)
            self.assertEqual(doc["after"]["range_requests"], 1)
            self.assertLess(doc["after"]["bytes_read"], 67000)
            self.assertEqual(kinds(doc, "m.gguf"), {"file.changed", "manifest.object_id"})
            self.assertIn("file.changed", kinds(doc, "x.txt"))
            self.assertIn("auto_map.sha256", kinds(doc, "config.json"))
            self.assertEqual([x[1] for x in srv.calls], list(pages))
            self.assertEqual([x[2] for x in srv.calls if x[2]], ["bytes=0-65535"] * 2)
            self.assertTrue(all(x[3] == "Bearer private-marker" for x in srv.calls))
            self.assertNotIn("private-marker", json.dumps(doc))
            other = diff("--base", "old", "--head", "new", self.root)
            self.assertEqual(other["changes"], doc["changes"])
            self.assertEqual(other["new_findings"], doc["new_findings"])

    def test_selection_and_object_id_change_independently(self):
        from test_onnx import message, model as graph

        pages = {}
        variant = "model_q4.onnx"
        marked = graph(message(1, message(4, "Identity") + message(7, "custom")))
        for rev, sha in [("old", self.old_id), ("new", self.new_id)]:
            names = [variant, "model.onnx"] if rev == "old" else [variant]
            pages[f"/api/models/o/r/revision/{rev}?blobs=true"] = json.dumps({
                "sha": sha, "siblings": [{"rfilename": name, "blobId": sha} for name in names]}).encode()
            pages[f"/o/r/resolve/{sha}/{variant}"] = (marked, len(marked))
        pages[f"/o/r/resolve/{self.old_id}/model.onnx"] = (graph(), len(graph()))
        with mock_registry(pages):
            old, new = self.root + "@old", self.root + "@new"
            entered = diff(old, new, "--fail-on", "warning")
            left = diff(new, old, "--fail-on", "warning")
            for doc in (entered, left):
                self.assertEqual(kinds(doc, variant), {"coverage.selected", "manifest.object_id", "file.changed"})
                self.assertEqual([c["level"] for c in doc["changes"] if c["kind"] == "coverage.selected"], ["warning"])
            self.assertIn("onnx.custom_domain", {f["id"] for f in entered["new_findings"]})
            self.assertEqual(left["resolved_findings"], [])
            # A direct weight link narrows coverage without deleting the other weight.
            direct = self.root + "/blob/old/" + variant
            narrowed = diff(direct, old, "--fail-on", "warning")
            self.assertEqual(kinds(narrowed), {"coverage.selected"})
            self.assertEqual(narrowed["resolved_findings"], [])
            expanded = diff(old, direct, "--fail-on", "warning")
            self.assertIn("onnx.custom_domain", {f["id"] for f in expanded["new_findings"]})

    def test_local_vs_remote_normalization_and_missing_revision(self):
        with mock_registry(self.pages()) as srv, tempfile.TemporaryDirectory() as tmp:
            prefix = model(count=self.size // 4)
            with Path(tmp, "m.gguf").open("wb") as fd:
                fd.write(prefix)
                fd.truncate(len(prefix) + self.size)
            Path(tmp, "config.json").write_text("{}")
            Path(tmp, "x.txt").write_text("private-marker")
            doc = diff(tmp, self.root + "/tree/old", expected=0)
            self.assertFalse(doc["changed"])
            self.assertEqual(doc["before"]["files"][1]["bytes_read"], 65536)
            error = diff(self.root + "@new", self.root + "@missing", expected=2)
            self.assertFalse(error["comparable"])
            self.assertEqual(error["after"]["findings"][0]["id"], "http.status")
            self.assertEqual(error["resolved_findings"], [])
            srv.calls.clear()
            wrong = "c" * 40
            srv.pages[f"/api/models/o/r/revision/{wrong}?blobs=true"] = srv.pages["/api/models/o/r/revision/old?blobs=true"]
            doc = diff(tmp, self.root + "@" + wrong, expected=2)
            self.assertEqual(doc["after"]["findings"][0]["id"], "model.manifest")
            self.assertEqual(len(srv.calls), 1)
