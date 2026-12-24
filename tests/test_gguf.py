"""Independent byte-level GGUF fixtures and complete/prefix hash checks."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from support import cli, header, ids, model, one, string, tensor, text


MIB = 1 << 20


def root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + root(leaves[:split]) + root(leaves[split:])).digest()


class ModelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "data.bin"

    def report(self, content, *args, expected=0):
        self.path.write_bytes(content)
        return one(self.path, *args, expected=expected)

    def test_strict_gguf_versions_and_padding(self):
        for version in [2, 3]:
            content = header([], [tensor(count=1)], version=version) + bytes(32)
            report = self.report(content)
            self.assertEqual(report["model"]["expected_size"], len(content))
            self.assertEqual(report["model"]["version"], version)
            self.assertEqual(report["sha256"], hashlib.sha256(content).hexdigest())
            self.assertIn("gguf.truncated", ids(self.report(content[:-1], expected=1)))

    def test_overlap_gap_duplicate_and_invalid_extent(self):
        for reason, tensors in [
            ("gguf.tensor_order", [tensor("x"), tensor("y", offset=0)]),
            ("gguf.tensor_gap", [tensor("x"), tensor("y", offset=64)]),
            ("gguf.bad_tensor", [tensor("x"), tensor("x", offset=32)]),
            ("gguf.bad_tensor", [tensor("x", count=0)]),
            ("gguf.bad_tensor", [tensor("x", count=(1 << 64) - 1)]),
            ("gguf.bad_tensor", [tensor("x", dtype=65535)]),
            ("gguf.bad_tensor", [tensor("x", offset=1)]),
        ]:
            with self.subTest(reason=reason, tensors=tensors):
                report = self.report(header([], tensors) + bytes(96), expected=1)
                self.assertIn(reason, ids(report))
                self.assertEqual(report["status"], "invalid")
                self.assertIsNone(report["model"])

    def test_reject_malformed_metadata(self):
        key = string("test")
        for reason, fields in [
            ("gguf.metadata", [text("general.name", "a"), text("general.name", "b")]),
            ("gguf.metadata", [text("same", "x"), text("same", "y")]),
            ("gguf.metadata", [key + struct.pack("<IB", 7, 2)]),
            ("gguf.metadata", [key + struct.pack("<I", 123)]),
            ("gguf.limits", [key + struct.pack("<IIQ", 9, 9, 0)]),
            ("gguf.limits", [key + struct.pack("<IQ", 8, 1 << 63)]),
            ("gguf.alignment", [string("general.alignment") + struct.pack("<II", 4, 3)]),
            ("gguf.alignment", [string("general.alignment") + struct.pack("<II", 4, 4)]),
            ("gguf.template_type", [string("tokenizer.chat_template") + struct.pack("<II", 4, 2)]),
            ("gguf.template_encoding", [text("tokenizer.chat_template", b"\xff")]),
            ("gguf.key_encoding", [text(b"key\xff", "foo")]),
        ]:
            with self.subTest(fields=fields):
                report = self.report(header(fields, []), expected=1)
                self.assertIn(reason, ids(report))

    def test_header_budget_exhaustion_is_not_a_valid_model(self):
        content = model(extra=[text("extra", "q" * (MIB + 512))]) + bytes(32)
        report = self.report(content, "--max-header-mib", "1", expected=2)
        self.assertIn("limit.header", ids(report))
        self.assertIsNone(report["sha256"])
        self.assertEqual(report["bytes_read"], MIB)

    def test_finding_limit_preserves_the_terminal_error(self):
        entries = [text(f"tokenizer.chat_template.v{i}", "__globals__ __builtins__") for i in range(129)]
        result = self.report(header(entries, []), expected=2)
        self.assertEqual(result["status"], "error")
        self.assertEqual(len(result["findings"]), 128)
        self.assertEqual(result["findings"][-1]["id"], "limit.templates")
        self.assertEqual(result["omitted_findings"], 129)
        d = json.loads(cli("diff", "--json", self.path, self.path, expected=2).stdout)
        self.assertEqual(d["after_omitted_findings"], 129)
        self.assertFalse(d["comparable"])

    def test_templates_are_fingerprinted_without_rendering_or_dumping(self):
        template = "sensitive-marker {{ __globals__ }}"
        fields = [text("tokenizer.chat_template.tools", "{{ tools }}")]
        report = self.report(model(template, extra=fields) + bytes(32))
        self.assertNotIn("sensitive-marker", json.dumps(report))
        self.assertIn("gguf.template_indicator", ids(report))
        templates = report["model"]["templates"]
        self.assertEqual(len(templates), 2)
        self.assertEqual(templates[0]["sha256"], hashlib.sha256(template.encode()).hexdigest())
        cli("--fail-on", "warning", self.path, expected=1)

    def test_overlapping_trailer_completes_local_digest(self):
        for start in (65504, 65536):
            payload = start - len(model())
            trailer = b"MZ" + bytes(65568 - start - 2)
            data = model(count=payload // 4) + bytes(payload) + trailer
            for opts in ((), ("--full",), ("--merkle",)):
                with self.subTest(start=start, opts=opts):
                    r = self.report(data, *opts)
                    self.assertEqual(r["scope"], "full")
                    self.assertEqual(r["bytes_read"], len(data))
                    self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
                    self.assertEqual(r["model"]["trailing_sample_sha256"], hashlib.sha256(trailer).hexdigest())
                    if "--merkle" in opts:
                        self.assertEqual(r["merkle_sha256"], root([data]).hex())

    def test_sparse_model_reads_header_and_exact_trailer(self):
        size = 8 * (1 << 30)
        prefix = model(count=size // 4)
        with self.path.open("wb") as target:
            target.write(prefix)
            target.seek(size, 1)
            target.write(b"\x7fELF demo")
        r = one(self.path, "--max-file-mib", "1")
        self.assertEqual(r["size"], len(prefix) + size + 9)
        self.assertEqual(r["bytes_read"], 65536 + 9)
        self.assertEqual(r["model"]["expected_size"], len(prefix) + size)
        self.assertIn("gguf.trailing_magic", ids(r))
        self.assertIsNone(r["sha256"])
        self.assertIsNone(r["merkle_sha256"])

    def test_hashing_large_models_streams_fixed_size_leaves(self):
        for length in (MIB, 2 * MIB + 32, 4 * MIB):
            with self.subTest(length=length):
                data = model(count=length // 4) + (b"example!" * (length // 8))
                r = self.report(data, "--merkle")
                self.assertEqual(r["scope"], "full")
                self.assertEqual(r["bytes_read"], len(data))
                self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(r["merkle_sha256"], root([data[i:i+MIB] for i in range(0, len(data), MIB)]).hex())

    def test_payload_only_change_requires_full_read(self):
        prefix = model(count=MIB // 4)
        self.path.write_bytes(prefix + bytes(MIB))
        changed = self.base / "new.gguf"
        changed.write_bytes(prefix + bytes(MIB - 1) + b"x")
        d = json.loads(cli("diff", "--json", self.path, changed).stdout)
        self.assertIsNone(d["content_equal"])
        self.assertFalse(d["compared_full_files"])
        self.assertFalse(d["changed"])
        d = json.loads(cli("diff", self.path, changed, "--full", "--json", expected=1).stdout)
        self.assertFalse(d["content_equal"])
        self.assertTrue(d["compared_full_files"])
        self.assertTrue(d["changed"])
        self.assertEqual([x["kind"] for x in d["changes"]], ["sha256"])

    def test_quantization_comes_from_descriptors(self):
        types = [tensor("scalar", count=1), tensor("row", count=32, offset=32, dtype=2)]
        sample = header([], types) + bytes(64)
        r = self.report(sample)
        self.assertEqual(r["model"]["tensor_types"], [
            {"name": "F32", "count": 1, "bytes": 4},
            {"name": "Q4_0", "count": 1, "bytes": 18},
        ])
        other = self.base / "new"
        types[1] = tensor("row", count=32, offset=32, dtype=8)
        other.write_bytes(header([], types) + bytes(96))
        d = json.loads(cli("diff", "--json", self.path, other, expected=1).stdout)
        tensor_changes = [c["subject"] for c in d["changes"] if c["kind"] == "gguf.tensor_type"]
        self.assertEqual(tensor_changes, ["Q4_0", "Q8_0"])

    def test_diff_template_and_unexpected_bytes(self):
        self.path.write_bytes(model() + bytes(32))
        other = self.base / "new"
        other.write_bytes(model("different template") + bytes(32) + b"MZ demo")
        d = json.loads(cli("diff", "--json", self.path, other, expected=1).stdout)
        self.assertTrue(d["comparable"])
        kinds = {x["kind"] for x in d["changes"]}
        self.assertIn("gguf.chat_template", kinds)
        self.assertIn("gguf.trailing_bytes", kinds)
        self.assertIn("gguf.header_sha256", kinds)
        self.assertNotIn("gguf.tensor_table_sha256", kinds)
        self.assertFalse(d["content_equal"])

    def test_invalid_is_distinct_from_unsupported(self):
        self.assertIn("gguf.truncated_header", ids(self.report(b"GGUF", expected=1)))
        unknown = self.report(header([], [], version=4), expected=2)
        self.assertEqual(unknown["status"], "unsupported")
        self.path = self.base / "wrong.gguf"
        self.assertIn("gguf.magic", ids(self.report(b"bogus", expected=1)))

    def test_template_indicators_without_template_disclosure(self):
        for marker in ["__mro__", "__class__", "self._TemplateReference", "cycler.__init__",
                       "lipsum.__globals__", "joiner.__init__"]:
            r = self.report(model(marker) + bytes(32))
            self.assertIn("gguf.template_indicator", ids(r))
        for marker in ["PowerShell", "Invoke-WebRequest", "Invoke-Expression", "CMD.EXE",
                       "/Bin/sh", "BASH -c", "Curl ", "wGet ", "Base64 -d", "Eval(", "Exec("]:
            r = self.report(model(marker + " HTTPS://private-marker.example") + bytes(32))
            self.assertIn("gguf.template_exec", ids(r))
            self.assertIn(("gguf.template_url", "warning"), {(f["id"], f["level"]) for f in r["findings"]})
            self.assertNotIn("private-marker", json.dumps(r))
        r = self.report(model("Http://private-marker.example") + bytes(32))
        self.assertEqual(r["findings"][0]["level"], "info")
        self.assertEqual(r["status"], "ok")
        for code in [*range(0x202a, 0x202f), *range(0x2066, 0x206a)]:
            self.assertIn("gguf.template_bidi", ids(self.report(model(chr(code)) + bytes(32))))

    def test_template_command_boundaries(self):
        for value in ["retrieval(query)", "executor(", "_exec(x)", "https://example.org/bin/shapes",
                      "/bin/sh.exe", "/bin/sh-test", "/bin/sh_1", "myPowerShell", "1invoke-webrequest",
                      "_invoke-expression", "acmd.exe", "xbash -c", "libcurl ", "mywget ", "xbase64 -d"]:
            with self.subTest(value=value):
                r = self.report(model(value) + bytes(32))
                self.assertNotIn("gguf.template_exec", ids(r))
                self.assertEqual(r["status"], "ok")
        for value in ["retrieval(query) EVAL(x)", "{{exec(x)}}", "/bin/shapes /bin/sh;",
                      "/bin/sh", "/bin/sh|cat", "a;curl url"]:
            with self.subTest(value=value):
                self.assertIn("gguf.template_exec", ids(self.report(model(value) + bytes(32))))

    def test_partial_metadata_does_not_remove_templates(self):
        old = self.base / "old.gguf"
        old.write_bytes(model() + bytes(32))
        self.path.write_bytes(header([text(b"bad\xff", "x"), text("tokenizer.chat_template", "{{ messages }}")],
                                     [tensor()]) + bytes(32))
        d = json.loads(cli("diff", "--json", old, self.path, expected=1).stdout)
        self.assertFalse(d["comparable"])
        self.assertNotIn("gguf.chat_template", {c["kind"] for c in d["changes"]})

    def test_absent_and_empty_strings_differ(self):
        old = self.base / "old.gguf"
        old.write_bytes(header([], []))
        self.path.write_bytes(header([text("general.name", ""), text("general.architecture", "")], []))
        d = json.loads(cli("diff", "--json", old, self.path, expected=1).stdout)
        for kind in ("gguf.architecture", "gguf.name"):
            self.assertIn((kind, None, ""), {(c["kind"], c["before"], c["after"]) for c in d["changes"]})

    def test_old_sarif_warning_has_old_location(self):
        old = self.base / "old.gguf"
        old.write_bytes(model("__mro__") + bytes(32))
        self.path.write_bytes(model() + bytes(32))
        run = cli("diff", "--sarif", "--fail-on", "warning", old, self.path, expected=1)
        results = json.loads(run.stdout)["runs"][0]["results"]
        warning = next(r for r in results if r["ruleId"] == "gguf.template_indicator")
        self.assertEqual(warning["level"], "warning")
        self.assertEqual(warning["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], old.as_uri())
