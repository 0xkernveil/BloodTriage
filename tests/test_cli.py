import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

from native import elf, mach, pe, universal
from support import BINARY, cli, ids, model, one, scan


class CLITests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_usage_and_literal_operands(self):
        self.assertIn(b"blood-triage", cli("--version").stdout)
        self.assertIn(b"range", cli("--help").stdout)
        for args in [[], ["--unknown"], ["--max-header-mib", "0", "test"],
                     ["--max-file-mib", "42949672960", "test"], ["--format", "xml", "test"],
                     ["--fail-on", "bogus", "test"], ["diff", "one"], ["--format"]]:
            with self.subTest(args=args):
                self.assertIn(b"blood-triage", cli(*args, expected=2).stderr)
        err = cli("--format", "wrong", "--json", self.base, expected=2)
        self.assertIn(b"Use --format", err.stderr)
        self.assertFalse(err.stdout)
        (self.base / "-literal").write_bytes(elf())
        self.assertIn(b"ELF64", cli("--", "-literal", cwd=self.base).stdout)

    def test_uri_schemes_require_explicit_local_paths(self):
        for scheme in ["fTps", "sftp", "SSH", "data", "ws", "WSS", "http", "Https", "a+b-c.1"]:
            result = cli(scheme + ":SECRET", expected=2, cwd=self.base)
            self.assertNotIn(b"SECRET", result.stdout + result.stderr)
        name = "data:literal"
        (self.base / name).write_bytes(model() + bytes(32))
        self.assertIn(b"GGUF", cli("--", name, cwd=self.base).stdout)
        self.assertIn(b"GGUF", cli("./" + name, cwd=self.base).stdout)
        cli("diff", "--range", "./" + name, "--", name, cwd=self.base)

    def test_walk_is_ordered_and_does_not_follow_links(self):
        (self.base / "b").write_bytes(elf())
        folder = self.base / "a"
        folder.mkdir()
        (folder / "test").write_bytes(pe())
        (folder / "cycle").symlink_to(self.base)
        (self.base / "ignore").write_text("ordinary text")
        (self.base / "link").symlink_to(self.base / "b")
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.base / "fifo")
            self.assertEqual(one(self.base / "fifo", expected=2)["status"], "unsupported")
        result = scan(self.base)
        self.assertEqual([r["format"] for r in result["reports"]], ["PE32+", "ELF64"])
        self.assertEqual(result["summary"]["skipped"], 3 + int(hasattr(os, "mkfifo")))
        self.assertEqual(one(self.base / "link", expected=2)["status"], "unsupported")
        lines = cli("--ndjson", self.base).stdout.splitlines()
        self.assertEqual([json.loads(l) for l in lines], result["reports"])

    def test_error_exit_and_keep_scanning(self):
        good = self.base / "ok"
        bad = self.base / "bad"
        good.write_bytes(pe())
        bad.write_bytes(b"GGUF")
        missing = self.base / "missing"
        result = scan(bad, missing, good, expected=2)
        self.assertEqual([r["status"] for r in result["reports"]], ["invalid", "error", "ok"])
        self.assertEqual(result["summary"]["errors"], 1)
        self.assertEqual(result["summary"]["invalid"], 1)
        d = json.loads(cli("diff", "--json", good, missing, expected=2).stdout)
        self.assertFalse(d["comparable"])
        self.assertIsNone(d["content_equal"])
        self.assertEqual(d["after_findings"][0]["id"], "input.io")

    def test_budget_is_checked_before_whole_file_read(self):
        path = self.base / "oversize"
        path.write_bytes(elf() + bytes(1 << 20))
        r = one(path, "--max-file-mib", "1", expected=2)
        self.assertIn("limit.file", ids(r))
        self.assertEqual(r["bytes_read"], 512)
        self.assertIsNone(r["sha256"])

    def test_every_recognizable_truncated_prefix(self):
        # A partial TAR can already contain a complete member. Assert the
        # status of each top-level input independently of member reports.
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as out:
            out.writestr("a", mach())
        tape = io.BytesIO()
        with tarfile.open(fileobj=tape, mode="w") as out:
            info = tarfile.TarInfo("a")
            info.size = len(mach())
            out.addfile(info, io.BytesIO(mach()))
        # Include the two end blocks, exclude tarfile's optional record padding.
        fixtures = {
            "elf": (4, elf(text=b"abc")), "pe": (2, pe()), "mach": (4, mach()),
            "fat": (4, universal()), "gguf": (4, model() + bytes(32)),
            "zip": (4, zipped.getvalue()), "tar": (262, tape.getvalue()[:2048]),
        }
        inputs = set()
        for kind, (start, data) in fixtures.items():
            for length in range(start, len(data)):
                path = self.base / f"{kind}-{length}"
                path.write_bytes(data[:length])
                inputs.add(str(path))
        result = scan(self.base, expected=1)
        self.assertEqual(result["summary"]["skipped"], 0)
        self.assertEqual(result["summary"]["errors"], 0)
        self.assertEqual({r["path"] for r in result["reports"] if r["status"] == "invalid"}, inputs)

    def test_text_safety_json_escaping_and_sarif(self):
        path = self.base / "αβγδ #\n\x1b[2J"
        path.write_bytes(elf(symbol="ptrace"))
        r = one(path)
        self.assertEqual(r["path"], str(path))
        stdout = cli("--verbose", path).stdout
        self.assertNotIn(b"\x1b", stdout)
        self.assertNotIn(b"#\n", stdout)
        doc = json.loads(cli("--sarif", path).stdout)
        self.assertEqual(doc["version"], "2.1.0")
        result = doc["runs"][0]["results"][0]
        self.assertEqual(result["level"], "warning")
        self.assertEqual(result["ruleId"], "binary.sensitive_import")
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertIn("%CE%B1%CE%B2%CE%B3%CE%B4%20%23%0A%1B", uri)

    def test_diff_json_and_sarif_exit(self):
        x, y = self.base / "x", self.base / "y"
        x.write_bytes(elf())
        y.write_bytes(elf(flags=7))
        d = json.loads(cli("diff", "--json", x, x).stdout)
        self.assertEqual(d["changes"], [])
        self.assertTrue(d["content_equal"])
        diff = json.loads(cli("diff", "--sarif", x, y, expected=1).stdout)
        rules = [f["ruleId"] for f in diff["runs"][0]["results"]]
        self.assertIn("diff.section.permissions", rules)
        self.assertIn("binary.writable_code", rules)

    def test_empty_directory_and_ordinary_data(self):
        empty = scan(self.base)
        self.assertEqual(empty["reports"], [])
        path = self.base / "text"
        path.write_text("test")
        self.assertEqual(one(path, expected=2)["status"], "unsupported")
        self.assertEqual(scan(self.base)["summary"]["skipped"], 1)

    def test_java_class_is_not_a_broken_universal_image(self):
        blob = bytes.fromhex("cafebabe 0000 003d 0018 0a00020003")
        (self.base / "App.class").write_bytes(blob)
        with zipfile.ZipFile(self.base / "app.jar", "w") as archive:
            archive.writestr("App.class", blob)
        result = scan(self.base)
        self.assertEqual(result["summary"]["skipped"], 1)
        self.assertEqual([r["format"] for r in result["reports"]], ["ZIP"])
        self.assertEqual(result["reports"][0]["archive"]["skipped"], 1)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.zip = self.base / "samples.zip"
        self.tar = self.base / "samples.tar"

    def test_zip_detects_crc_failure(self):
        blob = elf()
        with zipfile.ZipFile(self.zip, "w") as archive:
            archive.writestr("a", blob)
        data = bytearray(self.zip.read_bytes())
        data[data.index(blob) + 32] ^= 1
        self.zip.write_bytes(data)
        self.assertIn("zip.invalid", ids(one(self.zip, expected=1)))

    def test_archives_are_scanned_without_disk_extraction(self):
        with zipfile.ZipFile(self.zip, "w", zipfile.ZIP_DEFLATED) as z, tarfile.open(self.tar, "w") as t:
            for name, blob in [
                ("sub/file", elf()), ("binary", pe()), ("notes", b"hello"),
                ("model.gguf", model() + bytes(32)), ("truncated", b"GGUF")
            ]:
                z.writestr(name, blob)
                info = tarfile.TarInfo(name)
                info.size = len(blob)
                t.addfile(info, io.BytesIO(blob))
        for archive in [self.zip, self.tar]:
            r = scan(archive, expected=1)
            summaries = r["summary"]
            self.assertEqual(summaries["reports"], 5)
            self.assertEqual(summaries["invalid"], 1)
            self.assertEqual(r["reports"][-1]["archive"]["scanned"], 4)
            self.assertEqual(r["reports"][-1]["archive"]["skipped"], 1)
            self.assertEqual(r["reports"][0]["path"], f"{archive}!/sub/file")
        self.assertEqual(set(self.base.iterdir()), {self.zip, self.tar})
        d = json.loads(cli("diff", "--json", self.zip, self.tar, expected=2).stdout)
        self.assertFalse(d["comparable"])

    def test_zip_traversal_links_and_nested_archive(self):
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("../outside", elf())
            z.writestr("nested", b"PK\x03\x04")
            sym = zipfile.ZipInfo("symlink")
            sym.create_system = 3
            sym.external_attr = 0o120777 << 16
            z.writestr(sym, b"/etc")
        r = one(self.zip)
        self.assertEqual(r["status"], "review")
        self.assertEqual(r["archive"]["skipped"], 3)
        self.assertTrue({"archive.nested", "archive.path", "archive.link"} <= ids(r))

    def test_nested_zip_named_gguf_is_invalid(self):
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as archive:
            archive.writestr("not-scanned", elf())
        with zipfile.ZipFile(self.zip, "w") as archive:
            archive.writestr("nested.gguf", nested.getvalue())
        child, parent = scan(self.zip, expected=1)["reports"]
        self.assertEqual(child["status"], "invalid")
        self.assertEqual(ids(child), {"gguf.magic"})
        self.assertEqual(parent["archive"]["scanned"], 1)
        self.assertEqual(parent["archive"]["skipped"], 0)

    def test_tar_skips_absolute_symlink_and_forward_hardlink(self):
        with tarfile.open(self.tar, "w") as archive:
            root = tarfile.TarInfo("./")
            root.type = tarfile.DIRTYPE
            archive.addfile(root)
            for name, kind, target in [("sym", tarfile.SYMTYPE, "/absolute"),
                                       ("hard", tarfile.LNKTYPE, "target")]:
                info = tarfile.TarInfo(name)
                info.type, info.linkname = kind, target
                archive.addfile(info)
            data = elf()
            info = tarfile.TarInfo("target")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        child, parent = scan(self.tar)["reports"]
        self.assertEqual(child["format"], "ELF64")
        self.assertEqual(child["images"][0]["imports"], ["puts"])
        self.assertEqual([f["id"] for f in parent["findings"]], ["archive.link"] * 2)
        self.assertEqual(parent["archive"]["skipped"], 2)

    def test_zip_expansion_limit(self):
        with zipfile.ZipFile(self.zip, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("highly-compressible", bytes(2 << 20))
        report = one(self.zip, expected=2)
        self.assertIn("limit.expansion", ids(report))
        self.assertEqual(report["archive"]["unpacked_bytes"], 0)

    def test_tar_skips_links_and_rejects_traversal(self):
        with tarfile.open(self.tar, "w") as t:
            info = tarfile.TarInfo("link")
            info.type = tarfile.SYMTYPE
            info.linkname = "target"
            t.addfile(info)
        self.assertIn("archive.link", ids(one(self.tar)))
        with tarfile.open(self.tar, "w") as t:
            t.addfile(tarfile.TarInfo("../outside"))
        self.assertIn("tar.invalid", ids(one(self.tar, expected=1)))

    def test_tar_keeps_path_checks_when_skipping_link_targets(self):
        for first, second in [("abc", "./ABC"), ("leaf", "leaf/child"), ("a", "a/../outside")]:
            with self.subTest(first=first, second=second):
                with tarfile.open(self.tar, "w") as archive:
                    archive.addfile(tarfile.TarInfo(first))
                    archive.addfile(tarfile.TarInfo(second))
                self.assertIn("tar.invalid", ids(one(self.tar, expected=1)))

    def test_larger_tar_and_missing_terminator(self):
        blob = model(count=65536) + bytes(65536 * 4)
        with tarfile.open(self.tar, "w", format=tarfile.PAX_FORMAT) as t:
            info = tarfile.TarInfo("nested/" + "x" * 150)
            info.size = len(blob)
            t.addfile(info, io.BytesIO(blob))
        r = scan(self.tar)
        self.assertEqual(r["reports"][0]["model"]["tensor_count"], 1)
        self.assertEqual(r["reports"][-1]["archive"]["unpacked_bytes"], len(blob))
        self.tar.write_bytes(self.tar.read_bytes()[:2560])
        self.assertIn("tar.invalid", ids(one(self.tar, expected=1)))
