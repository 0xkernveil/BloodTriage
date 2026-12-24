import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from native import elf, mach, pe, universal
from support import BINARY, cli, ids, one


class ImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "input"

    def report(self, content, *opts, expected=0):
        self.path.write_bytes(content)
        return one(self.path, *opts, expected=expected)

    def test_elf_symbols_nx_and_code(self):
        data = elf()
        r = self.report(data, "--x86")
        self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(r["format"], "ELF64")
        img = r["images"][0]
        self.assertEqual(img["imports"], ["puts"])
        self.assertIn("NX_STACK", img["flags"])
        self.assertEqual(img["x86"]["bytes_scanned"], 4096)
        self.assertEqual(img["sections"][1]["entropy"], 0)
        self.assertEqual(img["sections"][1]["permissions"], "r-x")

    def test_elf_executable_stack_and_changed_imports(self):
        self.path.write_bytes(elf())
        changed = self.base / "new"
        changed.write_bytes(elf(text=bytes(range(256))*16, symbol="ptrace", stack=7, flags=7))
        r = one(changed)
        self.assertEqual(ids(r), {"binary.sensitive_import", "elf.executable_stack",
                                  "binary.writable_code", "binary.high_entropy"})
        self.assertEqual(r["status"], "review")
        self.assertEqual(r["images"][0]["sections"][1]["entropy"], 8.0)
        d = json.loads(cli("diff", "--json", self.path, changed, expected=1).stdout)
        changes = {c["kind"]: c for c in d["changes"]}
        self.assertEqual(changes["import.added"]["after"], "ptrace")
        self.assertEqual(changes["import.removed"]["before"], "puts")
        self.assertEqual(changes["section.entropy"]["level"], "warning")
        self.assertIn("section.permissions", changes)
        self.assertIn("flag.added", changes)
        self.assertIn("flag.removed", changes)
        self.assertFalse(d["content_equal"])
        changed.write_bytes(elf(section=b".extra"))
        d = json.loads(cli("diff", "--json", self.path, changed, expected=1).stdout)
        self.assertEqual({c["kind"] for c in d["changes"]} & {"section.removed","section.added"},
                         {"section.removed","section.added"})

    def test_explicit_isa_and_merkle_changes(self):
        self.path.write_bytes(elf(text=b"\x90" * 3))
        changed = self.base / "new"
        changed.write_bytes(elf(text=b"\xc5\xf8\x77"))
        result = cli("diff", "--x86", "--merkle", "--json", self.path, changed, expected=1)
        changes = {c["kind"]: c for c in json.loads(result.stdout)["changes"]}
        self.assertEqual(changes["x86.extension.added"]["after"], "VEX")
        self.assertEqual(changes["merkle_sha256"]["after"], one(changed, "--merkle")["merkle_sha256"])
        self.assertEqual(one(changed)["images"][0]["x86"], None)

    def test_pe32_and_pe32_plus_names_and_ordinals(self):
        for plus in (False, True):
            with self.subTest(plus=plus):
                r = self.report(pe(plus=plus))
                self.assertEqual(r["format"], "PE32+" if plus else "PE32")
                img = r["images"][0]
                self.assertEqual(img["libraries"], ["KERNEL32.dll"])
                self.assertEqual(img["imports"], ["KERNEL32.dll!#42", "KERNEL32.dll!GetProcAddress"])
                self.assertEqual(img["flags"], ["DYNAMIC_BASE", "NX_COMPAT"])
                self.assertEqual(r["status"], "ok")
                self.assertIn("binary.runtime_import", ids(r))
                cli("--fail-on", "info", self.path, expected=1)

    def test_pe_distinct_iat_binding_and_terminators(self):
        for plus in (False, True):
            fmt = "<Q" if plus else "<I"
            stride = struct.calcsize(fmt)
            data = bytearray(pe(plus=plus))
            struct.pack_into("<I", data, 0x310, 0x1160)
            data[0x360:0x378] = data[0x340:0x358]
            self.assertEqual(len(self.report(data)["images"][0]["imports"]), 2)
            for stamp in (0, 1234, 0xffffffff):
                for index, value in [(0, 0x12345678), (1, 0), (2, 1)]:
                    with self.subTest(plus=plus, stamp=stamp, index=index):
                        changed = data.copy()
                        struct.pack_into("<I", changed, 0x304, stamp)
                        struct.pack_into(fmt, changed, 0x360 + index * stride, value)
                        if stamp and index == 0:
                            self.assertEqual(len(self.report(changed)["images"][0]["imports"]), 2)
                        else:
                            self.assertIn("pe.import_directory", ids(self.report(changed, expected=1)))

    def test_pe_permissions_and_bounds(self):
        r = self.report(pe(write=True, symbol="WriteProcessMemory"))
        self.assertIn("binary.writable_code", ids(r))
        self.assertIn("binary.sensitive_import", ids(r))
        self.assertIn("binary.section_bounds", ids(self.report(pe()[:-1], expected=1)))
        malformed = bytearray(pe())
        struct.pack_into("<I", malformed, 152 + 112 + 8, 0x5000)
        self.assertIn("pe.import_directory", ids(self.report(malformed, expected=1)))

    def test_pe_rejects_partial_or_malformed_imports(self):
        for offset, fmt, value in [
            (0x300, "I", 0x5000),           # unmapped lookup table
            (0x310, "I", 0x5000),           # unmapped address table
            (0x300, "I", 0x13fc),           # only half a PE32+ thunk fits
            (0x30c, "I", 0x5000),           # unmapped DLL
            (0x380, "B", 0),                # empty DLL
            (0x314, "I", 1),                # partial terminator
            (152 + 112 + 12, "I", 20),      # no room for terminator
            (0x348, "Q", 0x5000),           # bad name after a valid function
            (0x348, "Q", 0x8000000000010001),  # reserved ordinal bits
            (0x340, "Q", (1 << 32) + 0x11a0),
            (0x3a2, "B", 0),                # empty function
        ]:
            with self.subTest(offset=offset, value=value):
                data = bytearray(pe())
                struct.pack_into("<" + fmt, data, offset, value)
                r = self.report(data, expected=1)
                self.assertEqual(r["status"], "invalid")
                self.assertIn("pe.import_directory", ids(r))
                self.assertFalse(r["images"])

    def test_pe_thunks_and_names_require_mapped_terminators(self):
        for plus in (False, True):
            with self.subTest(plus=plus):
                data = bytearray(pe(plus=plus))
                struct.pack_into("<I", data, 0x300, 0)  # lookup falls back to FirstThunk
                self.assertEqual(len(self.report(data)["images"][0]["imports"]), 2)
                struct.pack_into("<I", data, 0x310, 0x13f8 if plus else 0x13fc)
                struct.pack_into("<I", data, 0x5f8 if plus else 0x5fc, 0x11a0)
                data.extend(bytes(16))  # zero bytes outside the section cannot terminate the table
                self.assertIn("pe.import_directory", ids(self.report(data, expected=1)))
                data = bytearray(pe(plus=plus))
                data[0x3a2:] = b"x" * (len(data) - 0x3a2)
                data.append(0)
                self.assertIn("pe.import_directory", ids(self.report(data, expected=1)))

    def test_pe_import_limits_cannot_return_partial_success(self):
        for kind in ("descriptor", "thunk", "name", "combined"):
            with self.subTest(kind=kind):
                data = bytearray(pe())
                data.extend(bytes(0x50000))
                for offset in (8, 16):
                    struct.pack_into("<I", data, 152 + 240 + offset, len(data) - 0x200)
                # Reuse a single table or name many times to exercise work before deduplication.
                if kind == "descriptor":
                    struct.pack_into("<II", data, 152 + 112 + 8, 0x3000, 4098 * 20)
                    data[0x2200:0x2200 + 4097 * 20] = data[0x300:0x314] * 4097
                elif kind == "name":
                    data[0x3a2:0x3a2 + 4097] = b"x" * 4097
                else:
                    struct.pack_into("<I", data, 0x300, 0x3000)
                    struct.pack_into("<I", data, 0x310, 0x3000)
                    count = 32769 if kind == "thunk" else 1100
                    data[0x2200:0x2200 + count * 8] = struct.pack("<Q", 0x11a0) * count
                    if kind == "combined":
                        data[0x3a2:0x3a2 + 4000] = b"x" * 4000
                r = self.report(data, expected=2)
                self.assertIn("limit.imports", ids(r))
                self.assertFalse(r["images"])

    def test_table_overflow_and_unsupported_elf(self):
        data = bytearray(elf())
        struct.pack_into("<Q", data, 128 + 2 * 64 + 24, 2**64 - 17)
        self.assertIn("binary.section_bounds", ids(self.report(data, expected=1)))
        data[4] = 1
        self.assertEqual(self.report(data, expected=2)["status"], "unsupported")
        self.assertIn("elf.header", ids(self.report(elf()[:60], expected=1)))

    def test_mach_universal_combines_import_budgets(self):
        count = 16385
        data = bytearray(universal()[:64])
        for i, (cpu, sub) in enumerate([(0x1000007, 3), (0x100000C, 0)]):
            image = bytearray(mach(cpu, sub))
            struct.pack_into("<II", image, 16, 1, 24)
            image.extend(struct.pack("<6I", 2, 24, 56, count, 56 + 16 * count, 3))
            image.extend(struct.pack("<IBBHQ", 1, 1, 0, 0, 0) * count + b"\0x\0")
            struct.pack_into(">5I", data, 8 + i * 20, cpu, sub, len(data), len(image), 0)
            data.extend(image)
        r = self.report(data, expected=2)
        self.assertIn("limit.imports", ids(r))
        self.assertEqual(len(r["images"]), 1)

    def test_mach_universal_slices(self):
        img = self.report(mach())["images"][0]
        self.assertEqual(img["signature"], "absent")
        r = self.report(universal())
        self.assertEqual([x["arch"] for x in r["images"]], ["x86_64", "arm64"])
        bad = self.report(universal(overlap=True), expected=1)
        self.assertIn("macho.slice_overlap", ids(bad))
        self.assertIn("macho.fat_table", ids(self.report(universal()[:20], expected=1)))

    @unittest.skipUnless(sys.platform == "darwin", "requires system Mach-O images and codesign")
    def test_real_mach_slices_and_apple_codesign(self):
        r = one("/bin/ls", "--codesign")
        self.assertEqual(r["codesign"], "verified")
        self.assertEqual(r["sha256"], hashlib.sha256(Path("/bin/ls").read_bytes()).hexdigest())
        arches = subprocess.check_output(["/usr/bin/lipo", "-archs", "/bin/ls"], text=True).split()
        self.assertEqual(set(arches), {i["arch"] for i in r["images"]})
        for img in r["images"]:
            self.assertTrue(img["sections"])
            self.assertTrue(img["libraries"])
            self.assertNotEqual(img["signature"], "absent")

    @unittest.skipUnless(sys.platform == "darwin", "requires an ad-hoc signed Darwin build")
    def test_changed_page_does_not_pass_adhoc(self):
        r = one(BINARY)
        img = r["images"][0]
        if img["signature"] != "adhoc_verified":
            self.skipTest("build uses a different signature scheme")
        data = bytearray(BINARY.read_bytes())
        section = next(s for s in img["sections"] if s["name"] == "__TEXT,__text")
        data[img["offset"] + section["offset"]] ^= 1
        changed = self.report(data, expected=1)
        self.assertIn("macho.page_hash", ids(changed))
        self.assertEqual(changed["images"][0]["signature"], "adhoc_invalid")
        diff = json.loads(cli("diff", "--json", BINARY, self.path, expected=1).stdout)
        self.assertIn("signature", [c["kind"] for c in diff["changes"]])
        self.assertFalse(diff["comparable"])
