"""Exercise the cached compiler path offline in a separate checkout."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from support import ROOT


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.script = self.root / "scripts/bootstrap.sh"
        self.script.parent.mkdir()
        shutil.copy2(ROOT / "scripts/bootstrap.sh", self.script)
        self.blood = self.root / ".local/toolchain/blood"
        self.blood.parent.mkdir(parents=True)
        (self.root / "package.blood").write_text('Package { name: "fixture", src: "src", deps: [] }')
        (self.root / "package.lock").write_text("Lock { deps: [] }")

    @unittest.skipUnless((ROOT / ".local/toolchain/blood").is_file(), "requires make bootstrap")
    def test_valid_cached_compiler(self):
        shutil.copy2(ROOT / ".local/toolchain/blood", self.blood)
        run = subprocess.run([self.script], capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b"blood 0.0.22 ", run.stdout)

    def test_tampered_cache_rejected_before_version_probe(self):
        self.blood.write_text("#!/bin/sh\ntouch executed\necho 'blood 0.0.22 (fake)'\n")
        self.blood.chmod(0o755)
        run = subprocess.run([self.script], capture_output=True, timeout=15)
        self.assertFalse((self.root / "executed").exists())
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(b"SHA-256", run.stderr)
