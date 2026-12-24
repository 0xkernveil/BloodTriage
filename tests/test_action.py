"""Exercise the Action boundary offline, without uploading or using runner secrets."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from support import BINARY, ROOT, model
from mock_registry import mock_registry

sys.path.insert(0, str(ROOT / "scripts"))
import action_scan  # noqa: E402


class ActionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.workspace = self.work / "workspace"
        self.workspace.mkdir()
        self.sarif = self.work / "results.sarif"

    def test_scanner_exit_preserved_and_local_path_not_shell_input(self):
        target = "--model $(echo hello).gguf"
        (self.workspace / target).write_bytes(model("__globals__") + bytes(32))
        code = action_scan.scan(self.workspace, target, "warning", "16", "", BINARY, self.sarif)
        self.assertEqual(code, 1)
        item = json.loads(self.sarif.read_bytes())["runs"][0]["results"][0]
        self.assertEqual(item["level"], "warning")
        self.assertIn("%20", item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        self.assertNotIn("modelUri", item.get("properties", {}))
        self.assertRaises(FileExistsError, action_scan.scan, self.workspace, target, "error", "16", "", BINARY, self.sarif)

    def test_scan_output_even_on_budget_failure_and_gate(self):
        group = self.workspace / "models"
        group.mkdir()
        (group / "config.json").write_text("{}")
        (group / "demo.gguf").write_bytes(model() + bytes(32))
        environment = dict(os.environ, GITHUB_WORKSPACE=str(self.workspace), GITHUB_OUTPUT=str(self.work / "output"),
                           RUNNER_TEMP=str(self.work), TARGET="models", FAIL_ON="error", MAX_FILES="1",
                           UPLOAD="false", SARIF_ANCHOR="")
        subprocess.run([sys.executable, "-I", ROOT / "scripts" / "action_scan.py"], env=environment,
                       check=True, capture_output=True, timeout=10)
        values = dict(line.split("=", 1) for line in (self.work / "output").read_text().splitlines())
        self.assertEqual(values["exit-code"], "2")
        sarif = json.loads(Path(values["sarif-file"]).read_text())
        self.assertEqual(sarif["runs"][0]["results"][-1]["ruleId"], "limit.bundle")
        action = (ROOT / "action.yml").read_text()
        self.assertLess(action.index("upload-sarif@"), action.index("Apply the policy"))
        gate = action.rsplit("run: |", 1)[1]
        for value, expected in [("0", 0), ("1", 1), ("2", 2), ("", 2)]:
            p = subprocess.run(["bash", "-eu", "-c", gate], env={"SCAN_EXIT": value}, capture_output=True)
            self.assertEqual(p.returncode, expected)

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_remote_alert_anchored_to_declaration_and_preserves_uri(self):
        anchor = "models lock.txt"
        (self.workspace / anchor).write_text("https://hf.co/o/r")
        sha = "a" * 40
        raw = model("__globals__") + bytes(32)
        pages = {"/api/models/o/r/revision/main?expand=sha&expand=siblings":
                 json.dumps({"sha": sha, "siblings": [{"rfilename": "m.gguf"}]}).encode(),
                 f"/o/r/resolve/{sha}/m.gguf": (raw, len(raw))}
        with mock_registry(pages):
            code = action_scan.scan(self.workspace, "https://hf.co/o/r", "warning", "16", anchor, BINARY, self.sarif)
        self.assertEqual(code, 1)
        item = json.loads(self.sarif.read_bytes())["runs"][0]["results"][0]
        self.assertEqual(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "models%20lock.txt")
        self.assertEqual(item["properties"]["modelUri"], f"https://huggingface.co/o/r/resolve/{sha}/m.gguf")

    @unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
    def test_response_body_limit_and_environment_boundary(self):
        rev = "c" * 40
        catalog = json.dumps({"sha": rev, "siblings": [{"rfilename": "m.gguf"}]}).encode()
        with mock_registry({"/api/models/o/r/revision/main?expand=sha&expand=siblings": catalog}) as srv:
            result = action_scan.scan(self.workspace, "https://hf.co/o/r", "warning", "16", "", BINARY,
                                      self.sarif, max_model_kib="64")
            self.assertEqual(result, 2)
            self.assertEqual(len(srv.calls), 1)
            self.assertIn(b"limit.bundle_bytes", self.sarif.read_bytes())
        from unittest.mock import patch
        with patch.dict(os.environ, {"GITHUB_TOKEN": "secret", "HF_TOKEN": "secret",
                                     "FOO": "secret", "tmpdir": "temp"}, clear=True):
            self.assertEqual(action_scan.scanner_env(), {"PATH": "/usr/bin:/bin", "tmpdir": "temp"})

    def test_untrusted_parameters_are_rejected_before_launch(self):
        (self.workspace / "link").symlink_to(self.work)
        for target in ("../", "link", "file:///test", "http://localhost/r", "https://hf.co/../r",
                       "https://huggingface.co/o/r?token=hidden", "https://hf.co.evil.example/o/r"):
            self.assertRaises(ValueError, action_scan.scan, self.workspace, target, "warning", "16", "", BINARY, self.sarif)
        for cap in ("63", "98305", "--help", "64.0", "0128 "):
            self.assertRaises(ValueError, action_scan.scan, self.workspace, ".", "warning", "16", "", BINARY,
                              self.sarif, max_model_kib=cap)
        self.assertFalse(self.sarif.exists())
        for level, limit in [("warning", "0"), ("warning", "1234"), ("info", "--help"), ("none", "2")]:
            self.assertRaises(ValueError, action_scan.scan, self.workspace, ".", level, limit, "", BINARY, self.sarif)
