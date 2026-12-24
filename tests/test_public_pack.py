"""Replay and aggregation integrity checks. No external traffic or model code."""
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import scan_public_pack as pack


class PackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pack.read_report(pack.ROOT / "bench")

    def test_saved_evidence_and_offline_modes(self):
        rows = self.report["rows"]
        self.assertEqual(len(set(pack.PACK)), 25)
        self.assertLessEqual(pack.spent(rows), pack.BUDGET)
        self.assertLess(pack.BUDGET, 25 * pack.MIB)
        self.assertEqual(pack.spent(rows), sum(sum(r["coverage"]["transfer"][key] for key in
                                              ("body_bytes", "response_header_bytes")) for r in rows))
        self.assertEqual(self.report["totals"]["nominal_weight_bytes"],
                         sum(f["size"] for r in rows for f in r["files"] if f["weight"] and f["bytes_read"]))
        rendered = pack.render(self.report)
        self.assertIn("4bbc676", rendered)
        self.assertIn(self.report["scanner_sha256"], rendered)
        self.assertNotIn("4bbc676", pack.render(dict(self.report, scanner_sha256="0" * 64)))
        self.assertNotIn("/resolve/", rendered)
        self.assertEqual(rendered, (pack.ROOT / "bench" / (pack.STEM + ".md")).read_text(encoding="utf-8"))
        self.assertEqual([r["source"] for r in rows], [pack.url_for(name) for name in pack.PACK])
        script = [sys.executable, "-I", str(pack.ROOT / "scripts" / "scan_public_pack.py")]
        self.assertEqual(subprocess.check_output(script, text=True).splitlines(), [r["source"] for r in rows])
        self.assertEqual(json.loads(subprocess.check_output([*script, "--check"])), self.report["totals"])

    def test_no_tokens_arbitrary_origins_or_out_of_budget_calls(self):
        with patch.dict(os.environ, {"HF_TOKEN": "private", "HOME": "private", "GITHUB_TOKEN": "private",
                                     "CURL_HOME": "private", "SSL_CERT_FILE": "certificate"}, clear=True):
            self.assertEqual(pack.public_env(), {"PATH": "/usr/bin:/bin", "SSL_CERT_FILE": "certificate"})
        for target in ["", "https://example.invalid/x", "org/name", pack.PACK[0] + "?query"]:
            with self.assertRaises(ValueError):
                pack.url_for(target)
        for ref in ["main", "a" * 39, "a" * 40 + "/../../x", "https://example.invalid"]:
            with self.assertRaises(ValueError):
                pack.url_for(pack.PACK[0], ref)
        last = pack.BUDGET - pack.HEADER_RESERVE - 64 * 1024
        self.assertEqual(pack.allowance(pack.PACK[0], last), 64)
        with self.assertRaises(ValueError):
            pack.allowance(pack.PACK[0], last + 1)

    def test_tampered_measurements_are_rejected(self):
        for key, value in [
            ("coverage.transfer.unmeasured_requests", 1), ("coverage.transfer.body_bytes", 0),
            ("coverage.transfer.response_header_bytes", pack.BUDGET),
            ("coverage.transfer.requests", -1), ("coverage.listed", 0), ("coverage.failed", 1),
            ("coverage.partial_files", 0), ("coverage.full_file_hashes", 99),
            ("nominal_weight_bytes", 0), ("elapsed_ms", float("nan")), ("max_model_kib", 1),
            ("replay_url", "https://example.invalid"), ("revision", None),
            ("manifest_sha256", "invalid"), ("summary.warning", 1), ("status", "review"),
        ]:
            with self.subTest(key=key):
                row = deepcopy(self.report["rows"][0])
                field = row
                for part in key.split(".")[:-1]:
                    field = field[part]
                field[key.split(".")[-1]] = value
                with self.assertRaises(ValueError):
                    pack.validate([row])
        rows = deepcopy(self.report["rows"])
        rows[-1]["revision"] = "sha256:" + "1" * 64
        with self.assertRaises(ValueError):
            pack.validate(rows)

    def test_interruption_refuses_unaccounted_resumption(self):
        with tempfile.TemporaryDirectory() as work, patch.object(pack, "scan_one", side_effect=ValueError("unknown")), \
                redirect_stdout(io.StringIO()):
            target = Path(work)
            with self.assertRaisesRegex(ValueError, "unknown"):
                pack.execute(Path(__file__), target)
            with self.assertRaisesRegex(ValueError, "Interrupted request"):
                pack.execute(Path(__file__), target, resume=True)
            with self.assertRaisesRegex(ValueError, "interrupted run"):
                pack.execute(Path(__file__), target)
            pack.scan_one.assert_called_once()

    def test_replay_never_imports_a_url_and_resumes_at_boundary(self):
        rows = deepcopy(self.report["rows"])
        replay = deepcopy(rows)
        for r in replay:
            r["source"] = r["replay_url"] = "https://example.invalid/ignore"
        for r in rows:
            r["source"] = pack.url_for(r["model"], r["revision"])
        with tempfile.TemporaryDirectory() as work, patch.object(pack, "scan_one", side_effect=rows[-2:]) as scan, \
                patch.object(pack.time, "sleep") as pause, redirect_stdout(io.StringIO()):
            target = Path(work)
            progress = target / (pack.STEM + ".partial.json")
            data = deepcopy(self.report)
            data["scanner_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
            data["rows"] = rows[:-2]
            pack.save(progress, data)
            with self.assertRaisesRegex(ValueError, "same selection"):
                pack.execute(Path(__file__), target, resume=True)
            result = pack.execute(Path(__file__), target, resume=True, replay=replay)
            self.assertEqual(result["totals"], self.report["totals"])
            self.assertEqual(pause.call_count, 2)
            self.assertEqual([call.args[1] for call in scan.call_args_list], [r["source"] for r in rows[-2:]])
            self.assertFalse(progress.exists())
            self.assertEqual(pack.read_report(target), result)

    def test_materializes_only_selected_metadata_and_finding_ids(self):
        row = self.report["rows"][0]
        doc = {"schema": "blood-triage/bom/v1", "source": row["source"], "revision": row["revision"],
               "limits": {"remote_bundle_bytes": row["max_model_kib"] * 1024}, "source_kind": row["provider"],
               "scanner_version": row["scanner_version"], "coverage": deepcopy(row["coverage"]),
               "manifest_sha256": row["manifest_sha256"], "summary": row["summary"], "status": row["status"],
               "weight_formats": row["formats"], "architectures": row["architectures"],
               "files": [dict(f, findings=[], prompt="do not publish") for f in row["files"]],
               "findings": [{"level": "info", "id": "test.info", "message": "do not publish"}]}
        args = (row["model"], row["source"], row["max_model_kib"], 0, 1, doc)
        got = pack.summarize(*args)
        self.assertNotIn("do not publish", json.dumps(got))
        self.assertEqual(got["files"], row["files"])
        doc["coverage"]["transfer"]["unmeasured_requests"] = 1
        with self.assertRaises(ValueError):
            pack.summarize(*args)
