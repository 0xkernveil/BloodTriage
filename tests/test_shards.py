"""Selection and shard inventory checks against a loopback Hub."""
import json
import shutil
import unittest

from mock_registry import mock_registry
from support import cli, ids, model

REV = "c" * 40
BASE = f"/o/r/resolve/{REV}/"
URL = "https://hf.co/o/r"


def pages(files):
    return {"/api/models/o/r/revision/main?expand=sha&expand=siblings":
            json.dumps({"sha": REV, "siblings": [{"rfilename": name} for name in files]}).encode(),
            **{BASE + name: body for name, body in files.items()}}


@unittest.skipUnless(shutil.which("openssl"), "requires TLS fixture tools")
class ShardTests(unittest.TestCase):
    def setUp(self):
        raw = model() + bytes(32)
        self.weight = (raw, len(raw))

    def test_reserved_weight_survives_quant_selection(self):
        files = {"config.json": b"{}", "a-Q4.gguf": self.weight, "z.gguf": self.weight}
        with mock_registry(pages(files)):
            doc = json.loads(cli("model", "--bom", "--max-model-files", "1", URL, expected=2).stdout)
        self.assertEqual([f["name"] for f in doc["files"]], ["z.gguf"])
        self.assertEqual(doc["coverage"]["skipped"], 1)
        self.assertEqual(doc["coverage"]["outside_selection"], 1)

    def test_invalid_member_takes_precedence_over_shard_warning(self):
        with mock_registry(pages({"x-00001-of-00002.gguf": self.weight, "config.json": b"{"})):
            doc = json.loads(cli("model", "--bom", URL, expected=1).stdout)
        self.assertEqual(ids(doc), {"gguf.missing_shard"})
        self.assertEqual(doc["status"], "invalid")

    def test_complete_and_missing_shard_including_direct_selection(self):
        files = {f"x-{i:05}-of-00004.gguf": self.weight for i in [3, 1, 4, 2]}
        with mock_registry(pages(files)) as server:
            complete = json.loads(cli("model", "--bom", URL).stdout)
            self.assertEqual(complete["coverage"]["checked"], 4)
            self.assertFalse(ids(complete))
            del files["x-00002-of-00004.gguf"]
            server.pages = pages(files)
            for url in (URL, URL + "/blob/main/x-00001-of-00004.gguf"):
                partial = json.loads(cli("model", "--bom", "--fail-on", "warning", url, expected=1).stdout)
                self.assertEqual(ids(partial), {"gguf.missing_shard"})
                self.assertIn("00002-of-00004", partial["findings"][0]["message"])
                self.assertEqual(len(partial["files"]), 3 if url == URL else 1)

    def test_25_quants_preserve_companions_and_report_outside_selection(self):
        files = {f"m-Q4_K_M-{i:02}.gguf": self.weight for i in reversed(range(25))}
        companions = {"README.md": b"model", "config.json": b"{}", "chat.jinja": b"hello", "run.py": b"pass"}
        files.update(companions)
        with mock_registry(pages(files)) as server:
            doc = json.loads(cli("model", "--bom", URL).stdout)
            coverage = doc["coverage"]
            self.assertEqual([coverage[k] for k in ("listed", "selected", "checked", "skipped", "outside_selection")],
                             [29, 16, 16, 0, 13])
            self.assertEqual({call[1] for call in server.calls[1:5]}, {BASE + x for x in companions})
            self.assertEqual({f["name"] for f in doc["files"]} - companions.keys(),
                             {f"m-Q4_K_M-{i:02}.gguf" for i in range(12)})
            self.assertEqual(len(coverage["unchecked_preview"]), 13)
            for item in coverage["unchecked_preview"]:
                self.assertEqual(item["reason"], "variant")
                self.assertIn(REV, item["url"])
            server.pages = pages(dict(reversed(list(files.items()))))
            again = json.loads(cli("model", "--bom", URL).stdout)
            self.assertEqual(again["files"], doc["files"])
            self.assertEqual(again["coverage"]["unchecked_preview"], coverage["unchecked_preview"])

    def test_distinct_weights_still_exhaust_budget_and_split_members_have_explicit_scope(self):
        with mock_registry(pages({"a.gguf": self.weight, "b.gguf": self.weight})) as server:
            doc = json.loads(cli("model", "--bom", "--max-model-files", "1", URL, expected=2).stdout)
            self.assertEqual(doc["coverage"]["skipped"], 1)
            server.pages = pages({f"m-{i:05}-of-00003.gguf": self.weight for i in [3, 1, 2]})
            doc = json.loads(cli("model", "--bom", "--max-model-files", "1", URL).stdout)
            self.assertEqual(doc["files"][0]["name"], "m-00001-of-00003.gguf")
            self.assertEqual(doc["coverage"]["outside_selection"], 2)
            self.assertEqual([f["reason"] for f in doc["coverage"]["unchecked_preview"]], ["shard", "shard"])
