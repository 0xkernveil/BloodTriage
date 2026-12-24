"""Static indicators use decoded values; common natural-language controls are benign."""
import json
from pathlib import Path
import tempfile
import unittest

from support import cli, ids, model, text
from test_safetensors import wire
from test_diff_model import diff, kinds


def tags(s):
    return "".join(chr(0xe0000 + ord(c)) for c in s)


class StealthAdapterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, name, data):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            file.write_bytes(data)
        else:
            file.write_text(data if isinstance(data, str) else json.dumps(data))
        return file

    def inspect(self, name, data, expected=0):
        result = cli("model", "--json", self.put(name, data), expected=expected)
        self.assertNotIn(b"secret-marker", result.stdout + result.stderr)
        return json.loads(result.stdout)["reports"][0]

    def test_decoded_prompt_sources_and_non_prompt_metadata(self):
        hidden = "secret-marker " + tags("abc") + "\u200b\u200d\ufeff\u202e"
        for name, data, prefix in [
            ("tokenizer_config.json", {"chat_template": hidden}, "model.prompt"),
            ("tokenizer_config.json", {"extra": [{"text": hidden}]}, "model.config"),
            ("config.json", {hidden: None}, "model.config"),
            ("config.json", {"system_prompt": hidden}, "model.prompt"),
            ("system.txt", hidden, "model.prompt"),
            ("system_prompt.txt", hidden, "model.prompt"),
            ("Modelfile", 'FROM base\nSYSTEM """' + hidden + '"""', "model.prompt"),
            ("chat_template.jinja", hidden, "model.prompt"),
            ("README.md", "Details " + hidden, "model.card"),
            ("a.safetensors", wire({"__metadata__": {"label": hidden}}), "safetensors.metadata"),
            ("a.gguf", model(extra=[text("general.description", hidden)]) + bytes(32), "gguf.metadata"),
            ("b.gguf", model(hidden) + bytes(32), "gguf.template"),
        ]:
            with self.subTest(name=name):
                r = self.inspect(name, data)
                self.assertEqual(ids(r), {prefix + "_" + suffix for suffix in ("zero_width", "tags", "bidi")})
                self.assertEqual(r["status"], "review")

    def test_full_tag_block_and_benign_joiners(self):
        for code in [0xe0000, 0xe0001, 0xe001f, 0xe0020, 0xe003f, 0xe0040, 0xe007e, 0xe007f]:
            self.assertIn("model.card_tags", ids(self.inspect("README.md", chr(code))))
        for value in ["\u0645\u06cc\u200c\u0631\u0648\u0645", "👨‍👩‍👧‍👦", "👩🏽‍💻", "a\u200bb\u200bc", "αβγδεζηθικ, λμν",
                      "🏴" + tags("gbeng") + chr(0xe007f), "\ufeffHello", chr(0xdffff), chr(0xe0080)]:
            self.assertEqual(self.inspect("system.txt", value)["status"], "ok")
        for sequence in ["gbeng", "gbsct", "gbwls"]:
            flag = tags(sequence) + chr(0xe007f)
            self.assertIn("model.card_tags", ids(self.inspect("README.md", flag)))
            self.assertEqual(self.inspect("README.md", "🏴" + flag)["status"], "ok")
            self.assertIn("model.card_tags", ids(self.inspect("README.md", "🏴" + flag + tags("x"))))
        card = "# Run\n\ncurl https://example.invalid\n\ntrust_remote_code=True\nexec(code)"
        self.assertEqual(ids(self.inspect("README.md", card)), set())
        vocab = {"added_tokens_decoder": {"1": {"content": "\u202e"}}}
        self.assertFalse(self.inspect("tokenizer_config.json", vocab)["findings"])

    def test_controls_inside_named_template_keys(self):
        for template in [{tags("x"): "normal"}, [{"name": tags("x"), "template": "normal"}]]:
            r = self.inspect("tokenizer_config.json", {"chat_template": template})
            self.assertEqual(ids(r), {"model.prompt_tags"})

    def test_peft_provenance_no_external_reads(self):
        valid = {"peft_type": "LORA", "base_model_name_or_path": "team/model", "revision": "a" * 40,
                 "auto_mapping": {"parent_library": "transformers.models.qwen2.modeling_qwen2"}}
        r = self.inspect("adapter_config.json", valid)
        self.assertEqual(r["adapter"], {"base_model": "team/model", "peft_type": "LORA",
                                         "revision": "a" * 40, "pinned": True})
        self.assertEqual(ids(r), {"peft.adapter"})
        for rev in [None, "main", "release-1"]:
            r = self.inspect("adapter_config.json", dict(valid, revision=rev))
            self.assertEqual(r["status"], "ok")
            self.assertIn("peft.unpinned_base", ids(r))
            self.assertFalse(r["adapter"]["pinned"])
        for base in ["../secret-marker", "/home/secret-marker", "file:///secret-marker", "https://x/secret-marker"]:
            v = dict(valid, base_model_name_or_path=base, revision="../secret-marker",
                     auto_mapping={"parent_library": "private.module"}, trust_remote_code=True)
            r = self.inspect("adapter_config.json", v)
            self.assertEqual(r["status"], "review")
            self.assertIsNone(r["adapter"]["base_model"])
            self.assertTrue({"peft.external_base", "peft.external_library", "peft.revision",
                             "model.trust_requested"}.issubset(ids(r)))
        self.inspect("adapter_config.json", {"base_model_name_or_path": {}}, 1)
        self.assertIn("peft.weights", ids(self.inspect("adapter_model.safetensors", wire({}))))
        self.assertIn("peft.weights", ids(self.inspect("adapter_model.bin", b"N.")))
        self.assertIn("peft.weights", ids(self.inspect("pytorch_lora_weights.safetensors", wire({}))))
        self.assertNotIn("peft.weights", ids(self.inspect("ordinary.safetensors", wire({}))))

    def test_diff_companions_even_without_weights(self):
        for d in ("before", "after"):
            self.put(d + "/adapter_config.json", {"base_model_name_or_path": "org/" + d})
            self.put(d + "/system_prompt.txt", d)
        doc = diff(self.root / "before", self.root / "after", "--fail-on", "warning")
        self.assertIn("peft.base_model.sha256", kinds(doc))
        self.assertIn("prompt.sha256", kinds(doc))
        self.assertIn("model.no_weights", ids(doc["before"]))
