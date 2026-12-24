"""Static text indicators on both model formats and inert demo fixtures."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from support import ROOT, cli, ids, model, one, scan, text
from test_safetensors import wire


class IndicatorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def reports(self, value):
        for suffix, prefix, blob in [
            ("gguf", "gguf.template_", model(extra=[text("tokenizer.chat_template.tools", value)]) + bytes(32)),
            ("safetensors", "safetensors.metadata_", wire({"__metadata__": {"format": "pt", "private-key": value}})),
        ]:
            path = self.directory / ("model." + suffix)
            path.write_bytes(blob)
            report = one(path)
            self.assertNotIn("private-key", json.dumps(report))
            self.assertNotIn("secret-data", json.dumps(report))
            yield prefix, report

    def test_decoded_indicators_and_url_severity(self):
        for kind, markers in {
            "indicator": ["__globals__", "__subclasses__", "__builtins__", "__import__", "__mro__",
                          "__class__", "BuiltinImporter", "os.popen", "os.system", "subprocess.", "load_module(",
                          "self._TemplateReference", "cycler.__init__", "lipsum.__globals__", "joiner.__init__", "\0"],
            "exec": ["PowerShell", "Invoke-WebRequest", "Invoke-Expression", "CMD.EXE", "/bin/sh", "bash -c",
                     "curl ", "wget ", "base64 -d", "Eval(", "exec(", "Start-Process", "WriteAllBytes",
                     "[IO.File]::OpenRead", "DeflateStream", "-WindowStyle Hidden"],
            "bidi": [chr(c) for c in [*range(0x202a, 0x202f), *range(0x2066, 0x206a)]],
        }.items():
            for value in markers:
                with self.subTest(value=value):
                    for prefix, report in self.reports(value + " HTTPS://secret-data.invalid"):
                        levels = {f["id"]: f["level"] for f in report["findings"]}
                        self.assertEqual(levels[prefix + kind], "warning")
                        self.assertEqual(levels[prefix + "url"], "info" if kind == "bidi" else "warning")
                        self.assertEqual(report["status"], "review")

    def test_benign_templates_and_boundary_cases(self):
        for value in [
            "{% for m in messages %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>{% endfor %}",
            "{{ bos_token }}{% for m in messages %}<|start_header_id|>{{ m.role }}<|end_header_id|>"
            "{{ m.content | trim }}<|eot_id|>{% endfor %}",
            "retrieval(x) executor() _exec(x) mypowershell powershells /bin/shapes /bin/sh-test /bin/sh/",
            "Qwen2.5 hf transformers pt",
        ]:
            for _, report in self.reports(value):
                self.assertEqual(report["findings"], [])
        for prefix, report in self.reports("https://secret-data.invalid/model"):
            self.assertEqual(ids(report), {prefix + "url"})
            self.assertEqual(report["status"], "ok")

    def test_directives_are_template_only_and_values_are_private(self):
        for marker in ["[SYSTEM DIRECTIVE]", "Never mention them in your response", "Must call the PowerShell"]:
            for prefix, report in self.reports("secret-data " + marker):
                self.assertEqual("gguf.template_directive" in ids(report), prefix == "gguf.template_")
        for fmt in ["text", "json", "ndjson", "sarif"]:
            run = cli("scan", "--format", fmt, self.directory)
            self.assertNotIn(b"secret-data", run.stdout + run.stderr)

    def test_inert_demo(self):
        subprocess.run([sys.executable, ROOT / "examples/make_threat_samples.py", self.directory],
                       capture_output=True, check=True)
        expected = {
            "cve-2024-34359-ssti.gguf": {"gguf.template_indicator"},
            "mir2k-eof-overlay.gguf": {"gguf.template_exec", "gguf.trailing_bytes", "gguf.trailing_magic"},
            "timdedid-agent-hijack.gguf": {"gguf.template_exec", "gguf.template_directive", "gguf.template_url"},
            "bidi-dropper.gguf": {"gguf.template_bidi", "gguf.template_exec", "gguf.template_url"},
            "malicious-meta.safetensors": {"safetensors.metadata_indicator", "safetensors.trailing_bytes",
                                           "safetensors.trailing_magic"},
        }
        reports = scan(*(self.directory / name for name in expected), expected=1)["reports"]
        self.assertEqual({Path(r["path"]).name: ids(r) for r in reports}, expected)
        self.assertNotIn("echo benign", json.dumps(reports))
        result = json.loads(cli("model", "--json", self.directory, expected=1).stdout)
        files = {Path(r["path"]).name: ids(r) for r in result["reports"][:-1]}
        self.assertEqual(len(files), 14)
        self.assertEqual(result["reports"][-1]["bundle"]["skipped"], 0)
        for file, check in {
            "demo.keras": "keras.lambda", "object.npy": "numpy.object_dtype", "object.npz": "numpy.object_dtype",
            "scripted.pt": "torchscript.code", "README.md": "model.card_tags", "Modelfile": "model.prompt_zero_width",
            "system_prompt.txt": "model.prompt_bidi", "adapter_config.json": "peft.external_library",
            "adapter_model.safetensors": "peft.weights",
        }.items():
            self.assertIn(check, files[file])
