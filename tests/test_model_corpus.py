"""Check complete model fixtures, every shorter prefix, and bounded byte noise."""
import io
import json
from pathlib import Path
import pickle
import random
import struct
import subprocess
import tempfile
import unittest
import zipfile

from support import BINARY, model
from test_model_formats import sample_formats
from test_onnx import external, message, model as graph


def whole_examples():
    yield from sample_formats()
    for protocol in range(6):
        obj = {"a": list(range(7)), "b": None, "c": "αβγδεζ", "z": b"a.\xff\x00"}
        yield "weights.pkl", pickle.dumps(obj, protocol)
        streams = [0x1950A86A20F9469CFC6C, 1001, {}, {"a": [1, 2]}, []]
        yield "model.pt", b"".join(pickle.dumps(s, protocol) for s in streams)
    for compression in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
        with io.BytesIO() as raw:
            with zipfile.ZipFile(raw, "w", compression) as z:
                z.writestr("metadata/data.pkl", pickle.dumps({"demo": [1, 2, 3]}, 5))
                z.writestr("metadata/data/0", bytes(8))
            yield "model.pt", raw.getvalue()
    yield "graph.onnx", graph(message(1, message(4, "Add")) + message(5, external("weights.data")))
    yield "demo.gguf", model() + bytes(32)
    config = {"trust_remote_code": False, "chat_template": [{"template": "ΑΒΓΔΕΖ"}]}
    yield "config.json", json.dumps(config).encode()
    yield "weights.safetensors", struct.pack("<Q", 2) + b"{}"


def cases():
    for name, data in whole_examples():
        for i in range(len(data)):
            yield name, data[:i], "prefix"
        yield name, data, "complete"
    rng = random.Random(117)
    for n in (0, 1, 2, 3, 7, 8, 15, 16, 30, 31, 32, 63, 64, 127, 128, 255, 257, 1023, 2000, 4097):
        for _ in range(9):
            for name in ("config.json", "graph.onnx", "data.pt", "model.safetensors",
                         "data.pkl", "loader.py", "chat_template.jinja", "file.keras", "file.npz",
                         "file.npy", "adapter_config.json", "model.pth"):
                yield name, rng.randbytes(n), "noise"


class ModelCorpusTests(unittest.TestCase):
    def test_exact_inputs_shorter_prefixes_and_noise(self):
        # Reuse a small batch of paths. Exit codes and every report must be
        # well formed even for arbitrary text. No random bytes are executed.
        with tempfile.TemporaryDirectory() as d:
            batch = []
            for name, data, case in cases():
                path = Path(d) / str(len(batch)) / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(data)
                batch.append((path, case, len(data)))
                if len(batch) == 80:
                    self.check_batch(batch)
                    batch.clear()
            if batch:
                self.check_batch(batch)

    def check_batch(self, batch):
        run = subprocess.run(
            [BINARY, "model", "--json", "--", *(path for path, _, _ in batch)],
            capture_output=True, timeout=35, check=False,
        )
        self.assertIn(run.returncode, {0, 1, 2}, run.stderr[:500])
        self.assertEqual(run.stderr, b"")
        result = json.loads(run.stdout)
        self.assertEqual(len(result["reports"]), len(batch))
        for report, (path, case, length) in zip(result["reports"], batch):
            self.assertEqual(report["path"], str(path))
            if case == "complete":
                self.assertEqual(report["status"], "ok", (path.name, length, report["findings"]))
            elif case == "prefix":
                self.assertIn(report["status"], {"invalid", "error", "unsupported"}, (path.name, length))
