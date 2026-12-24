"""Fixed cases and commands for both validation and measurement."""
from dataclasses import dataclass
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = Path(".local/bench")
DATA = WORK / "data"
BIN = WORK / "bin"
BT = "build/blood-triage"
PY = str(WORK / "venv/bin/python")
CXX = str(BIN / "lief-cc")
OBJ = str(WORK / "cargo/release/object-scan")
GGML = str(BIN / "ggml-cc")
GO = str(BIN / "gguf-parser")
DUMP = str(WORK / "venv/bin/gguf-dump")
AUDIT = str(WORK / "audit/bin/modelaudit")
CAPA = str(BIN / "capa")
LLVM = os.environ.get("LLVM_READOBJ", "/opt/homebrew/opt/llvm@22/bin/llvm-readobj")
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
QWEN = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
Q4, Q8 = "stories15M-q4_0.gguf", "stories15M-q8_0.gguf"
PE_PAIR = ("releases/pe-14.1.1.exe", "releases/pe-15.1.0.exe")
NATIVE = ("bt", "lief-cc", "object", "lief-py", "lief-warm")
MODELS = ("bt", "ggml", "go", "gguf-dump")
WORKERS = {"lief-warm": "bench/lief_cli.py", "gguf-warm": "bench/gguf_worker.py"}
ENV = {**os.environ, "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
       "PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1", "HF_HUB_OFFLINE": "1",
       "PYTHONNOUSERSITE": "1", "PYTHONHASHSEED": "0", "LC_ALL": "C"}


@dataclass(frozen=True)
class Case:
    id: str
    domain: str
    inputs: tuple
    methods: tuple
    repeats: int = 15
    delay: int = 0
    mib_s: int = 0

    @property
    def args(self):
        return [str(DATA / f) for f in self.inputs]

    def files(self):
        for arg in self.args:
            path = Path(arg)
            if path.is_dir():
                yield from sorted(path.iterdir())
            else:
                yield path

    def command(self, tool, url=None):
        args = self.args
        if tool == "bt":
            if self.domain == "range":
                return [BT, "range", "--json", url]
            if self.domain == "diff":
                return [BT, "diff", "--json", *args]
            if self.domain == "full":
                return [BT, "--full", "--json", *args]
            if self.domain == "start":
                return [BT, "--version"]
            return [BT, "--ndjson", *args]
        if tool == "bt-text":
            return [BT, *args]
        if tool == "gguf-warm":
            return [PY, WORKERS[tool], *args]
        if tool == "gguf-import":
            return [PY, "-c", "from gguf.scripts.gguf_dump import main"]
        if tool in ("lief-py", "lief-warm"):
            return [PY, "bench/lief_cli.py", *args]
        if tool == "object":
            return [OBJ, *args]
        if tool in ("lief-cc", "ggml"):
            return [CXX if tool == "lief-cc" else GGML, *(["--diff"] if self.domain == "diff" else []), *args]
        if tool == "go":
            return [GO, "--skip-cache", "--skip-proxy", "--raw", "--json-pretty=false",
                    *(["--url", url] if url else ["--path", *args])]
        if tool == "gguf-dump":
            return [DUMP, "--json", *args]
        if tool == "openssl":
            return [OPENSSL, "dgst", "-sha256", *args]
        if tool == "capa":
            return [CAPA, "-j", *args]
        if tool == "modelaudit":
            return [AUDIT, "scan", "--no-cache", "--format", "json", *args]
        if tool == "llvm":
            return [LLVM, "--file-header", "--sections", "--coff-imports", *args]
        if tool == "py-import":
            return [PY, "-c", "import lief"]
        if tool == "py-start":
            return [PY, "-c", "pass"]
        raise KeyError(tool)


CASES = [
    Case("elf-ls", "single", ("elf/ls",), NATIVE),
    Case("win-python", "single", ("pe/python.exe",), NATIVE),
    Case("mac-ls", "single", ("mach/ls",), NATIVE),
    Case("elf-rg", "single", ("releases/elf-15.1.0",), NATIVE),
    Case("win-rg", "single", (PE_PAIR[1],), NATIVE),
    Case("mac-rg", "single", ("releases/mach-15.1.0",), NATIVE),
    Case("elf", "batch", ("elf",), NATIVE),
    Case("pe", "batch", ("pe",), NATIVE),
    Case("mach", "batch", ("mach",), NATIVE),
    Case("mixed", "batch", ("elf", "mach", "pe"), NATIVE),
    Case("releases", "batch", ("releases",), NATIVE),
    Case("zip", "archive", ("mixed.zip",), ("bt", "lief-py", "lief-warm"), 10),
    Case("tar", "archive", ("mixed.tar",), ("bt", "lief-py", "lief-warm"), 10),
    Case("diff-pe", "diff", PE_PAIR, ("bt", "lief-cc")),
    Case("diff-gguf", "diff", (Q4, Q8), ("bt", "ggml")),
    Case("stories", "model", (Q4,), MODELS, 10),
    Case("qwen", "model", (QWEN,), MODELS, 8),
    Case("hash", "full", (QWEN,), ("bt", "openssl"), 8),
    Case("start", "start", (), ("bt", "py-start", "py-import")),
    Case("other-pe", "context", ("pe/python.exe",), ("bt", "llvm", "capa"), 5),
    Case("audit-small", "context", (Q4,), ("bt", "modelaudit"), 5),
    Case("audit-qwen", "context", (QWEN,), ("bt", "modelaudit"), 5),
]
for file, stem in [(Q4, "stories"), (QWEN, "qwen")]:
    for label, delay, rate in [("local", 0, 0), ("delay", 30, 0), ("paced", 30, 20)]:
        CASES.append(Case(f"{stem}-{label}", "range", (file,), ("bt", "go"), 8, delay, rate))

REPEAT = Case("mixed-10", "batch", ("elf", "mach", "pe") * 10, NATIVE, 5)
CONTROLS = [
    Case("stories-worker", "model", (Q4,), ("bt", "gguf-dump", "gguf-warm"), 8),
    Case("qwen-worker", "model", (QWEN,), ("bt", "gguf-dump", "gguf-warm"), 8),
    Case("gguf-start", "start", (), ("bt", "gguf-import"), 8),
    *(Case(f"scale-{k}", "batch", ("elf", "mach", "pe") * k,
           ("bt", "bt-text", "object", "lief-cc"), 4) for k in (1, 2, 5, 10, 20)),
]
BY_ID = {s.id: s for s in [*CASES, REPEAT, *CONTROLS]}
