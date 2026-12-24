"""Fetch the pinned public benchmark inputs and reference tools. Never run a sample."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".local/bench/downloads"
ASSETS = json.loads(Path(__file__).with_name("assets.json").read_text())


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(path, info):
    if path.stat().st_size != info["size"] or digest(path) != info["sha256"]:
        raise ValueError(f"{path.name}: size or SHA-256 mismatch")


def fetch(name):
    asset = ASSETS[name]
    target = CACHE / name
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            part = Path(tmp) / name
            subprocess.run(["curl", "-q", "--proto", "=https", "-fsSL", "--retry", "3",
                            "--max-time", "600", "--max-filesize", str(asset["size"]),
                            "-o", part, asset["url"]], check=True)
            verify(part, asset)
            part.replace(target)
    else:
        verify(target, asset)
    print(f"verified {name}", flush=True)


if __name__ == "__main__":
    CACHE.mkdir(exist_ok=True, parents=True)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(fetch, sorted(ASSETS)))
