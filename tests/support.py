"""Black-box test helpers. The scanner executable is the only program under test."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("TRIAGE_BINARY", ROOT / "build" / "blood-triage")).resolve()
sys.path.insert(0, str(ROOT / "examples"))
from make_demo import header, model, string, tensor, text  # noqa: E402


def cli(*args, expected=0, cwd=None):
    env = dict(os.environ, NO_PROXY="localhost,127.0.0.1,::1", no_proxy="localhost,127.0.0.1,::1")
    run = subprocess.run(
        [BINARY, *args], cwd=cwd, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=15, check=False,
    )
    if run.returncode != expected:
        raise AssertionError(
            f"{args!r}: exit {run.returncode}, expected {expected}\n"
            f"stderr={run.stderr[:1024]!r}\nstdout={run.stdout[:2048]!r}"
        )
    return run


def scan(*args, expected=0):
    return json.loads(cli("scan", "--json", *args, expected=expected).stdout)


def one(*args, expected=0):
    result = scan(*args, expected=expected)
    assert result["summary"]["reports"] == 1
    return result["reports"][0]


def ids(report):
    return {f["id"] for f in report["findings"]}
