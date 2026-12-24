"""Run one model scan and preserve the SARIF artifact even on policy failure."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote

ACTION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ACTION / "mcp"))
from targets import local_path, model_url, scanner_env  # noqa: E402


def scan(workspace, target, level, limit, anchor, binary, output, max_model_kib='98304', lockfile=''):
    if level not in {"info", "warning", "error"} or not limit.isascii() or not limit.isdecimal() or not 1 <= int(limit) <= 128:
        raise ValueError("Invalid threshold or file limit")
    if not max_model_kib.isascii() or not max_model_kib.isdecimal() or not 64 <= int(max_model_kib) <= 98304:
        raise ValueError("Invalid response body budget")
    if bool(target) == bool(lockfile):
        raise ValueError("Provide exactly one of model or lockfile")
    if lockfile:
        if level == "info" or not local_path(lockfile, workspace).is_file():
            raise ValueError("Expected a regular lockfile and fail-on warning or error")
        target = lockfile
    cmd = [binary, "verify-lock" if lockfile else "model", "--sarif", "--fail-on", level, "--max-model-files", limit,
           "--max-model-kib", max_model_kib]
    remote = "://" in target
    if remote:
        cmd.append(model_url(target))
    else:
        cmd.extend(["--", str(local_path(target, workspace).relative_to(workspace))])
    location = None
    if remote and anchor:
        path = local_path(anchor, workspace)
        if not path.is_file():
            raise ValueError("SARIF anchor must name a checked-out file")
        location = quote(path.relative_to(workspace).as_posix(), safe="/")
    with output.open("xb") as stream:
        run = subprocess.run(cmd, check=False, cwd=workspace, stdout=stream, stdin=subprocess.DEVNULL,
                             env=scanner_env())
    if run.returncode not in (0, 1, 2):
        raise ValueError("Scanner terminated unexpectedly")
    sarif = json.loads(output.read_bytes())
    if sarif["version"] != "2.1.0":
        raise ValueError("Expected SARIF 2.1.0")
    # GitHub displays alerts against repository files. Preserve the scanner's
    # original, query-free URI alongside the checked-in declaration location.
    if location:
        for report in sarif["runs"]:
            for result in report["results"]:
                for finding in result["locations"]:
                    physical = finding["physicalLocation"]
                    origin = physical["artifactLocation"]["uri"]
                    result.setdefault("properties", {})["modelUri"] = origin
                    result["message"]["text"] += f" ({origin})"
                    physical["artifactLocation"] = {"uri": location}
        output.write_text(json.dumps(sarif, ensure_ascii=True) + "\n", encoding="utf-8")
    return run.returncode


def main():
    env = os.environ
    workspace = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    output = Path(tempfile.mkdtemp(prefix="blood-triage-", dir=env["RUNNER_TEMP"])) / "model.sarif"
    if env["UPLOAD"] not in ("true", "false"):
        raise ValueError("upload-sarif must be true or false")
    anchor = env["SARIF_ANCHOR"]
    if env["UPLOAD"] == "true" and "://" in env["TARGET"] and not anchor:
        raise ValueError("Set sarif-anchor to the file declaring the remote model")
    rc = scan(workspace, env["TARGET"], env["FAIL_ON"], env["MAX_FILES"], anchor,
              ACTION / "build" / "blood-triage", output, env.get("MAX_MODEL_KIB", "98304"),
              env.get("LOCKFILE", ""))
    with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as f:
        f.write(f"sarif-file={output}\nexit-code={rc}\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        # Never echo the target, model contents, tokens or runner paths.
        print(f"Blood Triage could not prepare SARIF ({type(exc).__name__}). Check inputs and build.", file=sys.stderr)
        sys.exit(2)
