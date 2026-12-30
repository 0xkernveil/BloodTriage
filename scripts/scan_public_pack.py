#!/usr/bin/env python3
"""Measure a fixed public model selection with the local scanner. Offline by default."""
import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "build" / "blood-triage"
STEM = "public-models-report"
SCHEMA = "blood-triage/public-pack/v1"
MIB = 1024**2
# The scanner enforces the body ceiling per repository. Before the next
# invocation we subtract all measured bodies AND response headers so far.
# Leave headroom for the last headers and unmetered transport overhead.
BUDGET = 20 * MIB
HEADER_RESERVE = 256 * 1024
DELAY = 0.6
FILE_CAP = 16
HUB = "https://huggingface.co/"
OLLAMA = "https://ollama.com/library/"
# Explicit single-file links still include the scanner's selected companions.
# Repository pages include all selected formats and shards within the limits.
HUB_FILES = (
    "Qwen/Qwen2.5-0.5B-Instruct",
    "Qwen/Qwen2.5-Coder-1.5B-Instruct",
    "Qwen/Qwen3-0.6B",
    "deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B",
    "TinyLlama/TinyLlama-1.1B-Chat-v1.0",
    "HuggingFaceTB/SmolLM2-135M-Instruct",
    "HuggingFaceTB/SmolLM2-1.7B-Instruct",
    "openai-community/gpt2",
    "distilbert/distilbert-base-uncased",
    "google-bert/bert-base-uncased",
    "FacebookAI/roberta-base",
    "sentence-transformers/all-MiniLM-L6-v2",
    "intfloat/e5-small-v2",
    "BAAI/bge-small-en-v1.5",
    "google/flan-t5-small",
    "bigscience/bloom-560m",
)
HUB_REPOS = (
    "microsoft/Phi-3-mini-4k-instruct",
    "microsoft/phi-2",
    "deepseek-ai/DeepSeek-R1-Distill-Llama-8B",
    "mistralai/Mistral-7B-Instruct-v0.3",
    "unsloth/gemma-2-2b-it",
)
LIBRARY = ("all-minilm:latest", "nomic-embed-text:latest", "tinyllama:1.1b", "qwen2.5:0.5b")
PACK = (*HUB_FILES, *HUB_REPOS, *LIBRARY)


def url_for(name, revision=None):
    if name in LIBRARY:
        return OLLAMA + name
    if name not in PACK or (revision and not re.fullmatch(r"[a-fA-F0-9]{40}(?:[a-fA-F0-9]{24})?", revision)):
        raise ValueError("Invalid Hub entry or commit")
    if name in HUB_FILES:
        return HUB + name + f"/resolve/{revision or 'main'}/model.safetensors"
    return HUB + name + ("/tree/" + revision if revision else "")


def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def public_env():
    keep = {"https_proxy", "no_proxy", "all_proxy", "curl_ca_bundle", "ssl_cert_file", "ssl_cert_dir",
            "lang", "lc_all", "tmpdir"}
    return {"PATH": "/usr/bin:/bin", **{k: v for k, v in os.environ.items() if k.lower() in keep}}


def allowance(name, consumed):
    ceiling = 8192 if name == "qwen2.5:0.5b" else 3072 if name in LIBRARY else 1536
    remaining = (BUDGET - HEADER_RESERVE - consumed) // 1024
    if remaining < 64:
        raise ValueError("Pack transfer budget exhausted. No more requests will be made.")
    return min(ceiling, remaining)


def scan_one(name, url, cap, binary):
    command = [binary, "model", "--bom", "--max-model-files", str(FILE_CAP), "--max-model-kib", str(cap), url]
    start = time.perf_counter_ns()
    proc = subprocess.Popen(command, env=public_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        raw = proc.communicate(timeout=180)[0]
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    elapsed = round((time.perf_counter_ns() - start) / 1_000_000, 1)
    if proc.returncode not in (0, 1, 2):
        raise ValueError("Unexpected scanner exit. Stopping before any further downloads.")
    return summarize(name, url, cap, proc.returncode, elapsed, json.loads(raw))


def summarize(name, url, cap, code, elapsed, doc):
    if doc["schema"] != "blood-triage/bom/v1" or doc["source"] != url:
        raise ValueError("Unexpected scanner output or source")
    c = doc["coverage"]
    network = c["transfer"]
    if (doc["limits"]["remote_bundle_bytes"] != cap * 1024 or network["unmeasured_requests"] or
            not 0 <= c["bytes_read"] <= network["body_bytes"] <= cap * 1024):
        raise ValueError("Unaccounted response or invalid transfer limit. Stop the run.")
    files = []
    issues = []
    for item in doc["files"]:
        files.append({k: item[k] for k in ("name", "format", "weight", "scope", "status", "size",
                                           "bytes_read", "range_requests", "sha256", "declared_sha256",
                                           "header_sha256", "tensor_table_sha256")})
    for item in [*doc["files"], doc]:
        for finding in item["findings"]:
            if finding["level"] != "info":
                issues.append({"file": item.get("name"), "level": finding["level"], "id": finding["id"]})
    return {
        "model": name, "provider": doc["source_kind"], "source": url, "revision": doc["revision"],
        "replay_url": url_for(name, doc["revision"]), "manifest_sha256": doc["manifest_sha256"],
        "scanner_version": doc["scanner_version"], "finished_utc": timestamp(), "elapsed_ms": elapsed,
        "max_model_kib": cap, "exit_code": code, "status": doc["status"], "summary": doc["summary"],
        "nominal_weight_bytes": sum(f["size"] for f in files if f["weight"] and f["bytes_read"] > 0),
        "formats": doc["weight_formats"], "architectures": doc["architectures"],
        "coverage": {k: v for k, v in c.items() if k != "unchecked_preview"},
        "signals": issues, "files": files,
    }


def totals(rows):
    coverage = [row["coverage"] for row in rows]
    metrics = [c["transfer"] for c in coverage]
    return {
        "models": len(rows),
        "status": dict(sorted(Counter(row["status"] for row in rows).items())),
        "nominal_weight_bytes": sum(row["nominal_weight_bytes"] for row in rows),
        "accepted_bytes": sum(c["bytes_read"] for c in coverage),
        "downloaded_body_bytes": sum(m["body_bytes"] for m in metrics),
        "response_header_bytes": sum(m["response_header_bytes"] for m in metrics),
        "http_invocations": sum(m["requests"] for m in metrics),
        "range_requests": sum(c["range_requests"] for c in coverage),
        "files_checked": sum(c["checked"] for c in coverage),
        "files_skipped": sum(c["skipped"] for c in coverage),
        "files_failed": sum(c["failed"] for c in coverage),
        "outside_selection": sum(c["outside_selection"] for c in coverage),
        "median_ms": statistics.median(row["elapsed_ms"] for row in rows) if rows else None,
        "scan_ms": round(sum(row["elapsed_ms"] for row in rows), 1),
    }


def spent(rows):
    t = totals(rows)
    return t["downloaded_body_bytes"] + t["response_header_bytes"]


def atomic(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        stream.write(content)
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def save(path, data):
    atomic(path, json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False) + "\n")


def validate_evidence(row):
    c = row["coverage"]
    files = row["files"]
    t = c["transfer"]
    numbers = [c[k] for k in ("selected", "listed", "outside_selection", "failed", "checked", "skipped",
                              "bytes_read", "range_requests", "full_file_hashes", "partial_files")]
    numbers += [t[k] for k in ("requests", "body_bytes", "response_header_bytes", "unmeasured_requests")]
    numbers += [f[k] for f in files for k in ("bytes_read", "size", "range_requests")]
    if any(type(n) is not int or n < 0 for n in numbers) or not math.isfinite(row["elapsed_ms"]):
        raise ValueError("Invalid evidence counter")
    if (c["listed"] != c["selected"] + c["outside_selection"] or
            c["range_requests"] != sum(f["range_requests"] for f in files) or
            c["range_requests"] > t["requests"] or
            c["bytes_read"] < sum(f["bytes_read"] for f in files) or
            c["full_file_hashes"] != sum(bool(f["sha256"]) for f in files) or
            c["partial_files"] != sum(bool(f["bytes_read"]) and not f["sha256"] for f in files)):
        raise ValueError("Inconsistent file evidence")
    hashes = [row["manifest_sha256"]]
    hashes += [f[key] for f in files for key in ("sha256", "declared_sha256", "header_sha256", "tensor_table_sha256")]
    if any(h is not None and not re.fullmatch(r"[a-f0-9]{64}", h) for h in hashes):
        raise ValueError("Invalid SHA-256 evidence")
    if row["provider"] == "ollama" and row["revision"] and row["revision"] != "sha256:" + (row["manifest_sha256"] or ""):
        raise ValueError("Manifest identity mismatch")
    if (row["status"] not in ("ok", "review", "invalid", "error", "unsupported") or
            (row["status"] == "ok" and row["signals"]) or
            (row["status"] == "review" and not row["summary"]["warning"]) or
            any(s["level"] not in ("error", "warning") or not re.fullmatch(r"[a-z0-9._-]+", s["id"])
                for s in row["signals"])):
        raise ValueError("Inconsistent result or finding")
    if row["status"] in ("ok", "review") and (c["failed"] or c["skipped"] or not row["manifest_sha256"]):
        raise ValueError("Incomplete evidence for a successful scan")


def validate(rows):
    if [r["model"] for r in rows] != list(PACK[:len(rows)]):
        raise ValueError("The fixed selection has changed or rows are out of order")
    for idx, row in enumerate(rows):
        name = row["model"]
        validate_evidence(row)
        c = row["coverage"]
        t = c["transfer"]
        allowed = {url_for(name), url_for(name, row["revision"])}
        if row["source"] not in allowed or row["replay_url"] != url_for(name, row["revision"]):
            raise ValueError("Unexpected source")
        if row["provider"] != ("ollama" if name in LIBRARY else "huggingface"):
            raise ValueError("Unexpected provider")
        if (row["max_model_kib"] != allowance(name, spent(rows[:idx])) or t["unmeasured_requests"] or
                not 0 <= c["bytes_read"] <= t["body_bytes"] <= row["max_model_kib"] * 1024 or
                t["response_header_bytes"] < 0 or row["elapsed_ms"] < 0):
            raise ValueError("Inconsistent timing or transfer accounting")
        if c["selected"] != c["failed"] + c["checked"] + c["skipped"] or len(row["files"]) != c["checked"] + c["failed"]:
            raise ValueError("Inconsistent coverage")
        if row["nominal_weight_bytes"] != sum(f["size"] for f in row["files"] if f["weight"] and f["bytes_read"]):
            raise ValueError("Inconsistent file sizes")
        if row["status"] in ("ok", "review"):
            if not row["revision"] or not c["complete_for_selection"] or row["exit_code"] != 0:
                raise ValueError("Incomplete scan reported as completed")
        if any(sum(s["level"] == level for s in row["signals"]) != row["summary"][level] for level in ("warning", "error")):
            raise ValueError("Signal counts disagree")
    if spent(rows) > BUDGET:
        raise ValueError("Exceeded the common response budget")


def execute(binary, directory, resume=False, replay=None):
    progress = directory / (STEM + ".partial.json")
    fingerprint = hashlib.sha256(binary.read_bytes()).hexdigest()
    if progress.exists():
        if not resume:
            raise ValueError("An interrupted run exists. Use --resume to preserve its transfer accounting.")
        data = json.loads(progress.read_bytes())
        if data["scanner_sha256"] != fingerprint or data.get("pending"):
            raise ValueError("Interrupted request or changed binary. Do not retry with unknown transfer counts.")
    else:
        if resume:
            raise ValueError("No partial run to resume")
        data = {"schema": SCHEMA, "started_utc": timestamp(), "scanner_sha256": fingerprint,
                "response_budget_bytes": BUDGET, "delay_seconds": DELAY, "max_model_files": FILE_CAP,
                "rows": []}
    rows = data["rows"]
    validate(rows)
    for idx, row in enumerate(rows):
        if row["source"] != url_for(PACK[idx], replay[idx]["revision"] if replay else None):
            raise ValueError("Resume must use the same selection and replay mode")
    for idx in range(len(rows), len(PACK)):
        name = PACK[idx]
        rev = replay[idx]["revision"] if replay else None
        url = url_for(name, rev)
        cap = allowance(name, spent(rows))
        if idx:
            time.sleep(DELAY)
        print(f"[{idx + 1}/{len(PACK)}] {name} up to {cap} KiB", flush=True)
        data["pending"] = name
        save(progress, data)
        row = scan_one(name, url, cap, binary)
        rows.append(row)
        validate(rows)
        del data["pending"]
        save(progress, data)
        codes = sorted({f["id"] for f in row["signals"]})
        print(f"  {row['status']} {row['elapsed_ms']} ms, {spent(rows):,} cumulative response bytes, {codes}", flush=True)
    data.update(finished_utc=timestamp(), totals=totals(rows))
    save(directory / (STEM + ".json"), data)
    atomic(directory / (STEM + ".md"), render(data))
    progress.unlink()
    return data


def render(data):
    rows = data["rows"]
    t = data["totals"]
    count = t["models"]
    reviewed = t["status"].get("review", 0)
    ok = t["status"].get("ok", 0)
    fingerprint = data["scanner_sha256"]
    # Attribute only the archived run's executable. Replays can use a different build.
    build = " from commit `4bbc676`" if fingerprint == "bf92a5fb623b31e409e383969f65c2cf3255fa5bdea24b079d0e24d252af2dcc" else ""
    transport = "Curl" if build else "The scanner"
    lines = [
        "# Public model preflight results", "",
        f"Measured scanner{build}, executable SHA-256 `{fingerprint}`.", "",
        f"Blood Triage {rows[0]['scanner_version']} inspected {count} public model selections on "
        f"{data['started_utc'][:10]} UTC. The sample includes {len(HUB_FILES) + len(HUB_REPOS)} Hugging Face "
        f"models and {len(LIBRARY)} Ollama tags. The selection is curated. It cannot establish prevalence.", "",
        f"**{t['nominal_weight_bytes'] / 2**30:.2f} GiB** of nominal weight files represented, "
        f"**{t['downloaded_body_bytes'] / MIB:.2f} MiB** of HTTP response bodies received "
        f"(**{spent(rows) / MIB:.2f} MiB** including response headers). "
        f"Median elapsed time per invocation was **{t['median_ms'] / 1000:.2f} s**.", "",
        f"{ok} selections had no warnings or errors in scope, {reviewed} had review signals and "
        f"{count - ok - reviewed} were invalid or incomplete. A review signal is a reason to check a loader or "
        "artifact. Neither a warning nor its absence establishes model behavior.", "",
        "| Model | Format | Nominal GiB | Body KiB | Time (s) | Checked / selected | Result | Signals |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for row in rows:
        c = row["coverage"]
        ids = sorted({s["id"] for s in row["signals"]})
        signals = ", ".join(f"`{name}`" for name in ids) or "—"
        formats = ", ".join(row["formats"]) or "—"
        # A report link should open the review page, never start a weight download.
        page = row["replay_url"].replace("/resolve/", "/blob/")
        lines.append(f"| [{row['model']}]({page}) | {formats} | "
                     f"{row['nominal_weight_bytes'] / 2**30:.3f} | {c['transfer']['body_bytes'] / 1024:.1f} | "
                     f"{row['elapsed_ms'] / 1000:.2f} | {c['checked']} / {c['selected']} | {row['status']} | {signals} |")
    if any(r["signals"] for r in rows):
        lines.extend(["", "## Review evidence", ""])
        for row in rows:
            for finding in row["signals"]:
                # Preserve the full evidence in JSON. Keep Markdown free of arbitrary filenames.
                file = finding["file"] or "manifest"
                label = file if re.fullmatch(r"[a-zA-Z0-9._/-]{1,160}", file) else "see JSON"
                lines.append(f"- {row['model']} · `{label}` · {finding['level']} · `{finding['id']}`")
    lines.extend(["", "## What the numbers cover", "",
        f"- {t['files_checked']:,} files checked, {t['files_failed']:,} failed, {t['files_skipped']:,} skipped by limits, "
        f"{t['outside_selection']:,} outside the selected formats, variants or paths. The first {len(HUB_FILES)} "
        "rows request one Safetensors file and its selected companions. The next rows use repository listings or Ollama manifests.",
        f"- {sum(r['coverage']['full_file_hashes'] for r in rows)} complete file hashes and "
        f"{sum(r['coverage']['partial_files'] for r in rows)} partial reads. A row marked `ok` can contain partial reads.",
        f"- Nominal sizes sum {t['nominal_weight_bytes']:,} bytes from encountered weight files with received data. "
        "They exclude unselected alternatives. Repeated content across models is counted per selection.",
        f"- {transport} recorded {t['downloaded_body_bytes']:,} body bytes and {t['response_header_bytes']:,} response-header bytes "
        f"over {t['http_invocations']:,} invocations, including {t['range_requests']:,} Range requests. "
        f"The parser accepted {t['accepted_bytes']:,} bytes. These counters exclude outgoing requests, TLS and network overhead.",
        f"- Sequential wall-clock scan time totaled {t['scan_ms'] / 1000:.2f} seconds, excluding {DELAY} s pauses. "
        "Proxy routing, network conditions, cache state and provider changes affect latency.",
        "- The CLI used the default error threshold. `model.custom_code` means a custom mapping is declared. "
        "A Python example containing `trust_remote_code=True` is a separate signal. No model code was imported or run.",
        "- Header inspection cannot verify unseen tensor bytes, training history or behavior. Read the "
        f"[JSON evidence]({STEM}.json) for commits, observed manifest digests, individual sizes, hashes, scopes and findings.",
        "", "## Reproduce", "",
        "Build with `make bootstrap && make`. From the repository root, run the following commands.", "",
        "```sh", "python3 scripts/scan_public_pack.py --check",
        "python3 scripts/scan_public_pack.py --run --replay --output-dir build/replay", "```", "",
        "The first command verifies the saved report offline. The table opens review pages. "
        "Replay uses recorded Hub commits. Ollama tags can move, "
        "so compare the new manifest digests. Omit `--replay` for current revisions. One model runs at a time without "
        "credentials or retries. The script limits responses to a shared 20 MiB accounting budget and stops on "
        "unmeasured transfers. It stores no model payloads.", ""])
    return "\n".join(lines)


def read_report(directory):
    data = json.loads((directory / (STEM + ".json")).read_bytes())
    rows = data["rows"]
    if (data["schema"] != SCHEMA or len(rows) != len(PACK) or data["response_budget_bytes"] != BUDGET or
            data["max_model_files"] != FILE_CAP or data["delay_seconds"] != DELAY or
            not re.fullmatch(r"[a-f0-9]{64}", data["scanner_sha256"]) or
            len({r["scanner_version"] for r in rows}) != 1):
        raise ValueError("Wrong report schema or incomplete selection")
    validate(rows)
    if data["totals"] != totals(rows):
        raise ValueError("Summary does not match the recorded rows")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true", help="Contact the public model registries")
    mode.add_argument("--check", action="store_true", help="Check JSON and Markdown without network access")
    parser.add_argument("--replay", action="store_true", help="Use the Hub commits from the checked-in report")
    parser.add_argument("--resume", action="store_true", help="Resume at a completed request boundary")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "bench")
    args = parser.parse_args()
    if (args.replay or args.resume) and not args.run:
        parser.error("--replay and --resume require --run")
    if args.check:
        data = read_report(args.output_dir)
        if (args.output_dir / (STEM + ".md")).read_text(encoding="utf-8") != render(data):
            raise ValueError("Markdown drifted from JSON evidence")
    elif args.run:
        replay = read_report(ROOT / "bench")["rows"] if args.replay else None
        data = execute(BINARY, args.output_dir, args.resume, replay)
    else:
        print("\n".join(url_for(name) for name in PACK))
        return
    print(json.dumps(data["totals"], sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Stopped ({type(error).__name__}): {error}", file=sys.stderr)
        sys.exit(2)
