"""Reject unequal or incomplete work before recording any performance ratios."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

from fetch import digest
from loopback import origin
from suite import CASES, BY_ID, ENV, WORK, ROOT, DATA

TYPES = {0: "F32", 2: "Q4_0", 6: "Q5_0", 8: "Q8_0", 12: "Q4_K", 14: "Q6_K"}


def require(ok, label):
    if not ok:
        raise ValueError(f"validation failed: {label}")


def equal(got, expected, label):
    if got != expected:
        raise ValueError(f"{label}: mismatch\n{str(got)[:220]}\n{str(expected)[:220]}")


def status(case, tool):
    return int(tool == "bt" and case.domain == "diff")


def execute(case, tool, url=None):
    cmd = case.command(tool, url)
    proc = subprocess.run(cmd, env=ENV, capture_output=True, timeout=90)
    if proc.returncode != status(case, tool):
        raise RuntimeError(f"{case.id}/{tool} rc={proc.returncode}: {proc.stderr[:400]!r}")
    return proc.stdout


def jsonlines(raw):
    return [json.loads(row) for row in raw.splitlines()]


def project(report):
    images = []
    for image in report["images"]:
        sections = [[s["name"], s["offset"], s["file_size"], s["entropy"]] for s in image["sections"]]
        images.append(dict(libraries=image["libraries"], imports=image["imports"], sections=sections))
    return dict(sha256=report["sha256"], size=report["size"], images=images)


def validate_binary(case, rows, out):
    paths = list(case.files())
    if case.domain == "archive":
        parent = rows[-1]
        paths = list(BY_ID["mixed"].files()) + paths
        require(parent["archive"]["scanned"] == len(paths)-1 and not parent["archive"]["skipped"],
                "incomplete archive")
    equal(len(rows), len(paths), case.id)
    images = [im for r in rows for im in r["images"]]
    require(len(images) >= len(paths) - (case.domain == "archive"), "missing images")
    for path, row in zip(paths, rows, strict=True):
        equal(row["sha256"], digest(path), str(path))
        require(row["status"] in ("ok", "review") and row["scope"] == "full", row["path"])
    ref = [project(r) for r in rows]
    for tool, data in out.items():
        if tool == "bt":
            continue
        if tool == "bt-text":
            hashes = re.findall(r"^  SHA-256  ([0-9a-f]{64})$", data.decode(), re.M)
            equal(hashes, [r["sha256"] for r in rows], "text mode files and hashes")
            continue
        got = jsonlines(data)
        equal(len(got), len(ref), f"{case.id}/{tool} count")
        for path, a, b in zip(paths, got, ref, strict=True):
            equal(a, b, f"{case.id}/{tool}/{path.name}")
    return dict(files=len(paths), images=len(images),
                sections=sum(len(im["sections"]) for im in images),
                imports=sum(len(im["imports"]) for im in images),
                libraries=sum(len(im["libraries"]) for im in images),
                projection_sha256=hashlib.sha256(json.dumps(ref, sort_keys=True).encode()).hexdigest())


def canonical_types(entries):
    return {TYPES[t["type"]]: [t["count"],t["bytes"]] for t in entries}


def validate_model(r, out):
    m = r["model"]
    require(r["status"] == "ok" and not r["sha256"] and r["scope"] == "header", "model scope")
    facts = {k: m[k] for k in ("version", "metadata_count", "tensor_count", "data_offset",
                               "alignment", "expected_size", "file_type")}
    types = {t["name"]: [t["count"], t["bytes"]] for t in m["tensor_types"]}
    by_type = {k: v[0] for k, v in types.items()}
    templates = {t["key"]: t["sha256"] for t in m["templates"]}
    if "ggml" in out:
        gg = json.loads(out["ggml"])
        equal({k: gg[k] for k in facts}, facts, "ggml descriptor")
        equal(canonical_types(gg["tensor_types"]), types, "ggml histogram")
        equal(gg["templates"], m["templates"], "ggml template hash")
    if "go" in out:
        go = json.loads(out["go"])
        h = go["header"]
        kv = {k["key"]: k["value"] for k in h["metadataKV"]}
        equal(dict(version=h["version"], metadata_count=h["metadataKVCount"], tensor_count=h["tensorCount"],
                   data_offset=go["tensorDataStartOffset"], alignment=kv.get("general.alignment", 32),
                   expected_size=go["size"], file_type=kv["general.file_type"]), facts, "Go header")
        equal(dict(Counter(TYPES[t["type"]] for t in go["tensorInfos"])), by_type, "Go tensor types")
        equal({k: hashlib.sha256(v.encode()).hexdigest() for k,v in kv.items()
               if k.startswith("tokenizer.chat_template")}, templates, "Go template hash")
    if "gguf-dump" in out:
        if "gguf-warm" in out:
            equal(out["gguf-warm"], out["gguf-dump"], "resident gguf-dump output")
        dump = json.loads(out["gguf-dump"])
        md = dump["metadata"]
        for field, key in [("version", "GGUF.version"), ("metadata_count", "GGUF.kv_count"),
                           ("tensor_count", "GGUF.tensor_count"), ("file_type", "general.file_type")]:
            equal(md[key]["value"], facts[field], f"gguf-py {key}")
        equal(dict(Counter(t["type"] for t in dump["tensors"].values())), by_type, "gguf-py tensor types")
        equal({k: hashlib.sha256(v["value"].encode()).hexdigest() for k,v in md.items()
               if k.startswith("tokenizer.chat_template")}, templates, "gguf-py template hash")
    return dict(**facts, histogram=types, bytes_read=r["bytes_read"], templates=len(templates))


def validate_diff(case, out):
    report = json.loads(out["bt"])
    require(report["changed"] and report["comparable"] and not report["omitted_changes"], "diff")
    if case.id == "diff-pe":
        common = ("size","sha256","import.added","import.removed","library.added","library.removed",
                  "section.added","section.removed","section.file_size","section.entropy")
        projected = []
        for c in report["changes"]:
            key = c["kind"]
            if key not in common:
                continue
            label = "" if key.endswith((".added", ".removed")) else c["subject"].split("/")[-1]
            cast = float if key == "section.entropy" else int if key in ("section.file_size","size") else str
            projected.append([key, label, *(cast(s) if s is not None else None for s in (c["before"],c["after"]))])
        equal(sorted(projected), sorted(json.loads(out["lief-cc"])), "LIEF release diff")
    else:
        gg = json.loads(out["ggml"])
        equal(sorted(gg), ["expected_size","file_type","tensor_types"], "ggml diff fields")
        projected = {}
        for c in report["changes"]:
            if c["kind"] in ("size","gguf.file_type"):
                k = "expected_size" if c["kind"] == "size" else "file_type"
                projected[k] = [int(c["before"]),int(c["after"])]
            if c["kind"] == "gguf.tensor_type":
                projected[c["subject"]] = [
                    [int(x) for x in re.findall(r"\d+", s)] if s is not None else None
                    for s in (c["before"], c["after"])]
        old, new = map(canonical_types, gg.pop("tensor_types"))
        for k in old.keys() | new.keys():
            if old.get(k) != new.get(k):
                gg[k] = [old.get(k), new.get(k)]
        equal(projected, gg, "ggml quantization changes")
    return dict(matched_changes=len(projected), blood_changes=len(report["changes"]))


def validate(case):
    if case.domain == "range":
        calls = {}
        out = {}
        with origin(next(case.files()), case.delay, case.mib_s) as s:
            for tool in case.methods:
                s.calls.clear()
                out[tool] = execute(case, tool, s.url)
                calls[tool] = s.calls.copy()
                require(0 < sum(c["bytes"] for c in s.calls) < next(case.files()).stat().st_size,
                        f"unbounded or empty remote read by {tool}")
        result = validate_model(json.loads(out["bt"])["reports"][0], out)
        equal(result["bytes_read"], sum(c["bytes"] for c in calls["bt"]), "HTTP body")
        result["http"] = calls
    else:
        out = {m: execute(case, m) for m in case.methods}
        if case.domain in ("single", "batch", "archive"):
            result = validate_binary(case, jsonlines(out["bt"]), out)
        elif case.domain == "model":
            result = validate_model(json.loads(out["bt"]), out)
        elif case.domain == "diff":
            result = validate_diff(case, out)
        elif case.domain == "full":
            sha = digest(next(case.files()))
            report = json.loads(out["bt"])["reports"][0]
            equal(report["sha256"], sha, "local full hash")
            equal(out["openssl"].decode().strip().split()[-1], sha, "OpenSSL")
            result = dict(sha256=sha, bytes_read=report["bytes_read"])
        elif case.id == "other-pe":
            capa = json.loads(out["capa"])
            bt = json.loads(out["bt"])
            equal(capa["meta"]["sample"]["sha256"], bt["sha256"], "capa input")
            require(b"Format: COFF-x86-64" in out["llvm"], "LLVM PE")
            equal(out["llvm"].count(b"Import {"), len(bt["images"][0]["libraries"]), "LLVM DLL count")
            result = {"scope":"context only", "capa_rule_count":len(capa["rules"])}
        elif case.domain == "context":
            audit = json.loads(out["modelaudit"])
            require(audit["success"] and audit["files_scanned"] == 1 and
                    not audit["incomplete_coverage"] and "gguf" in audit["scanner_names"], "ModelAudit")
            result = {"scope":"context only", "reported_bytes": audit["bytes_scanned"],
                      "checks": audit["total_checks"]}
        else:
            result = {"scope":"startup only"}
    result["output_bytes"] = {k:len(v) for k,v in out.items()}
    return result


def verify(cases=CASES):
    results = {}
    for case in cases:
        results[case.id] = validate(case)
        print(f"verified {case.id}", flush=True)
    return results


if __name__ == "__main__":
    import os
    os.chdir(ROOT)
    (WORK / "verified.json").write_text(json.dumps(verify(), indent=2) + "\n")
