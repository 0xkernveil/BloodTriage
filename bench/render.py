"""Build the standalone benchmark report and compact chart."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median

from analyze import load


HERE = Path(__file__).resolve().parent
NAMES = {
    "bt": "blood-triage", "bt-text": "blood-triage · text",
    "object": "Rust · object", "lief-cc": "C++ · LIEF", "lief-py": "Python · LIEF",
    "lief-warm": "Python · LIEF¹", "gguf-dump": "Python · gguf-dump",
    "gguf-warm": "Python · gguf-dump¹", "ggml": "C++ · ggml", "go": "Go · gguf-parser",
    "llvm": "llvm-readobj", "capa": "capa", "modelaudit": "ModelAudit",
    "openssl": "OpenSSL · SHA-256", "py-start": "Python · startup only",
    "py-import": "Python · import lief", "gguf-import": "Python · import gguf-dump",
}
GROUPS = {
    "Batches": {
        "mixed": "{mixed} · ELF, PE and Mach-O", "mixed-10": "10 passes · {mixed}",
        "elf": "{elf} ELF · Debian coreutils", "pe": "{pe} PE · CPython",
        "mach": "{mach} Mach-O · macOS", "releases": "6 ripgrep builds",
    },
    "Single file": {
        "elf-ls": "ls · Linux", "win-python": "python.exe · Windows", "mac-ls": "ls · macOS",
        "elf-rg": "ripgrep · Linux", "win-rg": "ripgrep · Windows", "mac-rg": "ripgrep · macOS",
    },
    "Archives and revision comparisons": {
        "zip": "ZIP · {mixed}", "tar": "TAR · {mixed}", "diff-pe": "PE · two ripgrep releases",
        "diff-gguf": "GGUF · Stories15M Q4 and Q8",
    },
    "Local models": {
        "qwen": "Qwen 0.5B · header", "stories": "Stories15M · header",
        "hash": "Qwen 0.5B · full SHA-256", "qwen-worker": "Qwen · Python startup",
        "stories-worker": "Stories15M · Python startup",
    },
    "HTTP Range": {
        f"{model}-{mode}": f"{label} · {network}"
        for model, label in (("qwen", "Qwen"), ("stories", "Stories15M"))
        for mode, network in (("local", "loopback"), ("delay", "+30 ms"), ("paced", "+30 ms, 20 MiB/s"))
    },
    "Memory across repeated passes": {
        f"scale-{k}": f"Memory · {k}× {{n}}" for k in (1, 2, 5, 10, 20)
    },
    "Control measurements": {
        "start": "Startup · Blood and Python with LIEF", "gguf-start": "Startup · import gguf-dump",
        "other-pe": "python.exe · LLVM and capa", "audit-small": "Stories15M · ModelAudit",
        "audit-qwen": "Qwen · ModelAudit",
    },
}


def read(folder, name):
    return json.loads((folder / f"{name}.json").read_text())


def file_count(n):
    return f"{n} {'file' if n == 1 else 'files'}"


def live_samples(root):
    observations = {}
    with (root / "live-rss.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            key = row["input"], row["method"], int(row["visits"]), int(row["seed"])
            if key in observations or int(row["live_rss_kib"]) <= 0:
                raise ValueError(f"invalid live RSS observation {key}")
            observations[key] = int(row["live_rss_kib"]) / 1024
    visits, seeds = (1, 5, 10, 20), (319, 719, 1019)
    if len(observations) != 144:
        raise ValueError("incomplete live RSS control")
    return {f: {m: [median(observations[f,m,n,s] for s in seeds) for n in visits]
                for m in ("bt", "object", "lief-cc")}
            for f in ("pe/python314.dll", "releases/elf-14.1.1", "releases/mach-14.1.1", "mach/ksh")}


def payload(root):
    cases = {}
    observations = 0
    base = read(root, "environment")
    for folder in (root, root / "repeat", root / "controls"):
        env, validation, seeds, rows = load(folder)
        stats = read(folder, "summary")
        if (env["artifacts"] != base["artifacts"] or env["source_tree"] != base["source_tree"]
                or read(folder, "corpus") != read(root, "corpus")):
            raise ValueError(f"{folder} has different inputs or executables")
        if (stats["series"] != seeds or stats["observations"] != sum(map(len, rows.values()))
                or set(stats["cases"]) != set(env["cases"])):
            raise ValueError(f"recompute {folder}/summary.json first")
        observations += stats["observations"]
        for key, methods in stats["cases"].items():
            meta = env["cases"][key]
            if key in cases or set(methods) != set(meta["methods"]) or set(methods) - set(NAMES):
                raise ValueError(f"invalid comparison {key}")
            cases[key] = dict(methods=methods, domain=meta["domain"], bytes=meta["input_bytes"],
                              files=meta["input_files"], check=validation[key], series=seeds)
    if {key for group in GROUPS.values() for key in group} != set(cases):
        raise ValueError("the report requires the complete main, repeat and controls runs")
    n = cases["mixed"]["files"]
    counts = {key: cases[key]["files"] for key in ("elf", "pe", "mach")}
    groups = {name: {key: title.format(n=n, mixed=file_count(n), **counts) for key, title in group.items()}
              for name, group in GROUPS.items()}
    return dict(count=observations, groups=groups, names=NAMES, cases=cases, live=live_samples(root),
                files=file_count(n), cpu=base["cpu"], python=base["runner"], libraries=base["libraries"],
                ggml=base["ggml"], blood=base["blood"].split(" (")[0], counts=counts,
                host=f'{base["cpu"]} · {base["memory"] // 2**30} GiB · macOS {base["os"]}',
                version=base["scanner"], date=read(root, "schedule")[0]["start"][:10])


def render(template, out, data):
    text = (HERE / "web" / template).read_text()
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if text.count("/*DATA*/") != 1:
        raise ValueError(f"missing data slot in {template}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text.replace("/*DATA*/", raw.replace("<", r"\u003c")))
    print(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=HERE / "results/m4")
    parser.add_argument("--out", type=Path, default=HERE.parent / "build/benchmarks.html")
    parser.add_argument("--inline", type=Path, default=HERE.parent / "build/bench-inline.html")
    args = parser.parse_args()
    data = payload(args.folder)
    render("report.html", args.out, data)
    small = ("mixed", "mixed-10", "qwen", "qwen-paced", "stories-paced")
    cases = {k: data["cases"][k]["methods"] for k in small}
    inline = {key: data[key] for key in ("names", "cpu", "counts", "files")}
    render("inline.html", args.inline, dict(inline, cases=cases))


if __name__ == "__main__":
    main()
