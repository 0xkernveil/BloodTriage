"""Recompute the comparison from raw CSV files. No third-party dependencies."""
import argparse
from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path
import random
from statistics import median

MIB = 1024**2
REPS = 5000
NO_RATIOS = {"context", "start", "full"}
WORKERS = {"lief-warm", "gguf-warm"}


def quantile(values, q):
    v = sorted(values)
    i = (len(v) - 1) * q
    a = int(i)
    return v[a] + (i-a) * (v[min(a+1,len(v)-1)] - v[a])


def bootstrap(groups, name):
    """Resample whole paired rounds within each series, preserving series sizes."""
    rng = random.Random(hashlib.sha256(name.encode()).digest())
    estimates = []
    for _ in range(REPS):
        draw = [pair for g in groups for pair in rng.choices(g, k=len(g))]
        a, b = zip(*draw)
        estimates.append(median(b)/median(a))
    return [quantile(estimates,q) for q in (.025,.975)]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def load(folder):
    def obj(name):
        return json.loads((folder / f"{name}.json").read_text())

    env, checks, schedule = obj("environment"), obj("validation"), obj("schedule")
    cases = env["cases"]
    check(set(checks) == set(cases), "missing validation result")
    samples = defaultdict(dict)
    series = []
    for path in sorted(folder.glob("run-*.csv")):
        seed = int(path.stem.split("-")[-1])
        series.append(seed)
        with path.open(newline="") as stream:
            for row in csv.DictReader(stream):
                key, tool = row["case"], row["method"]
                check(key in cases, "unknown case")
                case = cases[key]
                i = int(row["round"])
                check(int(row["series"]) == seed and 0 <= i < case["repeats_per_series"], "bad round")
                slot = samples[key, seed, i]
                check(tool in case["methods"] and tool not in slot, "bad or duplicate method")
                check(int(row["wall_ns"]) > 0, "nonpositive time")
                check(int(row["rc"]) == int(case["domain"] == "diff" and tool == "bt"), "bad exit")
                if tool in WORKERS:
                    check(not row["cpu_ns"] and not row["rss_bytes"], "worker resource data")
                else:
                    check(int(row["cpu_ns"]) >= 0 and int(row["rss_bytes"]) > 0, "bad process data")
                if case["domain"] == "range":
                    calls = checks[key]["http"][tool]
                    check(int(row["http_bytes"]) == sum(c["bytes"] for c in calls)
                          and int(row["http_requests"]) == len(calls), "HTTP workload changed")
                else:
                    check(not row["http_bytes"] and not row["http_requests"], "unexpected HTTP traffic")
                slot[tool] = row
    check(series and len(schedule) == len(cases)*len(series), "incomplete schedule")
    blocks = {(rec["case"],rec["series"]):rec["records"] for rec in schedule}
    check(set(blocks) == {(key, seed) for key in cases for seed in series}, "bad block identity")
    for key, case in cases.items():
        n, methods = case["repeats_per_series"], case["methods"]
        for seed in series:
            check(blocks[key,seed] == n*len(methods), f"block {seed}/{key} truncated")
            for i in range(n):
                slot = samples[key,seed,i]
                check(set(slot) == set(methods), f"missing pair {seed}/{key}/{i}")
                check(sorted(int(r["position"]) for r in slot.values()) == list(range(len(methods))),
                      "missing launch position")
    return env, checks, series, samples


def analyze(folder):
    env, checks, series, samples = load(folder)
    result = {"series":series, "observations":sum(len(r) for r in samples.values()),
              "bootstrap_draws":REPS, "cases":{}}
    for key, case in env["cases"].items():
        n, domain = case["repeats_per_series"], case["domain"]
        records = result["cases"][key] = {}
        for tool in case["methods"]:
            rows = [samples[key,seed,i][tool] for seed in series for i in range(n)]
            times = [int(r["wall_ns"])/1e6 for r in rows]
            center = median(times)
            rec = records[tool] = {"n":len(rows), "median_ms":center,
                    "p10_ms":quantile(times,.10), "p90_ms":quantile(times,.90),
                    "mad_ms":median(abs(t-center) for t in times),
                    "series_ms":[median(times[j*n:(j+1)*n]) for j in range(len(series))]}
            if tool not in WORKERS:
                rec["median_cpu_ms"] = median(int(r["cpu_ns"]) for r in rows) / 1e6
                rec["median_rss_mib"] = median(int(r["rss_bytes"]) for r in rows) / MIB
            if domain == "range":
                calls = checks[key]["http"][tool]
                rec["http_bytes"] = sum(c["bytes"] for c in calls)
                rec["http_requests"] = len(calls)
            if domain in ("batch","archive"):
                files = case["input_files"] if domain == "batch" else checks[key]["files"]-1
                rec["files_s"] = files * 1000 / rec["median_ms"]
            if tool not in ("bt", "bt-text") and domain not in NO_RATIOS:
                groups = [[(int(samples[key,seed,i]["bt"]["wall_ns"]),
                            int(samples[key,seed,i][tool]["wall_ns"])) for i in range(n)] for seed in series]
                rec["ratio"] = rec["median_ms"]/records["bt"]["median_ms"]
                rec["median_paired_ratio"] = median(y/x for group in groups for x,y in group)
                rec["series_ratios"] = [y/x for x,y in zip(records["bt"]["series_ms"],rec["series_ms"])]
                lo, hi = rec["interval"] = bootstrap(groups, f"{key}|{tool}")
                if (len(series) < 2 or lo <= 1 <= hi
                        or min(rec["series_ratios"]) <= 1 <= max(rec["series_ratios"])):
                    rec["direction"] = "uncertain"
                elif lo > 1:
                    rec["direction"] = "blood"
                else:
                    rec["direction"] = "peer"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    result = analyze(folder)
    (folder/"summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{result['observations']} timed samples validated")
    for key, methods in result["cases"].items():
        print(f"{key:16}", " ".join(
            f"{tool} {v['median_ms']:.2f}ms" + (f" ({v['ratio']:.2f}x)" if 'ratio' in v else '')
            for tool,v in methods.items()))


if __name__ == "__main__":
    main()
