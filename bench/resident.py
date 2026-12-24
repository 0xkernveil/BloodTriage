"""Sample live macOS RSS after verified file visits, outside the timing runs."""
import argparse
import csv
import json
import os
from pathlib import Path
import random
import signal
import subprocess

from fetch import digest
from run import timeout
from suite import DATA, ENV, ROOT, BT, CXX, OBJ
from verify import equal

FILES = ("pe/python314.dll", "releases/elf-14.1.1", "releases/mach-14.1.1", "mach/ksh")
TOOLS = {"bt": [BT, "--ndjson"], "object": [OBJ], "lief-cc": [CXX]}
TAIL = "elf/ls"
TAIL_COUNT = 160
VISITS = (1, 5, 10, 20)
SEEDS = (319, 719, 1019)


def sample(tool, file, visits, hashes):
    # After the target reports a long, identical tail of small files keeps stdout
    # open. Stop consuming it until ps has sampled this particular process.
    cmd = TOOLS[tool] + [str(DATA / file)] * visits + [str(DATA / TAIL)] * TAIL_COUNT
    signal.alarm(30)
    try:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, env=ENV) as proc:
            try:
                for _ in range(visits):
                    equal(json.loads(proc.stdout.readline())["sha256"], hashes[file], file)
                rss = int(subprocess.check_output(
                    ["/bin/ps", "-o", "rss=", "-p", str(proc.pid)], text=True))
                equal(proc.poll(), None, "process exited before live sample")
                rest = [json.loads(line)["sha256"] for line in proc.stdout]
                equal(rest, [hashes[TAIL]] * TAIL_COUNT, "tail file hashes")
                equal(proc.wait(timeout=10), 0, "RSS scan")
            except BaseException:
                proc.kill()
                raise
    finally:
        signal.alarm(0)
    return rss


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reference", type=Path, default=ROOT / "bench/results/m4")
    args = parser.parse_args()
    os.chdir(ROOT)
    signal.signal(signal.SIGALRM, timeout)
    artifacts = json.loads((args.reference / "environment.json").read_text())["artifacts"]
    hashes = {x["path"]: x["sha256"] for x in json.loads((args.reference / "corpus.json").read_text())}
    for cmd in TOOLS.values():
        equal(digest(Path(cmd[0])), artifacts[Path(cmd[0]).name], "benchmark executable")
    for f in (*FILES, TAIL):
        equal(digest(DATA / f), hashes[f], f)
    with args.out.open("x", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["seed", "method", "input", "visits", "live_rss_kib"])
        for seed in SEEDS:
            tasks = [(t, f, n) for t in TOOLS for f in FILES for n in VISITS]
            random.Random(seed).shuffle(tasks)
            for task in tasks:
                writer.writerow([seed, *task, sample(*task, hashes)])
            stream.flush()
            print(f"{seed} verified {len(tasks)} live RSS samples", flush=True)


if __name__ == "__main__":
    main()
