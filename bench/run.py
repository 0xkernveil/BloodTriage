"""Run paired CLI samples sequentially on macOS, with a warm filesystem cache."""
import argparse
from contextlib import contextmanager, ExitStack, nullcontext
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import random
import signal
import subprocess
import sys
import tempfile
import time

from fetch import digest
from loopback import origin
from prepare import manifest
from suite import CASES, BY_ID, CONTROLS, WORKERS, ROOT, DATA, PY, ENV, BT, LLVM, OPENSSL, CXX, OBJ, GGML, GO, CAPA
from verify import verify, status, equal


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def first_line(*cmd):
    return subprocess.check_output(cmd, env=ENV, text=True, stderr=subprocess.STDOUT).splitlines()[0]


def details(cases):
    commands = {c.id: {m: c.command(m, "http://127.0.0.1:PORT/model.gguf" if c.domain == "range" else None)
                        for m in c.methods} for c in cases}
    for cmd in commands.values():
        for label, script in WORKERS.items():
            if label in cmd:
                cmd[label] = [PY, script, "--worker", "stdin", *cmd[label][2:]]
    return {
        "platform": platform.system(), "arch": platform.machine(), "os": platform.mac_ver()[0],
        "cpu": first_line("sysctl","-n","machdep.cpu.brand_string"),
        "memory": int(first_line("sysctl","-n","hw.memsize")),
        "power": first_line("pmset","-g","batt"), "runner": platform.python_version(),
        "commit": first_line("git","rev-parse","HEAD"),
        "source_tree": first_line("git","rev-parse","HEAD:src"),
        "blood": first_line(".local/toolchain/blood","--version"), "scanner": first_line(BT,"--version"),
        "compiler": first_line(os.environ.get("CXX","clang++"),"--version"),
        "rustc": first_line("rustc","--version"), "llvm": first_line(LLVM,"--version"),
        "openssl": first_line(OPENSSL,"version"), "curl":first_line("/usr/bin/curl","--version"),
        "ggml":Path(os.environ.get("GGML_PREFIX","/opt/homebrew/opt/ggml")).resolve().name,
        "lief": first_line(PY,"-c","import lief; print(lief.__version__)"),
        "libraries": json.loads(first_line(PY,"-c",
              "import json,importlib.metadata as m; print(json.dumps({k:m.version(k) for k in ('gguf','numpy','lief','nlohmann_json')}))")),
        "artifacts": {Path(f).name:digest(Path(f)) for f in [BT,CXX,OBJ,GGML,GO,CAPA]},
        "bench_sha256": {str(p):digest(p) for p in sorted(Path("bench").rglob("*"))
                          if p.is_file() and p.suffix in {".cpp",".hpp",".py",".toml",".lock",".sh",".txt"}
                          and "results" not in p.parts},
        "commands": commands,
        "cases": {c.id: {"domain":c.domain, "repeats_per_series":c.repeats,
                         "paths":list(c.inputs), "methods":list(c.methods),
                         "input_bytes":sum(f.stat().st_size for f in c.files()),
                         "input_files":sum(1 for _ in c.files()),
                         "delay_ms":c.delay, "limit_mib_s":c.mib_s} for c in cases}}


@contextmanager
def worker(script):
    with subprocess.Popen([PY, script, "--worker"], env=ENV, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True, bufsize=1) as proc:
        equal(proc.stdout.readline(), "ready\n", f"{script} startup")
        try:
            yield proc
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)


def timeout(signum, frame):
    raise TimeoutError("benchmark command exceeded 90 s")


def measure(case, method, srv, warm_proc, log):
    command = case.command(method, srv.url if srv else None)
    if srv:
        srv.calls.clear()
    log.seek(0)
    log.truncate()
    signal.alarm(90)
    try:
        if method in WORKERS:
            warm_proc = warm_proc[method]
            warm_proc.stdin.write(json.dumps(case.args) + "\n")
            warm_proc.stdin.flush()
            elapsed = int(warm_proc.stdout.readline())
            cpu, rss, code = None, None, 0
        else:
            t0 = time.perf_counter_ns()
            p = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=log, env=ENV)
            try:
                _, waitstatus, usage = os.wait4(p.pid, 0)
                elapsed = time.perf_counter_ns() - t0
                code = p.returncode = os.waitstatus_to_exitcode(waitstatus)
            except BaseException:
                p.kill()
                p.wait()
                raise
            cpu = round((usage.ru_utime + usage.ru_stime) * 1e9)
            rss = usage.ru_maxrss  # bytes on macOS
    finally:
        signal.alarm(0)
    if code != status(case, method):
        log.seek(0)
        raise RuntimeError(f"{case.id} {method}, exit {code}, {log.read(400)!r}")
    return {"wall_ns":elapsed, "cpu_ns":cpu, "rss_bytes":rss, "rc":code,
            "http_requests":len(srv.calls) if srv else "",
            "http_bytes":sum(c["bytes"] for c in srv.calls) if srv else ""}


def orders(methods, rounds, rng):
    # Randomly permute the bases, then rotate for balanced launch positions.
    for i in range(rounds):
        rotation = i % len(methods)
        if rotation == 0:
            cycle = list(methods)
            rng.shuffle(cycle)
        yield cycle[rotation:] + cycle[:rotation]


def run(series, cases, confirmed, stream, summary):
    rng = random.Random(series)
    writer = csv.DictWriter(stream, lineterminator="\n", fieldnames=["series","case","round","position","method","wall_ns",
                                               "cpu_ns","rss_bytes","rc","http_requests","http_bytes"])
    writer.writeheader()
    groups = list(cases)
    rng.shuffle(groups)
    with ExitStack() as stack, tempfile.TemporaryFile() as log:
        resident = {key: stack.enter_context(worker(script)) for key, script in WORKERS.items()
                    if any(key in case.methods for case in cases)}
        for i, case in enumerate(groups, 1):
            t = time.perf_counter()
            url = origin(next(case.files()), case.delay, case.mib_s) if case.domain == "range" else nullcontext()
            records = 0
            started = now()
            with url as srv:
                # One warmup per cell in addition to the untimed verification.
                for tool in rng.sample(case.methods, k=len(case.methods)):
                    measure(case,tool,srv,resident,log)
                for r, order in enumerate(orders(case.methods, case.repeats, rng)):
                    for pos, tool in enumerate(order):
                        row = measure(case,tool,srv,resident,log)
                        if srv:
                            equal(srv.calls, confirmed[case.id]["http"][tool], f"changed HTTP work {case.id}/{tool}")
                        writer.writerow(dict(series=series, case=case.id, round=r, position=pos, method=tool, **row))
                        records += 1
                    stream.flush()
            summary.append(dict(series=series, case=case.id, start=started, end=now(), records=records))
            print(f"{series} {i:02}/{len(groups)} {case.id:<17} {records:3} samples {time.perf_counter()-t:.1f}s", flush=True)


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--seeds",type=int,nargs="+",default=[2401,9319])
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--cases",nargs="+",choices=list(BY_ID))
    select.add_argument("--controls",action="store_true",help="measure memory scaling and resident gguf-dump")
    args = parser.parse_args()
    if sys.platform != "darwin" or len(set(args.seeds)) != len(args.seeds):
        parser.error("this suite requires macOS and distinct seeds")
    os.chdir(ROOT)
    signal.signal(signal.SIGALRM, timeout)
    if args.cases and len(set(args.cases)) != len(args.cases):
        parser.error("each case must appear only once")
    cases = [BY_ID[c] for c in args.cases] if args.cases else (CONTROLS if args.controls else CASES)
    args.out.mkdir(exist_ok=False, parents=True)
    snapshots = [x for x in manifest(DATA) if x["path"] != ".prepared"]
    meta = details(cases)
    save(args.out/"environment.json",meta)
    save(args.out/"corpus.json",snapshots)
    confirmed = verify(cases)
    save(args.out/"validation.json",confirmed)
    progress = []
    for seed in args.seeds:
        with (args.out/f"run-{seed}.csv").open("x",newline="") as stream:
            run(seed,cases,confirmed,stream,progress)
        save(args.out/"schedule.json",progress)
    equal([x for x in manifest(DATA) if x["path"] != ".prepared"], snapshots, "inputs changed during run")
    equal(digest(Path(BT)), meta["artifacts"][Path(BT).name], "scanner changed during run")
    print("verified inputs unchanged", flush=True)


if __name__ == "__main__":
    main()
