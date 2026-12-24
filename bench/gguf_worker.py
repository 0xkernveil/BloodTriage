"""Run the unmodified gguf-dump CLI entry point with its imports already loaded."""
from contextlib import redirect_stdout
import json
import os
import sys
import time

from gguf.scripts.gguf_dump import main as dump


def perform(args, out):
    with redirect_stdout(out):
        sys.argv = ["gguf-dump", "--json", *args]
        dump()
        out.flush()


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        with open(os.devnull, "w") as out:
            print("ready", flush=True)
            for request in sys.stdin:
                args = json.loads(request)
                start = time.perf_counter_ns()
                perform(args, out)
                print(time.perf_counter_ns() - start, flush=True)
    else:
        perform(sys.argv[1:], sys.stdout)
