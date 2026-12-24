"""Build benign samples and compare scanner output with LLVM. No input is executed."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "build" / "blood-triage"


def run(*argv):
    return subprocess.check_output(argv, text=True, timeout=180)


def equal(field, actual, expected):
    if actual != expected:
        raise SystemExit(f"{field} mismatch\nblood-triage: {actual}\nreference: {expected}")


def check(readobj, path, is_elf):
    raw = json.loads(run(BINARY, "--json", "--x86", path))["reports"][0]
    image = raw["images"][0]
    equal("SHA-256", raw["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
    equal("format", raw["format"], "ELF64" if is_elf else "PE32+")
    out = run(readobj, "--sections", "--needed-libs" if is_elf else "--coff-imports", path)
    names = re.findall(r"^    Name: (.*?) \(", out, re.M)
    equal("sections", [s["name"] for s in image["sections"]], [x for x in names if x])
    if is_elf:
        needed = out.split("NeededLibraries [", 1)[1].split("]", 1)[0].strip()
        libraries = [item.strip() for item in needed.splitlines()]
        symbols = []
        for record in run(readobj, "--dyn-symbols", path).split("  Symbol {")[1:]:
            if "Section: Undefined" not in record:
                continue
            name = re.search(r"^    Name: (.*?) \(", record, re.M).group(1).split("@")[0]
            if name:
                symbols.append(name)
    else:
        libraries = re.findall(r"^  Name: (.*)$", out, re.M)
        symbols = []
        for record in out.split("Import {")[1:]:
            dll = re.search(r"^  Name: (.*)$", record, re.M).group(1)
            symbols.extend(dll + "!" + name for name in re.findall(r"^  Symbol: (.*?) \(", record, re.M))
    equal("libraries", image["libraries"], sorted(set(libraries)))
    equal("imports", image["imports"], sorted(set(symbols)))
    return {key: len(image[key]) for key in ["sections", "libraries", "imports"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-readobj", default="llvm-readobj")
    parser.add_argument("--zig", default="zig")
    args = parser.parse_args()
    result = {"zig": run(args.zig, "version").strip(),
              "llvm": run(args.llvm_readobj, "--version").splitlines()[0]}
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "hello.c"
        src.write_text('#include <stdio.h>\nint main(void) { return puts("sample") < 0; }\n')
        for target in ["x86_64-linux-gnu", "x86_64-windows-gnu"]:
            is_elf = "linux" in target
            path = Path(d) / ("sample" if is_elf else "sample.exe")
            run(args.zig, "cc", "-target", target, "-O2", src, "-o", path)
            result[target] = check(args.llvm_readobj, path, is_elf)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
