"""Optimized LIEF Python comparator with the same on-disk entropy helper as C++."""
import ctypes
import hashlib
import json
import os
import sys
import time

import lief

lief.logging.disable()
ELF = lief.ELF.ParserConfig()
ELF.parse_relocations = ELF.parse_symtab_symbols = ELF.parse_notes = False
ELF.parse_overlay = ELF.parse_symbol_versions = False
PE = lief.PE.ParserConfig()
PE.parse_rsrc = PE.parse_reloc = PE.parse_exports = PE.parse_signature = False
MACH = lief.MachO.ParserConfig.quick
lib = os.path.join(os.path.dirname(__file__), "../.local/bench/bin/entropy.dylib")
entropy = ctypes.CDLL(lib).section_entropy
entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t]
entropy.restype = ctypes.c_double


def inspect(data):
    def section(name, base, offset, size):
        if size and (base + offset + size > len(data) or min(base, offset, size) < 0):
            raise ValueError("invalid benchmark section range")
        return [name, offset, size, entropy(data, base + offset, size) if size else 0.]

    def image(libs, imports, sections):
        images.append({"libraries": sorted(set(libs)), "imports": sorted(set(imports)),
                       "sections": sections})

    images = []
    sha = hashlib.sha256(data).hexdigest()
    if data.startswith(b"\x7fELF"):
        obj = lief.ELF.parse(data, ELF)
        image(obj.libraries,
              [s.name for s in obj.dynamic_symbols if s.shndx == 0 and int(s.binding) and s.name],
              [section(s.name, 0, s.offset, 0 if int(s.type) == 8 else s.size)
               for s in obj.sections if int(s.type)])
    elif data.startswith(b"MZ"):
        obj = lief.PE.parse(data, PE)
        imports = []
        libs = []
        for dll in obj.imports:
            name = dll.name
            libs.append(name)
            imports.extend(name + "!" + (f"#{s.ordinal}" if s.is_ordinal else s.name) for s in dll.entries)
        image(libs, imports, [section(s.name, 0, s.offset, s.sizeof_raw_data) for s in obj.sections])
    else:
        fat = lief.MachO.parse(data, MACH)
        for obj in fat:
            image([x.name for x in obj.libraries],
                  [s.name for s in obj.symbols if (s.raw_type & 0xEF) == 1 and s.name],
                  [section(s.segment_name + "," + s.name, obj.fat_offset, s.offset,
                           0 if int(s.type) in (1, 12, 18) else s.size) for s in obj.sections])
    if not images:
        raise ValueError("no image")
    return {"sha256": sha, "size": len(data), "images": images}


def reports(path):
    if os.path.isdir(path):
        for name in sorted(os.listdir(path)):
            with open(os.path.join(path, name), "rb") as f:
                yield inspect(f.read())
    elif path.endswith((".tar", ".zip")):
        import io
        with open(path, "rb") as f:
            data = f.read()
        if path.endswith(".tar"):
            import tarfile
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                for m in t:
                    if m.isfile():
                        yield inspect(t.extractfile(m).read())
        else:
            import zipfile
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for m in z.infolist():
                    if not m.is_dir():
                        yield inspect(z.read(m))
        yield {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "images": []}
    else:
        with open(path, "rb") as f:
            yield inspect(f.read())


def perform(paths, out):
    for path in paths:
        for report in reports(path):
            out.write(json.dumps(report, separators=(",", ":")) + "\n")
    out.flush()


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        # Report only the in-process interval. Each command reopens every file,
        # redoes all checks, serializes the result and flushes to the same sink.
        with open(os.devnull, "w") as out:
            print("ready", flush=True)
            for request in sys.stdin:
                args = json.loads(request)
                start = time.perf_counter_ns()
                perform(args, out)
                print(time.perf_counter_ns() - start, flush=True)
    else:
        perform(sys.argv[1:], sys.stdout)
