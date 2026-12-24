"""Materialize a deterministic corpus from verified distributions. Samples stay non-executable."""
from pathlib import Path
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

from fetch import ASSETS, CACHE, ROOT, digest, verify

WORK = ROOT / ".local/bench"
DATA = WORK / "data"
BIN = WORK / "bin"
SDK = WORK / "tools"


def put(file, content):
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(content)
    file.chmod(0o600)


def selected_tools():
    BIN.mkdir(parents=True, exist_ok=True)
    SDK.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(CACHE / "capa-v10.0.0-macos-arm64.zip") as archive:
        put(BIN / "capa", archive.read("capa"))
    put(BIN / "gguf-parser", (CACHE / "gguf-parser-darwin-arm64").read_bytes())
    for name in ("capa", "gguf-parser"):
        (BIN / name).chmod(0o700)
    sdk = CACHE / "LIEF-1.0.0-Darwin-arm64.tar.gz"
    with tarfile.open(sdk, "r:gz") as archive:
        archive.extractall(SDK, filter="data")


def make_archives(out, files):
    with zipfile.ZipFile(out / "mixed.zip", "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z, \
            tarfile.open(out / "mixed.tar", "w", format=tarfile.USTAR_FORMAT) as t:
        for f in files:
            name = f"{f.parent.name}/{f.name}"
            data = f.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
            z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data,
                       compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)


def corpus(out):
    deb = CACHE / "coreutils_9.7-3_amd64.deb"
    payload = subprocess.check_output(["ar", "p", deb, "data.tar.xz"])
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:xz") as archive:
        for item in archive:
            if not item.isreg() or Path(item.name).parent.as_posix() != "usr/bin":
                continue
            content = archive.extractfile(item).read()
            if content.startswith(b"\x7fELF\x02\x01"):
                put(out / "elf" / Path(item.name).name, content)
    with zipfile.ZipFile(CACHE / "python-3.14.4-embed-amd64.zip") as archive:
        for name in archive.namelist():
            if name.endswith((".dll", ".exe", ".pyd")):
                put(out / "pe" / Path(name).name, archive.read(name))
    for f in sorted(Path("/bin").iterdir()):
        if stat.S_ISREG(f.lstat().st_mode):
            data = f.read_bytes()
            if data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
                put(out / "mach" / f.name, data)
    for name in ASSETS:
        if name.startswith("ripgrep-"):
            version = name.split("-")[1]
            if name.endswith(".zip"):
                with zipfile.ZipFile(CACHE / name) as z:
                    member, = [n for n in z.namelist() if n.endswith("/rg.exe")]
                    put(out / "releases" / f"pe-{version}.exe", z.read(member))
            else:
                with tarfile.open(CACHE / name, "r:gz") as t:
                    member, = [n for n in t.getmembers() if n.name.endswith("/rg") and n.isreg()]
                    kind = "mach" if "darwin" in name else "elf"
                    put(out / "releases" / f"{kind}-{version}", t.extractfile(member).read())
    files = [f for k in ("elf", "mach", "pe") for f in sorted((out / k).iterdir())]
    make_archives(out, files)
    subprocess.run(["python3", ROOT/"examples/make_demo.py", out/"demo"], check=True,
                   stdout=subprocess.DEVNULL)
    # Keep one physical copy of each large model and separate them from directory scans.
    for name in ASSETS:
        if name.endswith(".gguf"):
            os.link(CACHE / name, out / name)


def manifest(root):
    return [{"path": p.relative_to(root).as_posix(), "bytes": p.stat().st_size,
             "sha256": digest(p)} for p in sorted(root.rglob("*")) if p.is_file()]


def main():
    for name, info in ASSETS.items():
        verify(CACHE / name, info)
    selected_tools()
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        out = Path(tmp) / "corpus"
        corpus(out)
        items = manifest(out)
        if DATA.exists():
            if not (DATA / ".prepared").exists() and list(DATA.iterdir()):
                raise RuntimeError(f"Refusing to overwrite an unmanaged directory {DATA}")
            shutil.rmtree(DATA)
        out.rename(DATA)
    (DATA / ".prepared").touch()
    (WORK / "corpus.json").write_text(json.dumps(items, indent=2) + "\n")
    for kind in ("elf", "mach", "pe", "releases"):
        group = [f for f in items if f["path"].startswith(kind + "/")]
        print(kind, len(group), sum(f["bytes"] for f in group), "bytes")
    print("verified model files", len(list(DATA.glob("*.gguf"))))


if __name__ == "__main__":
    main()
