"""Write two tiny, synthetic GGUF files for a local triage demonstration."""
import argparse
from pathlib import Path
import struct


def string(value):
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return struct.pack("<Q", len(raw)) + raw


def text(key, value):
    return string(key) + struct.pack("<I", 8) + string(value)


def tensor(name="weight", count=8, offset=0, dtype=0):
    return string(name) + struct.pack("<IQIQ", 1, count, dtype, offset)


def header(fields, tensors, alignment=32, version=3):
    prefix = struct.pack("<4sIQQ", b"GGUF", version, len(tensors), len(fields))
    blob = prefix + b"".join(fields) + b"".join(tensors)
    return blob + bytes(-len(blob) % alignment)


def model(template="{{ messages }}", *, count=8, extra=()):
    return header(
        [text("general.name", "Synthetic preview"),
         text("general.architecture", "llama"),
         text("tokenizer.chat_template", template), *extra],
        [tensor(count=count)],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    directory.mkdir(exist_ok=True, parents=True)
    for name, blob in [
        ("before.gguf", model() + bytes(32)),
        ("after.gguf", model("Demo marker: __globals__") + bytes(32) + b"MZ demo only"),
    ]:
        path = directory / name
        with path.open("xb") as target:
            target.write(blob)
        print(path)


if __name__ == "__main__":
    main()
