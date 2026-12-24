#!/bin/sh
# macOS ARM64 helpers. Only use the pre-verified inputs produced by prepare.py.
set -eu
cd "$(dirname "$0")/.."
work=.local/bench
sdk=$work/tools/LIEF-1.0.0-Darwin-arm64
include=$("$work/venv/bin/python" -c 'import nlohmann_json; print(nlohmann_json.get_include())')
cxx=${CXX:-clang++}
ggml=${GGML_PREFIX:-/opt/homebrew/opt/ggml}
mkdir -p "$work/bin"
"$cxx" -std=c++17 -O3 -mcpu=native -DNDEBUG -dynamiclib bench/entropy.cpp -o "$work/bin/entropy.dylib"
"$cxx" -std=c++17 -O3 -mcpu=native -DNDEBUG -I"$include" -I"$sdk/include" \
  bench/lief_cli.cpp "$sdk/lib/libLIEF.a" -o "$work/bin/lief-cc"
"$cxx" -std=c++17 -O3 -mcpu=native -DNDEBUG -I"$include" -I"$ggml/include" \
  bench/ggml_cli.cpp -L"$ggml/lib" -Wl,-rpath,"$ggml/lib" -lggml-base -o "$work/bin/ggml-cc"
CARGO_TARGET_DIR="$PWD/$work/cargo" RUSTFLAGS="-C target-cpu=native" \
  cargo build --locked --release --manifest-path bench/object/Cargo.toml
