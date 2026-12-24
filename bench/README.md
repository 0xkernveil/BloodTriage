# Measurements

The [v0.3.0 public model report](public-models-report.md) measures bounded inspection of live public registries. Verify saved totals offline with `python3 scripts/scan_public_pack.py --check`.

## Historical macOS comparison (v0.1.0)

[Raw measurements](results/m4) · [Inputs and SHA-256](assets.json)

The original experiments measured the then-current `build/blood-triage` executable. The reference adapters live only in `bench/`. They are small readers for the verified, ordinary files in this suite. Do not use them to inspect unknown files.

## Reproduce from a checkout

The original host was an Apple M4 with 16 GiB RAM on AC power. Use macOS ARM64, Python 3.14, Xcode Command Line Tools, Rust and Cargo, and Homebrew ggml, OpenSSL 3 and LLVM 22. For other locations set `GGML_PREFIX`, `OPENSSL`, `LLVM_READOBJ` and `CXX`. See the [tool hashes and versions](results/m4/environment.json) for the actual run. Changing the OS can change the set of regular files in `/bin`.

From the project root, on an otherwise quiet computer, run the following. Choose fresh output directories for each experiment. The downloader fetches roughly 640 MB of public release assets. Allow several GB of temporary space for tools, dependencies and build products.

```sh
set -eu
make bootstrap
make verify
python3 -m venv .local/bench/venv
python3 -m venv .local/bench/audit
.local/bench/venv/bin/python -m pip install --only-binary=:all: -r bench/requirements.txt
.local/bench/audit/bin/python -m pip install --only-binary=:all: -r bench/requirements-audit.txt
python3 bench/fetch.py
python3 bench/prepare.py
./bench/build.sh
python3 bench/run.py --out .local/bench/new-run
python3 bench/analyze.py .local/bench/new-run
python3 bench/run.py --cases mixed-10 --seeds 4003 8129 --out .local/bench/new-run/repeat
python3 bench/analyze.py .local/bench/new-run/repeat
python3 bench/run.py --controls --seeds 3141 2718 --out .local/bench/new-run/controls
python3 bench/analyze.py .local/bench/new-run/controls
python3 bench/resident.py --reference .local/bench/new-run --out .local/bench/new-run/live-rss.csv
python3 bench/render.py .local/bench/new-run
```

To rerun just a few scenarios add `--cases mixed qwen qwen-paced` to the main runner command. The HTML renderer expects all three runs. It writes the report to `build/benchmarks.html` and a compact chart to `build/bench-inline.html`. The chart labels describe the recorded corpus.

To check the published numbers from a clean checkout, only the Python standard library is needed.

```sh
for folder in bench/results/m4 bench/results/m4/repeat bench/results/m4/controls
do
    python3 bench/analyze.py "$folder"
done
python3 -m unittest discover -s bench -v
python3 bench/render.py
```

The Git commit, executable digests and command lines in each `environment.json` identify the exact harness used. The main run used `9c38152`, the ten-pass control used `b3b7c04` and the memory and Python controls used `870e78c`. The separate ten-pass script has since been folded into the runner under `--cases mixed-10`. All three runs used the same scanner, comparator binaries and corpus.

### Inputs

- The single-file cases use `ls` from [Debian coreutils 9.7-3](https://packages.debian.org/trixie/amd64/coreutils/download), `python.exe` from the [embedded Windows distribution of Python 3.14.4](https://www.python.org/downloads/release/python-3144/), a copy of the host's `/bin/ls`, and three builds of [ripgrep 15.1.0](https://github.com/BurntSushi/ripgrep/releases/tag/15.1.0).
- The mixed batch consists of all 104 regular ELF64 files selected from the Debian package, 32 PE32+ files from the Python distribution and 37 regular Mach-O files from `/bin`. The TAR and deflated ZIP contain these same 173 files. The release batch is six files across three platforms, combining ripgrep [14.1.1](https://github.com/BurntSushi/ripgrep/releases/tag/14.1.1) and 15.1.0. The PE diff compares the two Windows builds.
- Model inputs are the [Stories15M Q4_0 and Q8_0 models](https://huggingface.co/ggml-org/models-moved/tree/499bc8821c6b12b4e53c5bffcb21ec206f212d81/tinyllamas) and [Qwen2.5 0.5B Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/blob/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf). Only the two Stories15M variants are paired in the model diff.
- All source downloads are pinned by size and SHA-256. Prepared input hashes are checked again after the run. The two tiny demo models appear in the manifest but are outside the timed workloads. No input program or model is executed. All network timing uses local copies on the loopback interface.

## What is compared

The runner validates outputs before the first timed iteration. Partial output, skipped inputs, different projected values, a changed HTTP request pattern, an unexpected exit status or missing samples fail the study. The detailed projection hashes and output sizes are in [validation.json](results/m4/validation.json).

- **Native images.** [LIEF 1.0.0](https://lief.re/doc/stable/intro.html) C++ and Python readers disable unrelated parser work where available. The [Rust object](https://docs.rs/object/0.39.1/object/read/index.html) reader uses the release profile with native CPU tuning. The adapters compute whole-file SHA-256, section names, file offsets, on-disk sizes and entropy, libraries and imports for every slice. Python uses the same optimized C++ entropy routine as the C++ adapter, including raw PE padding. The validated fields match exactly after projection. Blood emits more JSON and also checks flags, layout, signature state and review signals. Optional `--codesign`, `--merkle` and `--x86` are off.
- **Process lifetime.** All CLI rows include fresh process startup, file access, parsing, JSON serialization and exit. The warm Python row times the same reader inside a resident process after imports, including file reopening, serialization and flushing. Worker IPC is excluded. It deliberately gives Python a startup advantage. The ten-pass control measures 1,730 file visits within a single invocation of each CLI to amortize startup for everyone.
- **Additional controls.** The GGUF worker calls the installed `gguf-dump` entry point each time with `--json` and the same model path, including argument parsing. Its output must match the standalone command byte for byte before timing. The memory sweep passes the same three directories to each CLI 1, 2, 5, 10 and 20 times within one process. It also checks file counts and all SHA-256 values in Blood's shorter text output. The text variant has no competitive ratio. Repeated visits measure scaling on a warm corpus, not greater file diversity.
- **Live memory.** A separate [144-sample check](results/m4/live-rss.csv) uses macOS `ps -o rss=` on the child after receiving the target file's last NDJSON record. A fixed tail of 160 small ELF inputs keeps the process alive by filling its stdout pipe. Some of these small files can already have been processed when sampled. Every target and tail digest is verified. Each point uses three processes. This control measures resident pages at the sampling point. It cannot identify the allocator, attribute ownership of those pages or establish a leak.
- **Archives.** The Python adapter uses standard-library `tarfile` or `zipfile` followed by LIEF. It hashes the container as well as each member. The archive comparison does not imply equivalent policies for malicious members.
- **Models.** The [ggml](https://github.com/ggml-org/ggml/blob/master/include/gguf.h) C++ adapter requests metadata only, checks ordered extents and computes per-type counts, sizes and template digests. [GGUF Parser Go](https://github.com/gpustack/gguf-parser-go) uses `--raw --json-pretty=false --skip-cache`. [gguf-dump](https://pypi.org/project/gguf/0.19.0/) runs in JSON mode with the tensor list. Validation compares counts, types, file type and template digests. The Go and ggml comparisons also cover data offset and alignment. The tools do different validation and serialization work. This is a comparison of inspection workflows. It cannot rank detection coverage.
- **Diff.** The C++ references compare only fields they read. For PE the intersection covers size, digest, added or removed imports, libraries and sections, section file sizes and entropy. For GGUF it covers size, file type and quantization mix. The shipping scanner additionally reports entry or virtual size changes for this PE and raw metadata, table and header digests for these models.
- **HTTP.** The server delivers the exact same published bytes over HTTP/1.1 with a strong ETag. There is no TLS, DNS, authentication or CDN. Settings are unpaced loopback, 30 ms added before every response, and 30 ms plus a 20 MiB/s response-body cap. HEAD counts as a request. Traffic figures exclude HTTP headers. The Go cache and proxy are disabled. Blood uses its usual per-range curl helper. The local timing is not a forecast of internet performance.
- **Context only.** [capa](https://github.com/mandiant/capa) identifies capabilities, [llvm-readobj](https://llvm.org/docs/CommandGuide/llvm-readobj.html) lists PE metadata, and [ModelAudit](https://pypi.org/project/modelaudit/0.3.3/) checks model security. Their timings have no speedup multiplier. [ModelScan 0.8.8](https://pypi.org/project/modelscan/0.8.8/) does not list GGUF as a supported format and was excluded. OpenSSL SHA-256 is a cost reference for full-file reads. Both hashes must agree.

## Timing and analysis

The runner uses `perf_counter_ns` and `wait4`. It runs one command at a time with standard output redirected to the null device. The filesystem cache is warm. It does not purge OS caches, disable normal background activity, run inference or measure cold disk access. One untimed warmup per method precedes each case in each series. Fixed seeds permute the case order. Each group of rounds randomly permutes then rotates the command order to vary launch position. Raw samples are retained, including outliers. Diff exit code 1 is expected for changed inputs.

The headline factor is median peer time divided by median Blood time. Above 1 favors Blood. The table also stores median paired ratios, individual series medians, p10, p90, median absolute deviation and 5,000 deterministic paired bootstrap resamples stratified by series. If the central 95% resampling interval includes 1 or series disagree about direction, the comparison is marked inconclusive. This is a descriptive stability check on one machine. It cannot measure variation across hardware or other corpora. CPU and peak RSS are OS observations on the waited process. They should not be read as a simultaneous memory peak for a process tree. Resident Python rows record wall time only.
