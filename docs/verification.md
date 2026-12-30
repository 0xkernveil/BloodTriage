# Verifying blood-triage

From a clean [BloodTriage checkout](https://github.com/0xkernveil/BloodTriage), run

```sh
make bootstrap
BLOOD_NO_VERDICT_CACHE=1 make verify
make demo
python3 scripts/scan_public_pack.py --check
```

Bootstrap pins [Blood 0.0.28](https://github.com/anomalyco/blood/releases/tag/v0.0.28). Compare the archive SHA-256 values in `scripts/bootstrap.sh` with the [release checksums](https://github.com/anomalyco/blood/releases/download/v0.0.28/SHA256SUMS.txt). The checksum file itself has SHA-256 `4aeba791cf32f29ca111e3b9774d04d0cbb91a7f79244fd4e271384c8a890150`. All 15 package sources are pinned to commit `c3b7430d145ebedb7248e0b92a86780d14c8c211`. Bootstrap also checks the SHA-256 of the extracted `blood` executable before running it, including on cache hits. To reproduce a binary pin, extract the verified archive for that host in an empty directory and run `shasum -a 256 blood` there. On a mismatch, investigate the cache, move `.local/toolchain` aside and rerun bootstrap. The binary check assumes a trusted checkout and does not revalidate companion files in a cached toolchain.

The [CI workflow](../.github/workflows/ci.yml) verifies native architecture on macOS arm64, Linux x86-64 and Linux ARM64. The [shard fixtures](../tests/test_shards.py) check reordered listings, missing indices and the selection budget. The [lock tests](../tests/test_lock.py) independently calculate local identities, check remote drift before asset requests and exercise the Action and MCP adapters.

The first command needs network access. The regular tests use local files and a loopback HTTP server. They require Python 3.10+ and use only its standard library. The HTTP tests include an empty tool path with a curl trap. HTTPS and mock registry checks require the OpenSSL command-line utility. Check test skips when comparing platforms. Two checks use macOS system images and signature tools. The ad-hoc modification check requires a build with a supported ad-hoc signature.

The Blood tests exercise the core parser, limits, output and comparisons. The CLI tests generate byte-level fixtures independently of the parser. Among other checks they scan every prefix retaining recognizable magic from seven small ELF, PE, Mach-O, universal Mach-O, GGUF, ZIP and TAR samples. The tests also compare whole-file SHA-256 and Merkle roots with Python, verify real HTTP ranges against a synthetic 8 GiB resource, check mixed revisions and ensure an unchanged header cannot establish weight equality.

On Apple Silicon macOS the v0.5.0 candidate passed 71 Blood tests and 211 Python tests in each of the release, ASan and UBSan configurations. Check and lint passed. Five benchmark evidence tests and the saved public report check passed offline. Nine SARIF reports passed the 2.1.0 schema, covering a clean model, three lock outcomes, the local Action wrapper, the three new formats and a changed file diff. Two additional HDF5 fixtures generated with h5py using the earliest and latest layouts both produced the expected Lambda warning. h5py is optional and is never loaded by the scanner.

The [authoring cases](../tests/test_lock_write.py) check deterministic local inventories, Hub partial evidence, Ollama updates, failed reads, MCP and the Action adapter. The [format cases](../tests/test_graph_formats.py) use independently assembled wire and metadata examples. Network tests use loopback fixtures, including an HTTP CONNECT proxy and TLS 1.3. No public model measurements were refreshed. Both cross-built ELF64 binaries passed local static inspection. Their dynamic dependencies are libc, libpthread and libdl. Native Linux execution and GitHub upload were not exercised.

On Apple Silicon macOS, the v0.4.0 development build passed 65 Blood tests and 186 Python integration tests in each of the default, ASan and UBSan runs. Five historical benchmark evidence tests passed separately. Both static Linux executables cross-compiled and passed local ELF inspection. Native Linux test results require the CI runners. The lockfile SARIF reports for exit codes 0, 1 and 2 passed schema validation.

On Apple Silicon macOS the public v0.3.0 tree passed 61 Blood tests and 169 Python integration tests in each of the default, ASan and UBSan runs. Five historical benchmark evidence tests also passed via `python3 -m unittest discover -s bench`. The model corpus test alone covered 26 complete fixtures, 3,560 shorter prefixes and 2,160 deterministic noise inputs. These are inputs to one test, not additional tests. Some fixture lengths vary across Python and compression library versions.

## Model packages

The default test suite stays offline. The Hub and Ollama tests in [catalog_tests.blood](../src/catalog_tests.blood) use synthetic manifests, expected pinned URLs, commit matching, credential boundaries and complete versus partial layer digests. The CLI tests in [test_model.py](../tests/test_model.py) cover companion files, invalid indexes, script and template markers, budget failures, Git LFS pointers, HTML responses, Pickle protocols 0–5, and PyTorch ZIP and legacy metadata. Inert test references are parsed as bytes. No test loads a model.

[test_onnx.py](../tests/test_onnx.py) constructs wire fields independently. It covers external paths, malformed and truncated graph fields, sparse tensors, training graphs, operator domains and a 64 MiB gap served by a loopback endpoint. It checks the offsets of both HTTP calls, refusal of a changed ETag and the absence of requests to data locations.

[test_model_corpus.py](../tests/test_model_corpus.py) passes 26 complete examples, every shorter prefix of those examples, and deterministic byte noise to the CLI. Each chosen prefix must fail closed, including the first complete stream of an otherwise missing PyTorch legacy checkpoint. Random text can be valid. The noise cases check for a well-formed response and a normal process exit.

[Model revision tests](../tests/test_diff_model.py) compare local, mixed and remote inputs. The [loopback registry](../tests/mock_registry.py) presents synthetic commits and requires the scanner to request pinned URLs. Cases cover large sparse weights, changes to unselected inventory objects, code and prompt fingerprints, malformed head files, policy thresholds, and refusal to infer resolutions after failed reads. [BOM tests](../tests/test_bom.py) check coverage, digest provenance, label handling, byte caps and rejected responses.

[Format cases](../tests/test_model_formats.py) cover Keras serialization metadata, structured NPY descriptors, NPZ, TorchScript, ZIP64 directories, forged lengths, CRC errors and changes in remote validators. [Stealth and adapter cases](../tests/test_stealth_adapter.py) exercise escaped JSON tags, multilingual text, subdivision flags, bidirectional overrides, template names, safe PEFT provenance and external references.

The [MCP tests](../tests/test_mcp.py) speak JSON-RPC to a real stdio child. The [Action tests](../tests/test_action.py) check policy, host and path boundaries, preserving an incomplete SARIF report and anchoring a mock remote scan. They never upload to GitHub. [Public report tests](../tests/test_public_pack.py) recompute counts, compare generated Markdown, validate replay and ensure interrupted requests cannot silently reset the transfer budget.

For a local package with two separate review signals, run these commands from the project root.

```sh
example=$(mktemp -d)
python3 examples/make_demo.py "$example"
printf '%s\n' '{"auto_map":{"AutoModel":"example.DemoLoader"}}' > "$example/config.json"
./blood-triage model --json "$example"
./blood-triage model --fail-on warning "$example"
```

The first scan should exit 0. Check `reports[-1].bundle` for three checked files and two needing review. The altered GGUF and the config should be marked independently, with no attempt to import `example.DemoLoader`. The second scan should exit 1. Adding `--max-model-files 1` should give exit 2 with two selected files skipped. The temporary directory is left available for inspection.

The following optional smoke checks contact public hosts. No credentials are required. The Hub examples are pinned to specific commits. Ollama tags may change.

```sh
./blood-triage model https://huggingface.co/microsoft/Phi-3-mini-4k-instruct/tree/f39ac1d28e925b323eae81227eaba4464caced4e
./blood-triage model https://hf.co/hf-internal-testing/tiny-random-bert/tree/f171d7baecaf37b5da5a3616d8833b9969753535
./blood-triage model https://ollama.com/library/qwen2.5:0.5b
```

For Phi-3, look for `model.custom_code` on `config.json` and `model.python_trust` on the sample fine-tuning script. The sample is separate from the model's automatic loading path. For the small BERT repository, verify that ONNX, PyTorch ZIP and Safetensors are reported from one listing. For Ollama, check the layer scopes and the note on any partial digest. A transport failure is an incomplete check. Record the revision, checked and skipped counts and accepted bytes when comparing runs.

## Public evidence and replay

[Recorded measurements](../bench/public-models-report.md) include all 25 selected URLs. The original run used the scanner built from `4bbc676`. The [JSON evidence](../bench/public-models-report.json) records the executable SHA-256, timestamps, selected limits, observed revisions and transfer counters. Later changes to label handling, configuration diffs and Unicode checks were tested on local fixtures. The report retains the original executable hash. Avoid comparing results from different builds without recording the change.

```sh
python3 scripts/scan_public_pack.py
python3 scripts/scan_public_pack.py --check
```

Both commands work offline. For an explicitly authorized new run, add `--run --replay --output-dir build/replay` to the first command. Replay reconstructs Hub links from allowlisted names and commits. Compare Ollama manifest digests because the tags may move. Omitting `--replay` selects live revisions. A fresh run defaults to writing in `bench/`. Use a separate output directory to preserve the original.

Each scan runs sequentially with a 0.6 second pause between invocations. The script charges response bodies and headers against 20 MiB and reserves headroom before launching the next scanner. Curl figures exclude TLS and outbound bytes. No model payloads are written to the report directory. If interrupted between scans, `--run --resume` continues from the last recorded boundary using the same build and selection mode. An interruption during a scan leaves an outstanding request marker and blocks automatic resumption.

## Reproduce the workflow

```sh
python3 examples/make_demo.py build/example
./blood-triage --json build/example
./blood-triage --ndjson build/example | bloodlog count --where 'status=review'
./blood-triage diff --json build/example/before.gguf build/example/after.gguf
```

The generator creates new files exclusively. Choose an empty output directory. With BloodLog on PATH the count should be one. The final command should exit 1 and include `gguf.chat_template`, `gguf.trailing_bytes` and `gguf.trailer_sha256`. The metadata signals are synthetic. No real model is bundled.

For an independent comparison of section names, dynamic dependencies, imports and SHA-256, install Zig and LLVM and run

```sh
python3 scripts/check-toolchains.py
```

Use `--llvm-readobj /path/to/llvm-readobj` and `--zig /path/to/zig` when these commands are outside PATH. The script compiles a minimal C source for x86-64 Linux and Windows, inspects those files with both tools and fails on a mismatch. It never runs the generated programs.

## Distribution builds

The normal `make` target reuses the development compiler store. Run `make release` to build the host executable in a fresh temporary Blood store and replace `build/blood-triage` after a successful build. `make linux` uses a separate temporary store for each target. Both commands reuse locked, fetched package sources. Build from a trusted checkout after `make bootstrap`.

The earlier release candidate's incremental macOS build had different generated symbol identifiers and a different binary SHA-256 from the clean builds. Two independent source extractions and a fresh store in the original checkout produced the same macOS executable on the validation host. The incremental and clean executables returned identical JSON and exit codes on all 5,746 corpus inputs. These observations apply to that toolchain and machine. Always measure the exact executable you intend to ship.

Include the [dependency notices](../THIRD_PARTY.md) with binary distributions. A source-only snapshot can be produced with `git archive --format=tar.gz --prefix=blood-triage-v0.5.0/ -o build/blood-triage-v0.5.0-source.tar.gz 'HEAD^{tree}'` from a committed tree. Check the contents, build the extracted sources and verify checksums before sharing a release.

## Extra checks

For sanitizer builds select a Clang distribution with the required runtime libraries. On macOS, set `SDKROOT` with `xcrun --sdk macosx --show-sdk-path` when using a non-Apple Clang. For example, on an Apple Silicon Mac with Homebrew LLVM 22, set `export BLOOD_CC=/opt/homebrew/opt/llvm@22/bin/clang` and `export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"`. Use a shell that stops on failed commands.

```sh
set -eu
export BLOOD_NO_VERDICT_CACHE=1
for mode in asan ubsan; do
    .local/toolchain/blood test "--$mode" --timeout 20
    .local/toolchain/blood build triage.main --dev "--$mode" -o "build/triage-$mode"
    TRIAGE_BINARY="build/triage-$mode" python3 -m unittest discover -s tests
done
```

Blood 0.0.28 ships GNU Linux AWS-LC archives without musl variants. The cross-build uses `--target ARCH-unknown-linux-gnu --emit ir`, Clang for IR, Zig for C shims and linking, and the matching verified Blood native archive cache. AWS-LC is static. Linux requires the glibc loader.

To verify the Linux builds, run `make linux` and set `TRIAGE_BINARY` to the matching executable in a Linux checkout. Use `file` and the native scanner to inspect the two ELF64 outputs on the build host. Cross-compilation and static checks alone cannot confirm Linux runtime behavior. The v0.3.0 candidate produced two static ELF64 executables. The release checks compared synthetic Linux ELF and Windows PE files against LLVM 22.1.8 using Zig 0.17.1. Neither Linux build was executed on the Mac.

For SARIF validation use the [SARIF 2.1.0 schema](https://json.schemastore.org/sarif-2.1.0.json) and a local validator. Validate a clean scan as well as a scan with findings and a changed diff. A changed file diff intentionally exits 1. Check both raw reports and the Action's rewritten, repository-relative locations. The candidate passed schema validation for six reports covering a clean model, a changed file diff, the synthetic threat set, a budget failure, a native image and a mock remote scan anchored to a local declaration. Schema validation does not exercise GitHub ingestion.

## Scope of the checks

`@budget(max_heap_allocs: 0)` is applied to format identification, byte range checks, section entropy, the GGUF prefix probe and tensor statistics. Strict duplicate validation, reading files, collecting evidence and serializing results allocate memory. The project source uses no `unsafe` blocks or custom foreign bindings. The compiler, runtime, dependencies and external verification tools have their own implementation and trust boundaries.

Neither a sanitizer pass nor the test corpus establishes safety for arbitrary inputs. Measure performance with the same corpus, enabled checks, cache state and output format. A bounded metadata probe does different work from a whole-file digest.
