# Changelog

## [0.5.0](https://github.com/0xkernveil/BloodTriage/releases/tag/v0.5.0) · experimental (2026-12-30)

- Pin Blood 0.0.28. Use native HTTP/1.1 and static AWS-LC TLS 1.3 for model requests. Linux cross-builds now target glibc.
- Generate sorted v1 locks with `lock init`, review revision changes with `lock update` and verify companion inventories. Existing v1 locks remain readable.
- Inspect SavedModel protobufs, HDF5 metadata and OpenVINO IR pairs through the model, BOM, SARIF, diff and policy paths.

## [0.4.0](https://github.com/0xkernveil/BloodTriage/releases/tag/v0.4.0) · experimental (2026-12-24)

- Pin Blood 0.0.22 and all five package dependencies. Bound whole-file reads on the checked descriptor.
- Check split GGUF sequences and reserve Hub selection space for model companions.
- Verify reviewed model lockfiles from the CLI, MCP server and GitHub Action. Report policy failures, identity drift and partial coverage.
- Add native CI for Apple Silicon and both Linux architectures.

## [0.3.0](https://github.com/0xkernveil/BloodTriage) · experimental

### Compare model revisions

- `diff-model` compares Hub commits, Ollama selections and local snapshots, including mixed local and remote pairs. It shows inventory changes, loader and prompt fingerprints, model descriptor changes and new or resolved findings. Each side has its own file and transfer budgets.
- `model --bom` produces a Model Security BOM with provenance, observed formats and architectures, code signals, per-file scopes and coverage. Use `--max-model-kib` to bound remote response bodies and inspect transfer counters separately from accepted bytes.

### Additional static checks

- Unicode tags, zero-width runs and bidirectional controls in prompt sources, cards, configuration and model metadata. Short hidden tag sequences now trigger review. Valid subdivision flags remain exempt.
- Keras Lambda and custom components, NumPy object arrays, PEFT base provenance and adapter weights, and TorchScript code and constants. Bounded ZIP reads can locate selected metadata behind large storage members.
- [Fourteen inert examples](examples/make_threat_samples.py) exercise the detectors without loading a model.

### Integrations and evidence

- The [GitHub Action](action.yml) can upload SARIF before applying a severity gate. The [stdio server](mcp/README.md) exposes three read-only tools. The [agent skill](skills/blood-triage/SKILL.md) describes preflight decisions.
- The [25-model report](bench/public-models-report.md) includes recorded selections, byte counts, latency and replay instructions. Its earlier scanner build is identified in the [verification notes](docs/verification.md#public-evidence-and-replay).

### Distribution

- `make release` isolates the host build from previous compiler state. Linux cross-builds isolate each target in the same way.

### Migration notes

- The default threshold for `diff-model` is `info`. Use `--fail-on warning` to let ordinary inventory changes through. Ordinary scans still default to `error`.
- Expanded format and model-card selection can consume more of the default 16 file slots. Inspect failed or skipped entries before raising limits. Missing transfer counters stop additional remote package reads.

## 0.2.0 · unpublished baseline

Added remote Hugging Face and Ollama package preflight, local package inventories and checks for configurations, templates, Python, PyTorch, Pickle and ONNX.

## 0.1.0 · historical baseline

Native image and archive inspection, model header checks, file comparison and bounded HTTP Range inspection. The [macOS comparisons](bench/README.md) refer to this baseline.
