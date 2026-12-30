# Dependency notices

Blood Triage source is distributed under the [MIT License](LICENSE). External tools and dependencies retain their own licenses.

The [lockfile](package.lock) pins `binfmt`, `gguf`, `merkle`, `tar` and `zip` from [Blood v0.0.28](https://github.com/anomalyco/blood/tree/v0.0.28). Bootstrap fetches the compiler and package sources separately. This project does not vendor the compiler or those packages.

When packaging native executables, carry the exact compiler distribution's `LICENSE`, `THIRD-PARTY-NOTICES.md` and `UNICODE-LICENSE.txt` with the project license. For a bootstrap installation these are in `.local/toolchain/`. The upstream notices describe the full Blood distribution. Some of its components are unused by the scanner.

The Linux cross-build links musl with Zig. Include the Zig license and the `libc/musl/COPYRIGHT` file from the Zig library directory used for that build. `zig env` identifies that directory. The macOS build uses the host's system libraries.

The optional benchmark adapters and their setup instructions are in [bench/](bench/README.md). Their external tools, model files, corpora and package caches are separate from scanner distributions. The public model report records metadata and measurements. It does not redistribute checkpoints or model code.
