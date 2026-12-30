# Dependency notices

Blood Triage source is distributed under the [MIT License](LICENSE). External tools and dependencies retain their own licenses.

The [lockfile](package.lock) pins 15 dependencies including the format, XML, HTTP, TLS and crypto packages from [Blood v0.0.28](https://github.com/anomalyco/blood/tree/v0.0.28). Bootstrap fetches the compiler and package sources separately. This project does not vendor the compiler or those packages.

When packaging native executables, carry the exact compiler distribution's `LICENSE`, `THIRD-PARTY-NOTICES.md` and `UNICODE-LICENSE.txt` with the project license. For a bootstrap installation these are in `.local/toolchain/`. The upstream notices describe the full Blood distribution. Some of its components are unused by the scanner.

The AWS-LC providers use the symbol-prefixed [anomalyco archives](https://github.com/anomalyco/awslc) at v5.19.0-1. Include the corresponding archive's `licenses/` notices for AWS-LC and Argon2. The native C bindings are trusted process code. The Linux cross-build uses Zig and dynamically links glibc. Include the applicable Zig and runtime notices. The macOS build uses the host's system libraries.

The optional benchmark adapters and their setup instructions are in [bench/](bench/README.md). Their external tools, model files, corpora and package caches are separate from scanner distributions. The public model report records metadata and measurements. It does not redistribute checkpoints or model code.
