# Contributing to Blood Triage

Start with a small, reproducible example of the decision a reviewer should be able to make. For a missed signal, include an inert positive fixture and a plausible benign neighbor. For private reports follow [SECURITY.md](SECURITY.md).

## Development loop

Use Apple Silicon macOS or Linux ARM64 / x86-64 with Git, Make, curl, Clang and Python 3.10+. Install OpenSSL for the local HTTPS fixture tests.

```sh
make bootstrap
make all
.local/toolchain/blood test
python3 -m unittest discover -s tests -p test_model_formats.py -v
BLOOD_NO_VERDICT_CACHE=1 make verify
python3 scripts/scan_public_pack.py --check
```

The bootstrap script fetches the pinned compiler and packages. Tests use synthetic inputs and loopback HTTP. Keep the regular test suite independent of network availability and cloud accounts. The [verification guide](docs/verification.md) covers sanitizers and Linux cross-builds.

## Review checklist

1. Keep parsers in Blood. Use bounded byte reads, checked arithmetic and strict structural validation. Never execute a model, import its loader, deserialize a pickle, render a template, or open a referenced path.
2. Keep policy separate from evidence. Use stable rule IDs, explain why a signal matters and limit claims to inspected data. Report unsupported formats and exhausted limits explicitly.
3. Exercise complete files, shorter prefixes, corrupt lengths and negative examples. For HTTP changes check validators, redirects, authorization boundaries, counters and failure paths.
4. Keep text, JSON, BOM, diffs, SARIF and agent outputs consistent. Avoid emitting model-supplied prompt text or sensitive URL components. Document any schema or exit-code change.
5. Update the README when changing the CLI. Keep public measurements reproducible and distinguish historical runs from current behavior. Never edit measured numbers by hand.

Submit a focused change to [BloodTriage](https://github.com/0xkernveil/BloodTriage) with a description, tested platforms and exact commands. Preserve third-party license notices. Use a public contributor identity and inspect author and committer metadata before sharing a branch.
