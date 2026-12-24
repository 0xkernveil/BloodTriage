# Security policy

Blood Triage performs static preflight checks on untrusted bytes. Treat malformed-input crashes, unbounded resource consumption, credential exposure, unexpected network access and incorrectly successful incomplete scans as security-sensitive defects.

## Private reporting

Use **Security → Report a vulnerability** on the [BloodTriage repository](https://github.com/0xkernveil/BloodTriage) when private reporting is available. If there is no private reporting channel, open a minimal issue asking the maintainer to establish one. Keep technical details private until a channel is available.

Include the version or commit, operating system, exact options, expected and observed behavior, and a minimal inert reproducer or a digest of the affected file. Redact access tokens, signed URLs, private model names, user paths, prompts and customer data. Do not send live malicious samples, private checkpoints or working credentials. If the issue involves another project or model publisher, coordinate privately with that maintainer.

Security fixes target the latest source tree. There is no guaranteed response time or backport policy.

## Operating boundaries

- Use an isolated, low-privilege environment with immutable snapshots and restricted egress. Changing parent directories and symlink races are outside the scanner's isolation guarantees.
- Never load, import, deserialize, render or execute an artifact to explain a finding. Review loader code and dependencies separately at the pinned revision.
- Public scans need no credentials. Only request URLs you are authorized to contact. The native CLI can reach arbitrary HTTP(S) endpoints and follow redirects. Use network controls before exposing it through an application.
- A BOM, SARIF file or log can contain paths, source URLs, identifiers and hashes. Restrict its distribution.
- Treat MCP data and model cards as untrusted input. Limit `--root` to a dedicated directory and use `--offline` where appropriate. Avoid giving an agent access to a home directory, private keys or unrelated source trees.
- The scanner, compiler, locked dependencies and host utilities have their own trust boundaries. Bounded parsing and sanitizer tests cannot prove safety on every possible input. Read the [inspection contract](docs/inspection.md) before relying on a check.
