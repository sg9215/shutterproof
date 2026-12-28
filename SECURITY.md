# Security Policy

## Supported versions

| version | supported |
|---------|-----------|
| 1.0.x   | yes       |

## Reporting a vulnerability

Report privately via GitHub security advisories
("Security" -> "Report a vulnerability") for this repository.

Please include: the finding code path, a minimized reproducer file (do
NOT attach images containing real personal data - fabricate one), the
exit code and report you observed, and what you expected instead.

You will hear back within a few days. Please avoid public disclosure
until a fix lands; fixes ship fast.

## Security model summary

- The engine is **read-only** on inputs; the only write paths are the
  explicit `--report-*`, `--receipt-*` and strip output paths, all
  atomic, all alias-checked against the input.
- **No network code, no dynamic execution, no pixel decoding.** The
  CI source scan asserts this on every push.
- Metadata is **untrusted data**: injection-shaped text is quoted
  inertly; the verdict is a function of finding codes only.
  Credential-shaped values are masked before any evidence windowing.
- Budgets fail closed; unknown containers fail closed.
- Stripping requires `--yes`, writes a new file, and proves pixel
  byte-identity in the receipt.

The full model, including out-of-scope items and residual risks, lives
in [`references/threat-model.md`](references/threat-model.md).
