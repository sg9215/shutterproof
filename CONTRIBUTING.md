# Contributing to shutterproof

Thanks for taking the time - this project is deliberately small, strict
and boring in the good ways. Keep it that way.

## Ground rules

1. **Zero dependencies, pure stdlib, Python >= 3.10.** If a change needs
   an import beyond `argparse, hashlib, json, os, re, struct, sys, zlib`,
   it does not belong in this engine.
2. **No network, no execution.** The engine never decodes pixel data,
   never resolves anything, never executes anything, and contains no
   network code. CI enforces the source scan - keep it that way.
3. **Fail closed.** Unknown container, unreadable surface, budget
   overrun: REFUSE. A silent pass is a bug; a loud refusal is a feature.
4. **Determinism.** No timestamps, no randomness, no hash-order
   iteration in outputs. Reports must byte-replay (CI checks).
5. **Consent for writes.** The input is never modified. Strip writes
   only a new output path with `--yes`. Aliasing paths are refused.

## Workflow

- Add or change behavior -> tests first or with the change (the suite
  lives in `tests/`, discovered by `python3 -m unittest discover`).
- Add a fixture to `examples/build_fixtures.py` if the behavior is
  worth demonstrating; regenerate with
  `bash examples/make-examples.sh` and commit the artifacts.
- Every finding needs a code in the SP-001..SP-030 table
  (`references/finding-codes.md` and the `CODES` constant must agree).
- Update `CHANGELOG.md` under "Unreleased" or a new version heading.

## Reporting bugs

Open an issue with: the exit code, the report (md or json), and the
container type. **Do not attach images containing real private data** -
describe or minimize them first.

## Security issues

See [SECURITY.md](SECURITY.md) - please do not open public issues for
vulnerabilities.
