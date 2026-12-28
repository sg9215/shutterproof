# Changelog

All notable changes to shutterproof are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to semantic versioning.

## [1.0.0] - 2026-12-29

### Added

- First release: evidence-cited metadata privacy audits for JPEG, PNG,
  TIFF and WebP with verdicts CLEAR / CAUTION / REFUSE and a 0-100 risk
  score.
- 30-code finding taxonomy (SP-001..SP-030) covering location, identity,
  temporal, embedded-media, content-safety and structure families.
- TIFF/EXIF IFD parser: both endiannesses, sub-IFD pointers (Exif/GPS/
  Interop), IFD chains, the IFD1 thumbnail surface with its own GPS IFD,
  entry-count and offset-lie detection.
- XMP scanner: identity-field enumeration plus text-node hygiene
  (injection-shaped text quoted inert, credentials masked, bidi
  rendered visibly).
- PNG chunk walker with CRC verification; bounded zTXt/iTXt inflation.
- WebP RIFF walker and a strip that clears VP8X flag bits and
  recomputes the RIFF size.
- Consent-gated strip (`--yes`) into a NEW file for JPEG/PNG/WebP with
  fidelity receipts (pixel bytes byte-identical, sha256 proofs,
  re-audit verdict of the output); TIFF strip refused explicitly.
- Deterministic Markdown and JSON reports; stable exit codes
  0/1/2/3/4.
- Fail-closed budgets (input size, segment/chunk/entry counts, IFD
  chain and sub-IFD depth, value sizes, text windows, inflation).
- 14-fixture corpus with committed reports and three strip receipts;
  `make-examples.sh` regenerates everything byte-identically.
- 166 tests; GitHub Actions CI matrix 3.10-3.13 with byte-replay,
  determinism, verdict pins, read-only, masking, injection-inertness,
  no-network and budget-fail-closed proofs.
