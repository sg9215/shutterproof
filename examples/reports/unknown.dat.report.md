# shutterproof report - unknown.dat

- tool: shutterproof 1.0.0
- input: examples/fixtures/unknown.dat
- size: 13 bytes
- container: UNKNOWN
- verdict: **REFUSE** (risk 100/100)
- findings: 1 (1 CRIT)
- masking operations: 0

## Findings

### [CRIT] SP-025 unknown-container
- surface: container
- offset: 0x00000000
- evidence: magic bytes 4749463839610100 not in JPEG/PNG/TIFF/WebP

