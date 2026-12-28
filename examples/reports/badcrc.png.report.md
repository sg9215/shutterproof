# shutterproof report - badcrc.png

- tool: shutterproof 1.0.0
- input: examples/fixtures/badcrc.png
- size: 102 bytes
- container: PNG
- dimensions: 1x1
- verdict: **CAUTION** (risk 37/100)
- findings: 2 (1 HIGH, 1 MED)
- masking operations: 0

## Findings

### [HIGH] SP-026 crc-mismatch
- surface: PNG chunk tEXt
- offset: 0x00000021
- evidence: stored CRC DEADBEEF != computed D5044A94

### [MED] SP-028 text-surface
- surface: PNG tEXt (Comment)
- offset: 0x00000021
- evidence: holiday 2026

