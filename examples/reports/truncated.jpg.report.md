# shutterproof report - truncated.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/truncated.jpg
- size: 26 bytes
- container: JPEG
- verdict: **REFUSE** (risk 100/100)
- findings: 2 (1 CRIT, 1 HIGH)
- masking operations: 0

## Findings

### [CRIT] SP-020 truncated-metadata
- surface: JPEG APP/COM segment #0
- offset: 0x00000002
- evidence: segment needs 4100 bytes, file has 26 (metadata surface uncompletable)

### [HIGH] SP-020 truncated-metadata
- surface: JPEG container
- offset: 0x00000002
- evidence: no SOS marker: image data region missing/truncated

