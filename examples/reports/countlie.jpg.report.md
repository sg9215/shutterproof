# shutterproof report - countlie.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/countlie.jpg
- size: 135 bytes
- container: JPEG
- dimensions: 64x48
- verdict: **REFUSE** (risk 100/100)
- findings: 2 (1 CRIT, 1 HIGH)
- masking operations: 0

## Findings

### [CRIT] SP-023 malformed-ifd
- surface: JPEG APP1#1 EXIF > IFD0
- offset: 0x00000026
- evidence: entry count 32767 exceeds budget 512
- note: count lie

### [HIGH] SP-021 length-lie
- surface: JPEG APP1#1 EXIF
- offset: 0x0000001E
- evidence: APP1 marked Exif but payload is not TIFF: entry count 32767 exceeds budget

