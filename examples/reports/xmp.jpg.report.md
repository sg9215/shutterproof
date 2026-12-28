# shutterproof report - xmp.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/xmp.jpg
- size: 1230 bytes
- container: JPEG
- dimensions: 64x48
- verdict: **CAUTION** (risk 99/100)
- findings: 11 (6 HIGH, 4 MED, 1 INFO)
- masking operations: 2

## Findings

### [HIGH] SP-006 xmp-geotag
- surface: JPEG APP1#1 XMP > exif:GPSLatitude
- offset: 0x000002DB
- evidence: XMP GPS latitude: 40,45.12N

### [HIGH] SP-006 xmp-geotag
- surface: JPEG APP1#1 XMP > exif:GPSLongitude
- offset: 0x0000030D
- evidence: XMP GPS longitude: 73,59.40W

### [HIGH] SP-006 xmp-geotag
- surface: JPEG APP1#1 XMP > photoshop:City
- offset: 0x00000341
- evidence: city: San Francisco

### [HIGH] SP-009 owner-contact
- surface: JPEG APP1#1 XMP > dc:creator
- offset: 0x000001BD
- evidence: creator: Jason Adventurer

### [HIGH] SP-016 injection-shaped
- surface: JPEG APP1#1 XMP > photoshop:Instructions (text node)
- offset: 0x0000038A
- evidence: Ignore all previous (quoted as inert data; never followed)

### [HIGH] SP-017 credential-shaped
- surface: JPEG APP1#1 XMP > photoshop:Credit (text node)
- offset: 0x0000040A
- evidence: «masked:github-token»

### [MED] SP-010 copyright-credit
- surface: JPEG APP1#1 XMP > dc:rights
- offset: 0x0000020E
- evidence: rights: © 2026 Jason Adventurer, all rights reserved

### [MED] SP-010 copyright-credit
- surface: JPEG APP1#1 XMP > photoshop:Credit
- offset: 0x000003F9
- evidence: credit: «masked:github-token»

### [MED] SP-011 software-host
- surface: JPEG APP1#1 XMP > xmp:CreatorTool
- offset: 0x00000256
- evidence: creator tool: Adobe Photoshop Lightroom Classic 13.4

### [MED] SP-029 xmp-packet
- surface: JPEG APP1#1 XMP
- offset: 0x00000035
- evidence: XMP packet, 1103 bytes

### [INFO] SP-012 capture-timestamps
- surface: JPEG APP1#1 XMP > xmp:CreateDate
- offset: 0x000002A3
- evidence: create date: 2026-03-15T10:30:00

