# shutterproof report - geotag.webp

- tool: shutterproof 1.0.0
- input: examples/fixtures/geotag.webp
- size: 1564 bytes
- container: WebP
- verdict: **CAUTION** (risk 99/100)
- findings: 24 (8 HIGH, 10 MED, 3 LOW, 3 INFO)
- masking operations: 2

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: WebP EXIF chunk > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-006 xmp-geotag
- surface: WebP XMP chunk > exif:GPSLatitude
- offset: 0x00000460
- evidence: XMP GPS latitude: 40,45.12N

### [HIGH] SP-006 xmp-geotag
- surface: WebP XMP chunk > exif:GPSLongitude
- offset: 0x00000492
- evidence: XMP GPS longitude: 73,59.40W

### [HIGH] SP-006 xmp-geotag
- surface: WebP XMP chunk > photoshop:City
- offset: 0x000004C6
- evidence: city: San Francisco

### [HIGH] SP-008 body-serial
- surface: WebP EXIF chunk > IFD0 > Exif IFD > tag 0xA431 BodySerialNumber
- offset: 0x00000066
- evidence: serial DF123456789

### [HIGH] SP-009 owner-contact
- surface: WebP XMP chunk > dc:creator
- offset: 0x00000342
- evidence: creator: Jason Adventurer

### [HIGH] SP-016 injection-shaped
- surface: WebP XMP chunk > photoshop:Instructions (text node)
- offset: 0x0000050F
- evidence: Ignore all previous (quoted as inert data; never followed)

### [HIGH] SP-017 credential-shaped
- surface: WebP XMP chunk > photoshop:Credit (text node)
- offset: 0x0000058F
- evidence: «masked:github-token»

### [MED] SP-004 gps-extended
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x000000CC
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x000000D8
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x000000E4
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x00000108
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x000000F0
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x000000FC
- evidence: GPSTrack = [180.0]

### [MED] SP-010 copyright-credit
- surface: WebP XMP chunk > dc:rights
- offset: 0x00000393
- evidence: rights: © 2026 Jason Adventurer, all rights reserved

### [MED] SP-010 copyright-credit
- surface: WebP XMP chunk > photoshop:Credit
- offset: 0x0000057E
- evidence: credit: «masked:github-token»

### [MED] SP-011 software-host
- surface: WebP XMP chunk > xmp:CreatorTool
- offset: 0x000003DB
- evidence: creator tool: Adobe Photoshop Lightroom Classic 13.4

### [MED] SP-029 xmp-packet
- surface: WebP XMP chunk
- offset: 0x000001BA
- evidence: XMP packet, 1103 bytes

### [LOW] SP-002 gps-altitude
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x000000B4
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x000000C0
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: WebP EXIF chunk > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x00000114
- evidence: GPSDateStamp 2026:03:15

### [INFO] SP-007 camera-identity
- surface: WebP EXIF chunk > IFD0 > tag 0x010F Make
- offset: 0x00000030
- evidence: Acme

### [INFO] SP-007 camera-identity
- surface: WebP EXIF chunk > IFD0 > tag 0x0110 Model
- offset: 0x0000003C
- evidence: Alpha 900

### [INFO] SP-012 capture-timestamps
- surface: WebP XMP chunk > xmp:CreateDate
- offset: 0x00000428
- evidence: create date: 2026-03-15T10:30:00

