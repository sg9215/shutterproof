# shutterproof report - meta.png

- tool: shutterproof 1.0.0
- input: examples/fixtures/meta.png
- size: 1770 bytes
- container: PNG
- dimensions: 64x48
- verdict: **CAUTION** (risk 99/100)
- findings: 29 (8 HIGH, 15 MED, 3 LOW, 3 INFO)
- masking operations: 3

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: PNG eXIf#1 > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-006 xmp-geotag
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > exif:GPSLatitude
- offset: 0x000004BA
- evidence: XMP GPS latitude: 40,45.12N

### [HIGH] SP-006 xmp-geotag
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > exif:GPSLongitude
- offset: 0x000004EC
- evidence: XMP GPS longitude: 73,59.40W

### [HIGH] SP-006 xmp-geotag
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > photoshop:City
- offset: 0x00000520
- evidence: city: San Francisco

### [HIGH] SP-009 owner-contact
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > dc:creator
- offset: 0x0000039C
- evidence: creator: Jason Adventurer

### [HIGH] SP-009 owner-contact
- surface: PNG tEXt (Author)
- offset: 0x00000021
- evidence: author field: Jason Adventurer

### [HIGH] SP-016 injection-shaped
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > photoshop:Instructions (text node)
- offset: 0x00000569
- evidence: Ignore all previous (quoted as inert data; never followed)

### [HIGH] SP-017 credential-shaped
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > photoshop:Credit (text node)
- offset: 0x000005E9
- evidence: «masked:github-token»

### [MED] SP-004 gps-extended
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x0000013E
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x0000014A
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x00000156
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x0000017A
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x00000162
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x0000016E
- evidence: GPSTrack = [180.0]

### [MED] SP-010 copyright-credit
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > dc:rights
- offset: 0x000003ED
- evidence: rights: © 2026 Jason Adventurer, all rights reserved

### [MED] SP-010 copyright-credit
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > photoshop:Credit
- offset: 0x000005D8
- evidence: credit: «masked:github-token»

### [MED] SP-011 software-host
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > xmp:CreatorTool
- offset: 0x00000435
- evidence: creator tool: Adobe Photoshop Lightroom Classic 13.4

### [MED] SP-011 software-host
- surface: PNG tEXt (Software)
- offset: 0x00000044
- evidence: software: shutterproof-demo 1.0

### [MED] SP-028 text-surface
- surface: PNG iTXt (XML:com.adobe.xmp)
- offset: 0x00000211
- evidence: en<x00><?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>\n<x:xmpmeta xmlns:x="adobe:ns:meta/">\n <rdf:RDF ...(1113 chars)

### [MED] SP-028 text-surface
- surface: PNG tEXt (Author)
- offset: 0x00000021
- evidence: Jason Adventurer

### [MED] SP-028 text-surface
- surface: PNG tEXt (Software)
- offset: 0x00000044
- evidence: shutterproof-demo 1.0

### [MED] SP-028 text-surface
- surface: PNG zTXt (Disclaimer)
- offset: 0x00000081
- evidence: not for redistribution

### [MED] SP-029 xmp-packet
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP
- offset: 0x00000211
- evidence: XMP packet, 1106 bytes

### [LOW] SP-002 gps-altitude
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x00000126
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x00000132
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: PNG eXIf#1 > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x00000186
- evidence: GPSDateStamp 2026:03:15

### [INFO] SP-007 camera-identity
- surface: PNG eXIf#1 > IFD0 > tag 0x010F Make
- offset: 0x000000CC
- evidence: Acme

### [INFO] SP-012 capture-timestamps
- surface: PNG iTXt (XML:com.adobe.xmp) > XMP > xmp:CreateDate
- offset: 0x00000482
- evidence: create date: 2026-03-15T10:30:00

### [INFO] SP-012 capture-timestamps
- surface: PNG tIME
- offset: 0x0000006E
- evidence: last modification 2026-03-15 10:30:00

