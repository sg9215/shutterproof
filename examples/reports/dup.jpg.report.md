# shutterproof report - dup.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/dup.jpg
- size: 590 bytes
- container: JPEG
- dimensions: 64x48
- verdict: **CAUTION** (risk 99/100)
- findings: 14 (2 HIGH, 7 MED, 3 LOW, 2 INFO)
- masking operations: 0

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#2 EXIF > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 51.52, lon 0.12 (precision reduced in reports)

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x0000009A
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x000000A6
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x000000B2
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x000000D6
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x000000BE
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x000000CA
- evidence: GPSTrack = [180.0]

### [MED] SP-022 duplicate-surface
- surface: JPEG APP1 EXIF
- offset: 0x00000014
- evidence: 2 APP1-EXIF segments (conflicting values possible)

### [LOW] SP-002 gps-altitude
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x00000082
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x0000008E
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x000000E2
- evidence: GPSDateStamp 2026:03:15

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x010F Make
- offset: 0x00000028
- evidence: Acme

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#2 EXIF > IFD0 > tag 0x010F Make
- offset: 0x0000017D
- evidence: Acme

