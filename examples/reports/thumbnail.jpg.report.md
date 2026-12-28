# shutterproof report - thumbnail.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/thumbnail.jpg
- size: 720 bytes
- container: JPEG
- dimensions: 64x48
- verdict: **CAUTION** (risk 99/100)
- findings: 16 (2 HIGH, 7 MED, 4 LOW, 3 INFO)
- masking operations: 0

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#1 EXIF > IFD1 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 51.52, lon 0.12 (precision reduced in reports)

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x000000C4
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x000000D0
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x000000DC
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x00000100
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x000000E8
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x000000F4
- evidence: GPSTrack = [180.0]

### [MED] SP-013 thumbnail-metadata
- surface: JPEG APP1#1 EXIF > IFD1
- offset: 0x0000011C
- evidence: second IFD present (EXIF thumbnail surface: 6 entries)
- note: IFD1

### [LOW] SP-002 gps-altitude
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x000000AC
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x000000B8
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x0000010C
- evidence: GPSDateStamp 2026:03:15

### [LOW] SP-014 thumbnail-data
- surface: JPEG APP1#1 EXIF > IFD1 > JPEGInterchangeFormatLength
- offset: 0x0000014E
- evidence: thumbnail payload ~16 bytes

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x010F Make
- offset: 0x00000028
- evidence: Acme

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x0110 Model
- offset: 0x00000034
- evidence: Alpha 900

### [INFO] SP-012 capture-timestamps
- surface: JPEG APP1#1 EXIF > IFD0 > Exif IFD > tag 0x9003 DateTimeOriginal
- offset: 0x0000005E
- evidence: 2026:03:15 10:30:00

