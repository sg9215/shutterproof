# shutterproof report - gps.jpg

- tool: shutterproof 1.0.0
- input: examples/fixtures/gps.jpg
- size: 804 bytes
- container: JPEG
- dimensions: 64x48
- verdict: **CAUTION** (risk 99/100)
- findings: 20 (3 HIGH, 9 MED, 3 LOW, 5 INFO)
- masking operations: 0

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-008 body-serial
- surface: JPEG APP1#1 EXIF > IFD0 > Exif IFD > tag 0xA431 BodySerialNumber
- offset: 0x000000D6
- evidence: serial DF123456789

### [HIGH] SP-009 owner-contact
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x013B Artist
- offset: 0x0000007C
- evidence: J. Photographer

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x0000013C
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x00000148
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x00000154
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x00000178
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x00000160
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x0000016C
- evidence: GPSTrack = [180.0]

### [MED] SP-010 copyright-credit
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x8298 Copyright
- offset: 0x00000088
- evidence: (c) 2026 J. Photographer

### [MED] SP-011 software-host
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x0131 Software
- offset: 0x00000064
- evidence: shutterproof-demo 

### [MED] SP-028 text-surface
- surface: JPEG APP1#1 EXIF > IFD0 > Exif IFD > tag 0x9286 UserComment
- offset: 0x000000CA
- evidence: 23 chars of user comment

### [LOW] SP-002 gps-altitude
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x00000124
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x00000130
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x00000184
- evidence: GPSDateStamp 2026:03:15

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x010F Make
- offset: 0x00000028
- evidence: AcmeCam Industrie

### [INFO] SP-007 camera-identity
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x0110 Model
- offset: 0x00000034
- evidence: Alpha 900

### [INFO] SP-012 capture-timestamps
- surface: JPEG APP1#1 EXIF > IFD0 > Exif IFD > tag 0x9003 DateTimeOriginal
- offset: 0x000000B2
- evidence: 2026:03:15 10:30:00

### [INFO] SP-012 capture-timestamps
- surface: JPEG APP1#1 EXIF > IFD0 > Exif IFD > tag 0x9004 DateTimeDigitized
- offset: 0x000000BE
- evidence: 2026:03:15 10:30:44

### [INFO] SP-012 capture-timestamps
- surface: JPEG APP1#1 EXIF > IFD0 > tag 0x0132 DateTime
- offset: 0x00000070
- evidence: 2026:03:15 10:31:02

