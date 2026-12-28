# shutterproof report - gps.tif

- tool: shutterproof 1.0.0
- input: examples/fixtures/gps.tif
- size: 424 bytes
- container: TIFF
- verdict: **CAUTION** (risk 99/100)
- findings: 12 (2 HIGH, 7 MED, 3 LOW)
- masking operations: 0

## Findings

### [HIGH] SP-001 gps-coordinates
- surface: TIFF IFD0 > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)

### [HIGH] SP-009 owner-contact
- surface: TIFF IFD0 > IFD0 > tag 0x013B Artist
- offset: 0x00000046
- evidence: J. Photographer

### [MED] SP-004 gps-extended
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x0008 GPSSatellites
- offset: 0x000000B8
- evidence: GPSSatellites = 12

### [MED] SP-004 gps-extended
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x0009 GPSStatus
- offset: 0x000000C4
- evidence: GPSStatus = A

### [MED] SP-004 gps-extended
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x000C GPSSpeedRef
- offset: 0x000000D0
- evidence: GPSSpeedRef = K

### [MED] SP-004 gps-extended
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x0012 GPSMapDatum
- offset: 0x000000F4
- evidence: GPSMapDatum = WGS-84

### [MED] SP-005 gps-movement
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x000D GPSSpeed
- offset: 0x000000DC
- evidence: GPSSpeed = [45.0]

### [MED] SP-005 gps-movement
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x000F GPSTrack
- offset: 0x000000E8
- evidence: GPSTrack = [180.0]

### [MED] SP-011 software-host
- surface: TIFF IFD0 > IFD0 > tag 0x0131 Software
- offset: 0x0000003A
- evidence: shutterproof-demo 

### [LOW] SP-002 gps-altitude
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x0006 GPSAltitude
- offset: 0x000000A0
- evidence: altitude 25.5 m

### [LOW] SP-003 gps-timestamp
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x0007 GPSTimeStamp
- offset: 0x000000AC
- evidence: GPSTimeStamp rationals: [14.0, 30.0, 0.0]

### [LOW] SP-003 gps-timestamp
- surface: TIFF IFD0 > IFD0 > GPS IFD > tag 0x001D GPSDateStamp
- offset: 0x00000100
- evidence: GPSDateStamp 2026:03:15

