# Finding codes (SP-001 .. SP-030)

Every finding carries a code, a severity, a surface path and (usually) a
byte offset into the original file. Severity maps to verdicts:

- any **CRIT** finding -> `REFUSE`
- any HIGH / MED / LOW finding -> `CAUTION`
- INFO-only (or nothing) -> `CLEAR`

| code | title | severity | meaning |
|------|-------|----------|---------|
| SP-001 | gps-coordinates | HIGH | GPS latitude+longitude present (EXIF GPS IFD or IFD1 thumbnail GPS). Report cites the fix at 2-decimal precision. |
| SP-002 | gps-altitude | LOW | GPS altitude present. |
| SP-003 | gps-timestamp | LOW | GPSDateStamp / GPSTimeStamp of the fix. |
| SP-004 | gps-extended | MED | Extended GPS fields: satellites, status, measure mode, DOP, datum, destination, area information. |
| SP-005 | gps-movement | MED | Movement evidence: GPSSpeed, GPSTrack, GPSImgDirection (and refs). |
| SP-006 | xmp-geotag | HIGH | Geotag carried in XMP instead of EXIF: `exif:GPSLatitude/Longitude`, photoshop:City/Country, IPTC location. |
| SP-007 | camera-identity | INFO | Make and model. |
| SP-008 | body-serial | HIGH | BodySerialNumber / LensSerialNumber - a hardware fingerprint. |
| SP-009 | owner-contact | HIGH | Artist, CameraOwnerName, XPAuthor, dc:creator, PNG tEXt Author. |
| SP-010 | copyright-credit | MED | Copyright, IPTC credit/source, dc:rights. |
| SP-011 | software-host | MED | Software, HostComputer, XMP CreatorTool, xmpMM DocumentID/InstanceID (edit fingerprints). |
| SP-012 | capture-timestamps | INFO | DateTimeOriginal/Digitized/DateTime, PNG tIME, XMP dates. |
| SP-013 | thumbnail-metadata | MED | Second metadata surface: EXIF thumbnail IFD (IFD1) or JFXX preview - can carry its own GPS IFD. |
| SP-014 | thumbnail-data | LOW | Embedded thumbnail/preview pixel payload (JPEGInterchangeFormatLength, JFXX extension). |
| SP-015 | makernote | MED | MakerNote opaque vendor blob - unreadable but present. |
| SP-016 | injection-shaped | HIGH | Instruction-shaped metadata text; quoted as inert data, never followed. Verdict impact is exactly one HIGH finding. |
| SP-017 | credential-shaped | HIGH | Credential-shaped value masked before windowing (`«masked:github-token»` etc.); counted as a masking operation. |
| SP-018 | bidi-control | MED | Bidi override / isolate / control characters rendered visibly (`<U+202E>`). |
| SP-019 | encoding-garbage | LOW | Undecodable text value (mojibake fallback used). |
| SP-020 | truncated-metadata | HIGH/CRIT | A metadata surface claims more bytes than the file holds. CRIT (REFUSE) when the primary EXIF surface is uncompletable. |
| SP-021 | length-lie | HIGH | Container length field inconsistent with actual bytes (non-TIFF payload marked Exif, RIFF size lie, garbage marker). |
| SP-022 | duplicate-surface | MED | Duplicate metadata surfaces (two APP1-EXIF segments, two eXIf chunks) - conflicting values possible. |
| SP-023 | malformed-ifd | MED/CRIT | Bad entry (unknown type, out-of-range offset, entry-count lie). CRIT when IFD0 cannot be parsed -> REFUSE. |
| SP-024 | budget-exceeded | CRIT | A fail-closed budget was exceeded; audit stops, verdict REFUSE. |
| SP-025 | unknown-container | CRIT | Magic bytes are not JPEG/PNG/TIFF/WebP (GIF, HEIC, AVIF, junk). Never a false CLEAR. |
| SP-026 | crc-mismatch | HIGH | PNG chunk CRC does not match its bytes (tamper/corruption evidence). |
| SP-027 | ifd-depth | CRIT | IFD chain or sub-IFD nesting deeper than the audit budget (fail closed). |
| SP-028 | text-surface | MED | Textual metadata surface present: PNG tEXt/zTXt/iTXt, JPEG COM, APP13 Photoshop/IPTC, APP12 Ducky, ImageDescription, UserComment, XP* fields. |
| SP-029 | xmp-packet | MED | XMP packet present (identity fields are enumerated by SP-006/009/010/011/012/016/017 separately). |
| SP-030 | icc-profile | INFO | ICC color profile embedded (APP2 ICC / iCCP / ICCP chunk) - an editing-pipeline fingerprint. |

## Notes

- Findings collapse per (code, surface) pair; evidence lines accumulate.
- Reports list findings sorted by severity, then code, then surface.
- `python3 shutterproof.py codes` prints this table from the engine
  itself (the CI asserts it lists exactly 30 codes).
