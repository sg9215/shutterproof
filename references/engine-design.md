# Engine design

Single module `shutterproof.py`, pure standard library, no network, no
pixel decoding. Roughly 1.5k lines organized as:

```
CODES / severities / Finding / AuditContext / Budget
text hygiene: mask_credentials, visible_controls, text_hygiene
TiffParser (shared EXIF/TIFF IFD engine)
XMP scanner (identity fields + text-node hygiene)
JPEG: audit_jpeg + jpeg_strip
PNG:  png_chunks, png_text_value, audit_png + png_strip
TIFF: audit_tiff (audit-only)
WebP: audit_webp + webp_strip
container sniff + audit_bytes (dispatch, budgets, verdict, risk)
renderers: md + json reports, strip receipts
CLI: audit / strip / codes / version
```

## Data flow (audit)

1. **Sniff** the container by magic bytes (JPEG `FFD8`, PNG signature,
   TIFF `II/MM` + 42 with correct endianness, RIFF...WEBP). Anything
   else -> SP-025 CRIT REFUSE. The sniff happens before any parsing, so
   a non-image can never be interpreted as one.
2. **Walk the container structure only**:
   - JPEG: marker/segment walk from SOI; stops at SOS (the entropy scan
     is recorded as a byte range, never parsed). APP1 payloads are
     classified by signature (`Exif\0\0` -> TIFF payload;
     `http://ns.adobe.com/xap/1.0/\0` -> XMP). APP2 ICC, APP12 Ducky,
     APP13 Photoshop/IPTC, APP0 JFIF/JFXX and COM are classified; SOF
     supplies dimensions.
   - PNG: chunk walk with CRC verification per chunk. tEXt/zTXt/iTXt
     values are decoded (zTXt/iTXt-compressed values inflated under the
     inflate budget; a failed inflate is cited, never fatal). eXIf
     payloads go to the TIFF parser; iTXt `XML:com.adobe.xmp` goes to
     the XMP scanner.
   - TIFF: the file body *is* the TIFF header + IFD chain.
   - WebP: RIFF chunk walk; `EXIF` chunks (with or without the
     `Exif\0\0` prefix) go to the TIFF parser, `XMP ` to the scanner,
     `ICCP` is cited.
3. **Parse TIFF/EXIF IFDs**: little/big endian, entry count (budgeted),
   all value types with inline/offset resolution, sub-IFD pointers
   (0x8769 Exif, 0x8825 GPS, 0xA005 Interop) walked with bounded
   nesting depth, and the IFD chain (IFD0 -> IFD1 thumbnail) walked with
   bounded length. Entry-count lies, out-of-range offsets, truncated
   IFDs produce SP-023/SP-020 and abort *that surface*, fail closed.
4. **Interpret privacy semantics** per tag: GPS assembly (degrees +
   minutes/60 + seconds/3600 with sign from refs; reported at 2-decimal
   precision), identity fields, timestamps, thumbnail surfaces,
   MakerNote as opaque blob.
5. **Hygiene every text value**: credential patterns masked *before* any
   windowing; injection-shaped phrases quoted inertly (SP-016); bidi and
   control characters rendered visibly; undecodable values noted
   (SP-019).
6. **Verdict**: CRIT -> REFUSE; HIGH/MED/LOW -> CAUTION; else CLEAR.
   Risk = weighted sum (INFO 2, LOW 5, MED 12, HIGH 25, CRIT 100) capped
   at 99 for non-REFUSE, 100 for REFUSE.

The verdict is computed from finding codes only. Text payloads can
create at most their own finding; they are never executed, branched on
or rendered raw.

## Strip design (consent-gated)

`strip` requires `--yes`; without it the plan prints and the tool exits
4. The output path must not exist (unless it aliases the input, which is
refused harder) and must never alias the input by path, symlink or
hardlink; report/receipt paths that alias the input are also refused.
Writes are atomic (`.tmp` + `os.replace`).

Per container, the rewrite keeps only structural and color-relevant
pieces and copies pixel bytes verbatim:

- **JPEG**: keep SOI, APP0-JFIF, SOF*, DHT/DQT/DRI, then copy the scan
  region (from SOS to EOF) byte-for-byte. Drop APP1 (EXIF/XMP), APP2,
  APP0-JFXX (embedded thumbnails), APP12, APP13, COM and unknown APPn.
- **PNG**: keep IHDR, PLTE, tRNS, IDAT, IEND, sBIT, sRGB, gAMA, cHRM,
  bKGD, hIST, sPLT, oFFs, pHYs and APNG animation chunks; drop tEXt,
  zTXt, iTXt, tIME, eXIf, iCCP and unknown chunks. Chunks are copied
  whole (CRCs intact).
- **WebP**: drop `EXIF`, `XMP ` and `ICCP` chunks, clear the VP8X flag
  bits for ICC (0x40), EXIF (0x10) and XMP (0x08), recompute the RIFF
  size field, preserve odd-chunk padding.
- **TIFF**: refused (documented limitation - the metadata shares the
  IFD structure with the strip offsets; a safe rewriter is future work).

A receipt records input/output sizes and sha256, the fidelity proof
(scan / IDAT / bitstream hashes before vs after - equal by
construction), the verdicts before and after, and a re-audit of the
new bytes runs inside the same receipt. If the input carried structural
defects in *kept* data (e.g. an IDAT CRC lie), the after-verdict
honestly remains CAUTION - the receipt never claims more than measured.

## Budgets (fail closed)

| limit | default | effect when exceeded |
|-------|---------|---------------------|
| input size | 64 MiB | SP-024 REFUSE |
| JPEG segments | 1024 | SP-024 REFUSE |
| PNG chunks | 8192 | SP-024 REFUSE |
| WebP chunks | 256 | SP-024 REFUSE |
| IFD entries (per IFD) | 512 | SP-023 CRIT -> REFUSE (count lie) |
| IFD chain length | 8 | SP-027 CRIT REFUSE |
| sub-IFD depth | 4 | SP-027 CRIT REFUSE |
| one tag value | 64 KiB | SP-024 REFUSE |
| text window | 1 MiB | SP-024 REFUSE |
| zlib inflate | 4 MiB | SP-024 REFUSE |
| findings | 2000 | SP-024 REFUSE |

Budgets are constants of the engine; there is no CLI flag to relax them.
They are overridable only in code (tests tighten them to prove the
fail-closed behavior).

## Determinism

No timestamps, no randomness, no hash-order iteration in outputs;
findings sort by (-severity, code, surface, offset); JSON is dumped with
`sort_keys`. Two audits of the same input produce identical report
bytes and exit codes; CI byte-replays the committed corpus.

## Exit codes

| code | meaning |
|------|---------|
| 0 | CLEAR |
| 1 | CAUTION |
| 2 | REFUSE (budget, unknown container, unreadable metadata surface) |
| 3 | input error (missing file, usage, aliasing path) |
| 4 | consent required (strip without --yes) |
