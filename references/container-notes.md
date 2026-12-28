# Container notes

Byte-level specifics of the four supported containers, kept here so the
engine code stays comment-light.

## JPEG

- `FFD8` (SOI) then marker segments: `FF marker len_hi len_lo payload`,
  where len includes the two length bytes. APP1 = `0xE1`, APP2 = `0xE2`,
  APP12 = `0xEC` (Ducky), APP13 = `0xED` (Photoshop/IPTC IRB), COM =
  `0xFE`.
- APP1 payloads are classified by signature: `Exif\0\0` (6 bytes) ->
  TIFF; `http://ns.adobe.com/xap/1.0/` (28 bytes + NUL) -> XMP.
- APP0 = `0xE0`: `JFIF\0` is the structural baseline (kept on strip);
  `JFXX\0` + extension byte 0x10/0x11/0x13 is an embedded thumbnail
  (dropped on strip).
- SOF0..15 (except DHT 0xC4 / JPG 0xC8 / DAC 0xCC) carry dimensions
  (payload[1:5] = height, width, big-endian).
- SOS = `0xDA`: everything after is entropy-coded scan until EOI
  (`FFD9`). The audit stops at SOS and records the scan range; the scan
  is never parsed. Standalone markers (RST0-7, TEM) have no length.
- A segment whose length field exceeds the file is SP-020 (CRIT when it
  is the metadata surface - uncompletable); length < 2 is SP-021.

## TIFF / EXIF payload

- Header: `II`/`MM`, 42, u32 offset of IFD0. All offsets are relative to
  the header start. Both endiannesses supported everywhere.
- IFD: u16 entry count, 12 bytes per entry (tag u16, type u16, count
  u32, value-or-offset 4 bytes), then u32 next-IFD offset.
- Value types and sizes: 1 BYTE, 2 ASCII, 3 SHORT, 4 LONG, 5 RATIONAL
  (8), 6 SBYTE, 7 UNDEFINED, 8 SSHORT, 9 SLONG, 10 SRATIONAL, 11
  FLOAT, 12 DOUBLE, 13 IFD. Values <= 4 bytes are inline.
- Sub-IFD pointers live as LONG entries: 0x8769 (Exif IFD), 0x8825
  (GPS IFD), 0xA005 (Interop IFD). The IFD chain (next-IFD) yields
  IFD1 - the EXIF thumbnail surface, which may itself carry a GPS IFD.
- UserComment (0x9286, UNDEFINED): 8-byte charset prefix
  (`ASCII\0\0\0`, `UNICODE\0`). XP* fields (0x9C9B..0x9C9F) are UCS-2LE
  BYTE arrays. MakerNote (0x927C) is an opaque vendor blob.
- GPS: latitude/longitude as 3 RATIONALs (deg, min, sec) with a N/S /
  E/W ASCII ref; altitude, timestamp, satellites/status/datum are
  separate tags. Coordinate rendering is reduced to 2 decimals in every
  report.

## PNG

- Signature `89 50 4E 47 0D 0A 1A 0A`, then chunks:
  `len(4) type(4) data crc(4)`, crc = CRC-32 of type+data.
- Textual: tEXt (`keyword\0text`), zTXt (`keyword\0 method zlib`),
  iTXt (`keyword\0 flag method lang\0 translated\0 text`; flag 1 =
  zlib-compressed text). iTXt keyword `XML:com.adobe.xmp` carries an
  XMP packet.
- eXIf chunk: a TIFF blob (possibly with an `Exif\0\0` prefix to
  tolerate writer quirks). tIME: 7-byte last-modification timestamp.
  iCCP: compressed color profile.
- Strip keeps: IHDR, PLTE, tRNS, IDAT, IEND, sBIT, sRGB, gAMA, cHRM,
  bKGD, hIST, sPLT, oFFs, pHYs, acTL, fcTL, fdAT. Everything else
  (textual, tIME, eXIf, iCCP, unknown/private chunks) is dropped.

## WebP

- `RIFF` + u32le size + `WEBP`, then 4-byte-code + u32le size chunks,
  odd chunks followed by one pad byte.
- `EXIF` chunk: TIFF payload (with or without `Exif\0\0` prefix).
  `XMP ` (note the trailing space in the code): XMP packet. `ICCP`:
  compressed profile. `VP8X`: 10-byte extended header whose flags byte
  (byte 3 of the chunk payload) carries ICC (0x40), ALPHA (0x20), EXIF
  (0x10), XMP (0x08), ANIMATION (0x04).
- Strip drops EXIF/XMP /ICCP, clears those VP8X flag bits, recomputes
  the RIFF size field, preserves odd-chunk padding. Bitstream chunks
  (VP8 / VP8L / ALPH / ANIM / ANMF) are hashed into the fidelity proof
  and copied verbatim.

## Container sniffing

JPEG by `FFD8`; PNG by signature; TIFF by `II`/`MM` + 42 with the
correct endianness; WebP by RIFF+WEBP at the right offsets. Anything
else - including GIF, HEIC and AVIF - is SP-025 CRIT REFUSE. The tool
never claims CLEAR for bytes it did not understand.
