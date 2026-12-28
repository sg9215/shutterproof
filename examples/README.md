# Examples

A deterministic, hand-crafted corpus that exercises every finding
family. Regenerate everything byte-identically:

```console
$ bash examples/make-examples.sh
```

(`build_fixtures.py` rebuilds the fixtures, the engine then writes every
committed report and the three strip receipts; CI byte-replays all of
it. The fixtures are *structurally valid* containers built at the byte
level - the engine never decodes pixels, so they do not need to be
decodable photographs.)

## Fixture corpus and pinned verdicts

| fixture | verdict | exit | what it demonstrates |
|---------|---------|------|----------------------|
| `clean.jpg` | CLEAR | 0 | structure-only JPEG (JFIF + SOF + SOS), zero metadata |
| `gps.jpg` | CAUTION | 1 | the full leak: GPS (lat/lon/alt/datestamp/speed/track), make/model, **BodySerialNumber**, Artist, Copyright, timestamps, UserComment |
| `xmp.jpg` | CAUTION | 1 | identity + geotag through the XMP side, an injection-shaped `photoshop:Instructions`, a credential-shaped `photoshop:Credit` (masked), CreatorTool |
| `inject.jpg` | CAUTION | 1 | JPEG COM comments: an injection payload quoted inertly + mojibake |
| `thumbnail.jpg` | CAUTION | 1 | the thumbnail trap: IFD1 with its **own GPS IFD** (NYC in IFD0, London inside the thumbnail) |
| `dup.jpg` | CAUTION | 1 | two APP1-EXIF segments with conflicting GPS (SP-022) |
| `truncated.jpg` | REFUSE | 2 | APP1 length claims bytes the file does not have |
| `countlie.jpg` | REFUSE | 2 | IFD0 entry-count lie (0x7FFF) |
| `clean.png` | CLEAR | 0 | one pixel, no metadata |
| `meta.png` | CAUTION | 1 | tEXt Author/Software, zTXt Disclaimer, tIME, eXIf with GPS, iTXt XMP |
| `badcrc.png` | CAUTION | 1 | tEXt chunk whose CRC lies (tamper evidence) |
| `gps.tif` | CAUTION | 1 | a TIFF file directly carrying GPS and owner |
| `geotag.webp` | CAUTION | 1 | RIFF with EXIF + XMP chunks and VP8X flags set |
| `unknown.dat` | REFUSE | 2 | GIF89a magic: unsupported container is never a false CLEAR |

## Strip receipts

`gps.jpg`, `meta.png` and `geotag.webp` also ship a stripped copy and a
receipt proving: pixel bytes byte-identical (sha256 before/after),
original untouched, and the re-audit verdict of the stripped copy
(CLEAR). The WebP strip additionally clears the VP8X EXIF/XMP/ICC flag
bits and recomputes the RIFF size field.

## Reports

`reports/<fixture>.report.md` and `.json` are committed artifacts of
real runs (the markdown you see in the repo is exactly what the engine
prints). `reports/<fixture>.strip.receipt.md/json` are the strip
receipts.
