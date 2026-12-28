<p align="center"><img src="assets/banner.png" alt="shutterproof" width="880"></p>

# shutterproof

**The darkroom where AI-agent images are checked before they ship.**

[![CI](https://github.com/sg9215/shutterproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/shutterproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-none-0e7a0e.svg)](#dependencies)
[![Finding codes](https://img.shields.io/badge/finding%20codes-30-9c5f2a.svg)](references/finding-codes.md)
[![Tests](https://img.shields.io/badge/tests-166-166-tests.svg)](tests/)

Every JPEG, PNG, TIFF and WebP file carries metadata that describes far
more than the picture: where it was taken (GPS coordinates, altitude,
speed and heading), what took it (make, model, **body serial number**),
who took it (artist, owner, contact, copyright), when, what edited it
(software, host machine, XMP editing fingerprints) - and sometimes a
thumbnail with a *second* EXIF block inside. When an AI agent shares,
uploads or archives an image, all of that leaks with it.

**shutterproof is the gate**: an evidence-cited metadata privacy audit
with a verdict before the file leaves the machine, and a consent-gated
strip that produces a metadata-free copy with a fidelity receipt proving
the pixel data is byte-identical.

```console
$ python3 shutterproof.py audit photo.jpg --quiet; echo "exit=$?"
exit=1                      # CAUTION - review the findings
$ python3 shutterproof.py audit photo.jpg | head -12
# shutterproof report - photo.jpg
- container: JPEG
- verdict: **CAUTION** (risk 99/100)
- findings: 20 (3 HIGH, 9 MED, 3 LOW, 5 INFO)
### [HIGH] SP-001 gps-coordinates
- surface: JPEG APP1#1 EXIF > IFD0 > GPS IFD > GPS latitude+longitude
- evidence: GPS fix at lat 40.75, lon -73.99 (precision reduced in reports)
$ python3 shutterproof.py strip photo.jpg -o photo.clean.jpg --yes
- verdict before: CAUTION (risk 99/100, 20 findings)
- verdict after re-audit: CLEAR (risk 0/100, 0 findings)
- image data: scan bytes byte-identical
- original file untouched: yes
```

## Problem and motivation

Photo metadata leakage is a long-standing, well-documented privacy
problem: uploaded images served with their EXIF intact expose GPS
coordinates and device identifiers (see GitHub advisory
[GHSA-c5w9-886p-9j2x](https://github.com/Cap-go/capgo.app/security/advisories/GHSA-c5w9-886p-9j2x),
"[EXIF Metadata Exposure - Geolocation Not Stripped From Uploaded
Images](https://docs.brightsec.com/docs/exif-metadata-leakage)"),
Consumer Reports' [What Exif data reveals about
you](https://www.consumerreports.org/electronics-computers/privacy/what-can-you-tell-from-photo-exif-data-a2386546443)
and Proton's [EXIF data in shared
photos](https://proton.me/blog/exif-data)). Agents increasingly touch
images (vision workflows, uploads, archives, support attachments) and
have no deterministic, offline way to answer *"what does this file leak
before I share it?"*

The incumbent is **exiftool** - an excellent power tool aimed at
humans. shutterproof is agent-native and evidence-first: verdicts with
stable exit codes, cited byte offsets for every finding, injection-shaped
metadata treated as inert data, credential masking in every evidence
surface, fail-closed budgets, deterministic reports, and a strip with a
fidelity receipt. It is also the first image-space skill in this
portfolio: redactfoil covers *text transcripts*, quartermaster covers
*archive extraction*, pdfcordon covers *PDF structure* - none of them
read image containers.

## What makes it different

- **Evidence, not vibes**: every finding cites its surface path
  (`JPEG APP1#1 EXIF > IFD0 > GPS IFD > tag 0x0002 GPSLatitude`) and a
  byte offset; GPS values are shown precision-reduced so the report
  itself does not become the leak.
- **The thumbnail trap**: a second EXIF block (IFD1) can carry its *own*
  GPS IFD - shutterproof walks it and tells you both coordinates
  (see the `thumbnail.jpg` fixture: 40.75/-73.99 in IFD0 **and**
  51.52/0.12 in the thumbnail).
- **Four containers, byte-level, zero deps**: hand-rolled JPEG segment
  walker, PNG chunk walker with CRC verification (zTXt/iTXt inflation
  bounded), TIFF/EXIF IFD parser (both endiannesses, sub-IFD pointers,
  IFD chains), WebP RIFF chunk walker.
- **Untrusted-data discipline**: injection-shaped metadata text
  (SP-016) is quoted inertly - the verdict is a pure function of finding
  codes, so payload wording can never change an outcome; credential
  shapes are masked before windowing (SP-017); bidi trojans are rendered
  visibly (SP-018).
- **Consent-gated strip with a receipt**: `--yes` required (exit 4
  without it); output must be a new path; aliasing the input by path,
  symlink or hardlink is refused; the receipt proves the pixel scan /
  IDAT / bitstream bytes are byte-identical (sha256 before/after), and
  reports the re-audit verdict of the stripped copy.
- **WebP done right**: dropping `EXIF`/`XMP `/`ICCP` chunks also clears
  the VP8X flag bits and recomputes the RIFF size - a naive rewrite
  leaves a container that lies about itself.
- **Fail-closed everywhere**: unknown container (GIF/HEIC/AVIF...) is
  REFUSE (SP-025), never a false CLEAR; every budget overrun is REFUSE.

## Architecture

One engine, `shutterproof.py`, pure standard library, ~1.5k lines:

```
CLI (audit / strip / codes / version)
  -> container sniff (magic bytes)
  -> JPEG | PNG | TIFF | WebP auditor
       JPEG:  segment walk (APP0/APP1/APP2/APP12/APP13/COM, SOF dims, SOS scan)
              APP1-Exif -> TIFF parser; APP1-XMP -> XMP scanner
       PNG:   chunk walk (CRC check), tEXt/zTXt/iTXt values (bounded inflate),
              eXIf -> TIFF parser, iTXt XML:com.adobe.xmp -> XMP scanner
       TIFF:  IFD0 + chain + Exif/GPS/Interop sub-IFDs, both endiannesses
       WebP:  RIFF chunks: EXIF -> TIFF parser, 'XMP ' -> XMP scanner
  -> findings (30 codes SP-001..SP-030, severities INFO..CRIT)
  -> verdict CLEAR / CAUTION / REFUSE + risk 0-100
  -> deterministic md + json reports
  strip:  per-container rewrite keeping only structural/color chunks,
          pixel bytes copied verbatim, receipt + re-audit of the output
```

Shared primitives: the TIFF/EXIF IFD parser (entry decode for all value
types, inline vs offset storage, count/offset lies detected), the XMP
scanner (identity-field enumeration + every text node through hygiene
checks), the masking / injection-shape / bidi renderer, and the
fail-closed budget object. No pixel data is ever decoded - the engine
reads only headers, metadata segments and structural chunks, which
makes decompression bombs impossible by construction (zlib is used only
for bounded metadata inflation, never for image data).

## Installation

No dependencies, no network, no build:

```console
$ git clone https://github.com/sg9215/shutterproof
$ python3 shutterproof.py version
shutterproof 1.0.0
```

Python >= 3.10, standard library only.

## Usage examples

Audit (read-only, deterministic reports):

```console
$ python3 shutterproof.py audit photo.jpg --report-md r.md --report-json r.json
```

Strip into a new file with consent and receipts:

```console
$ python3 shutterproof.py strip photo.jpg -o photo.clean.jpg --yes \
      --receipt-md receipt.md --receipt-json receipt.json
```

Taxonomy:

```console
$ python3 shutterproof.py codes
SP-001 gps-coordinates        HIGH   GPS latitude/longitude present ...
...30 codes...
```

The `examples/` directory contains a 14-fixture corpus with committed
reports and three strip receipts - regenerate everything byte-identically
with `bash examples/make-examples.sh`.

## Configuration

None. Budgets are fixed constants (see `references/engine-design.md`)
and can only be tightened in code, never relaxed by CLI flags - a
privacy gate must not be configurable into silence.

## Security model

**Threats considered** (full model in `references/threat-model.md`):
prompt injection through metadata text; credential leakage into reports;
bidi/zero-width obfuscation in values; metadata bombs (entry-count
lies, huge tag values, zlib inflation in text chunks); truncated or
spoofed surfaces claiming to be EXIF/XMP; duplicate conflicting
surfaces; unknown containers smuggled past the gate.

**Guarantees**:
- read-only audit (input hash proven unchanged; report paths aliasing
  the input are refused)
- strip is consent-gated (`--yes`), writes only the new output path,
  refuses aliasing (symlink/hardlink), original untouched
- verdicts are a pure function of finding codes - payload text cannot
  change an outcome (tested)
- credentials masked in every evidence surface (tested: raw token never
  appears in md/json reports)
- GPS precision reduced in reports
- no network code, no eval/exec/subprocess, no pixel decoding (CI
  asserts the source imports none)
- budgets fail closed with SP-024/REFUSE; unknown container fails closed
  with SP-025/REFUSE
- deterministic outputs (CI byte-replays committed reports and receipts)

## Testing instructions

```console
$ cd tests && python3 -m unittest discover -v
$ bash examples/make-examples.sh && git diff --exit-code examples/
```

166 tests: unit (IFD value decoding, masking, verdicts), adversarial
(count lies, truncation, bombs, spoofed surfaces, duplicate EXIF),
security (read-only, no-network source scan, injection inertness,
masking proofs, budget fail-closed), CLI exit-code contract, and
regression pins (all 14 verdicts + committed report bytes).

CI (`.github/workflows/ci.yml`) runs the matrix on Python 3.10-3.13,
byte-replays the example corpus, re-pins every fixture verdict, asserts
the 30-code taxonomy, proves determinism, read-only inputs, masking and
the no-network source scan.

## Known limitations

- **TIFF strip is not supported**: TIFF files are fully audited, but the
  strip command refuses them with an explicit message (TIFF metadata
  lives in the same IFD structure as the pixel-strip offsets; a safe
  rewriter is future work).
- **HEIC/AVIF/GIF and other containers are REFUSED**, not audited
  (SP-025): refusing beats a false CLEAR.
- **No pixel decoding**: steganography, watermark detection and image
  content analysis are out of scope by design.
- **XMP scanning is field-oriented**: well-known identity/geo elements
  are enumerated plus every text node hygiene-checked; arbitrary custom
  schema fields are surfaced as part of the packet (SP-029) rather than
  individually interpreted.
- **JPEG scan region** is copied verbatim; trailing garbage after EOI
  (if any) is preserved in the stripped copy for byte-fidelity.
- Fixtures are minimal *structurally valid* containers built at the byte
  level (the engine never renders pixels, so fixtures do not need to be
  decodable photographs).

## Dependencies

None. Python >= 3.10 standard library only (`argparse, hashlib, json,
os, re, struct, sys, zlib`).

## License

MIT - see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
[SECURITY.md](SECURITY.md). Finding taxonomy:
[references/finding-codes.md](references/finding-codes.md); engine
internals: [references/engine-design.md](references/engine-design.md);
per-format notes: [references/container-notes.md](references/container-notes.md).
