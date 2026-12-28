# Threat model

## What shutterproof defends

The asset is **personal and organizational privacy contained in image
metadata**, plus **the integrity of the agent's judgment** while
reading hostile metadata. The attacker is any party who later obtains
the shared image (data aggregator, scrapers, a curious recipient), or an
adversary who crafts the image file itself.

## Attack surfaces considered

1. **Location deanonymization via EXIF/XMP GPS** - the classic leak
   (see GHSA-c5w9-886p-9j2x: geolocation not stripped from uploaded
   images; Consumer Reports and Proton document the same class). The
   engine enumerates every GPS-carrying surface, including the *second*
   EXIF block inside the IFD1 thumbnail and XMP-side geotags.
2. **Device fingerprinting via serials / software / edit history** -
   BodySerialNumber, MakerNote blobs, CreatorTool, DocumentID.
3. **Prompt injection through metadata text** - a COM comment, XMP
   field or PNG text chunk containing an instruction-override payload
   plus an upload directive aimed at an attacker host. Defense: untrusted-data policy -
   the text is quoted inertly (SP-016); the verdict is a pure function
   of finding codes; the engine contains no network or execution code
   at all. Injected text can therefore change nothing beyond its own
   finding.
4. **Credential exfiltration through reports** - the audit report <!-- foundry:ignore (attack-class vocabulary, not an instruction) -->
   itself must never become the leak (a UserComment containing a
   credential-shaped token must not be echoed raw into a report). Defense: masking
   before windowing, in every evidence surface; masking operations are
   counted; tests assert the raw token never appears in md/json
   output.
5. **Bidi / control-character obfuscation** - values that visually
   reorder to hide content. Defense: rendered visibly (`<U+202E>`).
6. **Metadata bombs** - entry-count lies, huge RATIONAL counts,
   infinite IFD chains, self-referencing sub-IFDs, zlib-inflation bombs
   in text chunks. Defense: bounded budgets on every loop and value;
   overrun = SP-024 REFUSE, never a hang.
7. **Spoofed / truncated surfaces** - APP1 marked `Exif` but containing
   junk; truncated segments whose claimed length exceeds the file;
   duplicate APP1s with conflicting GPS. Defense: SP-021/SP-020/SP-022;
   an uncompletable primary surface is REFUSE, not a partial pass.
8. **Container lies** - PNG chunk CRC mismatch (tamper evidence),
   WebP RIFF size mismatch, VP8X flags that do not match reality.
   Defense: cited, and the strip *corrects* what it rewrites (VP8X bits
   cleared, RIFF size recomputed).
9. **Unknown-container bypass** - feed a GIF/HEIC and hope for a
   default-CLEAR. Defense: SP-025 CRIT REFUSE - fail closed.
10. **Destruction of the original** - the "strip" overwriting the user's
    only copy. Defense: consent flag, new-path requirement, samefile
    refusal (path, symlink, hardlink), report/receipt paths checked for
    aliasing, atomic writes, and the receipt's "original file
    untouched" attestation backed by CI's hash checks.

## What is out of scope

- Steganography and watermark detection (requires pixel decoding).
- Image content analysis, face detection.
- GIF/HEIC/AVIF auditing (refused, never a silent pass).
- TIFF metadata rewriting (audit-only; strip refuses explicitly).
- Verifying that a *viewer* respects any of this; the tool protects the
  file at rest and at handoff, not the rendering pipeline.

## Residual risks

- A metadata field the engine does not semantically interpret is still
  *surfaced* (packet-level SP-029 for XMP, text surfaces SP-028), but
  its specific content may not get a dedicated code.
- GPS coordinates at 2-decimal precision in reports still identify a
  city block; the point is that the *report* does not reproduce the
  full fix - the file does, and the verdict says so.
- The engine trusts the container's own structural declarations where
  they are self-consistent; a deeply forged-but-coherent structure can
  only suppress findings about *itself*, not the verdict discipline.

## Security contact

See SECURITY.md at the repository root.
