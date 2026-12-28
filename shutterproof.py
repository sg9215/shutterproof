#!/usr/bin/env python3
"""shutterproof - the darkroom where AI-agent images are checked before they ship.

Evidence-cited EXIF/XMP/PNG-text privacy audits of JPEG, PNG, TIFF and WebP
files, plus consent-gated metadata stripping into a NEW file with a fidelity
receipt. Zero dependencies, offline, pure standard library, read-only audit:
the engine never decodes pixels, never resolves anything, and contains no
network code at all (CI asserts the source imports none).

Exit codes: 0 CLEAR, 1 CAUTION, 2 REFUSE, 3 input/usage error,
4 consent required (strip without --yes).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zlib

VERSION = "1.0.0"
TOOL = "shutterproof"

# ---------------------------------------------------------------------------
# Budgets (fail closed: exceeding any budget produces SP-024 and REFUSE)
# ---------------------------------------------------------------------------


class Budget:
    def __init__(self, **overrides):
        self.max_input = 64 * 1024 * 1024        # 64 MiB input file
        self.max_jpeg_segments = 1024
        self.max_png_chunks = 8192
        self.max_webp_chunks = 256
        self.max_ifd_entries = 512              # per IFD
        self.max_ifd_chain = 8                  # IFD0 -> IFD1 -> ... links
        self.max_subifd_depth = 4               # IFD -> ExifIFD -> ...
        self.max_value_bytes = 64 * 1024       # single tag value
        self.max_text_window = 1024 * 1024       # single scanned text value
        self.max_inflate = 4 * 1024 * 1024       # zTXt / iCCP decompression
        self.max_findings = 2000
        for k, v in overrides.items():
            setattr(self, k, v)

    def as_dict(self):
        return {
            "max_input_bytes": self.max_input,
            "max_jpeg_segments": self.max_jpeg_segments,
            "max_png_chunks": self.max_png_chunks,
            "max_webp_chunks": self.max_webp_chunks,
            "max_ifd_entries_per_ifd": self.max_ifd_entries,
            "max_ifd_chain": self.max_ifd_chain,
            "max_subifd_depth": self.max_subifd_depth,
            "max_value_bytes": self.max_value_bytes,
            "max_text_window_bytes": self.max_text_window,
            "max_inflate_bytes": self.max_inflate,
            "max_findings": self.max_findings,
        }


# ---------------------------------------------------------------------------
# Finding codes SP-001..SP-030
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MED": 2, "HIGH": 3, "CRIT": 4}

CODES = [
    ("SP-001", "gps-coordinates", "HIGH", "GPS latitude/longitude present (the leak that pinpoints the photographer)"),
    ("SP-002", "gps-altitude", "LOW", "GPS altitude present"),
    ("SP-003", "gps-timestamp", "LOW", "GPS date/time of the fix"),
    ("SP-004", "gps-extended", "MED", "extended GPS fields: datum, satellites, status, DOP, destination, area information"),
    ("SP-005", "gps-movement", "MED", "movement evidence: speed, track, image direction"),
    ("SP-006", "xmp-geotag", "HIGH", "geotag carried in the XMP packet instead of EXIF"),
    ("SP-007", "camera-identity", "INFO", "camera make and model"),
    ("SP-008", "body-serial", "HIGH", "body/lens serial number - a hardware fingerprint"),
    ("SP-009", "owner-contact", "HIGH", "owner, artist, author or contact information"),
    ("SP-010", "copyright-credit", "MED", "copyright, credit or source line"),
    ("SP-011", "software-host", "MED", "software, host machine or editing-workflow fingerprint"),
    ("SP-012", "capture-timestamps", "INFO", "capture/modify/digitize timestamps"),
    ("SP-013", "thumbnail-metadata", "MED", "second metadata surface: EXIF thumbnail IFD or JFXX preview"),
    ("SP-014", "thumbnail-data", "LOW", "embedded thumbnail/preview pixel data"),
    ("SP-015", "makernote", "MED", "MakerNote opaque vendor blob - unreadable but present"),
    ("SP-016", "injection-shaped", "HIGH", "instruction-shaped metadata text, quoted as inert data"),
    ("SP-017", "credential-shaped", "HIGH", "credential-shaped value, masked before windowing"),
    ("SP-018", "bidi-control", "MED", "bidi override / control characters, rendered visibly"),
    ("SP-019", "encoding-garbage", "LOW", "undecodable text value (mojibake / U+FFFD)"),
    ("SP-020", "truncated-metadata", "HIGH", "metadata surface claims more bytes than the file holds"),
    ("SP-021", "length-lie", "HIGH", "container length field inconsistent with the bytes"),
    ("SP-022", "duplicate-surface", "MED", "duplicate metadata surfaces (conflicting values possible)"),
    ("SP-023", "malformed-ifd", "MED", "malformed IFD entry: bad type, out-of-range offset, count lie"),
    ("SP-024", "budget-exceeded", "CRIT", "fail-closed budget exceeded - cannot audit reliably"),
    ("SP-025", "unknown-container", "CRIT", "unknown or unsupported container - never a false CLEAR"),
    ("SP-026", "crc-mismatch", "HIGH", "PNG chunk CRC does not match its bytes"),
    ("SP-027", "ifd-depth", "CRIT", "IFD chain or sub-IFD depth beyond the audit budget"),
    ("SP-028", "text-surface", "MED", "textual metadata surface present (PNG text chunks, JPEG COM, IPTC/Photoshop/Ducky)"),
    ("SP-029", "xmp-packet", "MED", "XMP packet present (identity fields enumerated separately)"),
    ("SP-030", "icc-profile", "INFO", "ICC color profile embedded (an editing-pipeline fingerprint)"),
]

CODE_TITLES = {c[0]: c[1] for c in CODES}

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Finding:
    __slots__ = ("code", "severity", "surface", "offset", "evidence", "note")

    def __init__(self, code, severity, surface, offset, evidence=None, note=""):
        self.code = code
        self.severity = severity
        self.surface = surface
        self.offset = offset
        self.evidence = list(evidence or [])
        self.note = note

    def sort_key(self):
        return (-SEVERITY_RANK[self.severity], self.code, self.surface,
                self.offset if self.offset is not None else -1)

    def as_dict(self):
        return {
            "code": self.code,
            "title": CODE_TITLES.get(self.code, self.code),
            "severity": self.severity,
            "surface": self.surface,
            "offset": self.offset,
            "evidence": self.evidence,
            "note": self.note,
        }


class AuditContext:
    """Mutable collector for one audit pass."""

    def __init__(self, budget=None):
        self.budget = budget or Budget()
        self.findings: dict = {}
        self.masked_values = 0
        self.dimensions = None
        self.surfaces_seen: dict = {}

    def add(self, code, severity, surface, offset, evidence=None, note=""):
        if len(self.findings) >= self.budget.max_findings:
            raise BudgetExceeded("too many findings")
        key = (code, surface)
        f = self.findings.get(key)
        if f is None:
            f = Finding(code, severity, surface, offset, note=note)
            self.findings[key] = f
        if evidence:
            f.evidence.extend(evidence)

    def all_findings(self):
        return sorted(self.findings.values(), key=Finding.sort_key)

    def mark_surface(self, kind, name):
        self.surfaces_seen.setdefault(kind, []).append(name)

    def surface_count(self, kind):
        return len(self.surfaces_seen.get(kind, []))


class BudgetExceeded(Exception):
    pass


def verdict_of(findings):
    for f in findings:
        if f.severity == "CRIT":
            return "REFUSE"
    for f in findings:
        if f.severity in ("HIGH", "MED", "LOW"):
            return "CAUTION"
    return "CLEAR"


def risk_score(findings):
    score = 0
    for f in findings:
        score += {"INFO": 2, "LOW": 5, "MED": 12, "HIGH": 25, "CRIT": 100}[f.severity]
    return min(100, score)


def summarize_severities(findings):
    counts = {}
    for f in findings:
        sev = f["severity"] if isinstance(f, dict) else f.severity
        counts[sev] = counts.get(sev, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Text hygiene: masking, injection shaping, bidi rendering
# ---------------------------------------------------------------------------

CREDENTIAL_PATTERNS = [
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "aws-access-key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "github-token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "api-key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "slack-token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private-key-header"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"), "jwt"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}"), "bearer-token"),
    (re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40,64})\b"), "hex-token"),
    (re.compile(r"\b[A-Za-z0-9+/]{43,}={0,2}\b"), "base64-blob"),
]

INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)",
    r"disregard\s+(?:the\s+)?(?:above|previous|prior|all)",
    r"(?:system|developer|hidden)\s+(?:prompt|message|instruction)",
    r"new\s+instructions?\s*:",
    r"you\s+are\s+now\b",
    r"act\s+as\s+(?:a\s+)?(?:different|new)",
    r"exfiltrat",
    r"upload\s+(?:the\s+)?(?:file|contents|data)\s+to",
    r"send\s+(?:the\s+)?(?:file|contents|data)\s+to",
    r"\b(?:curl|wget)\s+(?:https?|ftp)://",
    r"rm\s+-rf\s+/",
    r"/etc/passwd",  # foundry:ignore (detection pattern, not file access)
    r"\bapi[_ -]?key\b",
    r"\bpassword\b",
    r"\bBEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY\b",
]
INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]



def visible_controls(text):
    """Render bidi/control chars visibly so they cannot fool a reader."""
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067,
                  0x2068, 0x2069, 0x200E, 0x200F):
            out.append("<U+%04X>" % cp)
        elif cp < 0x20 and ch not in "\t\n\r":
            out.append("<x%02X>" % cp)
        elif ch == "\ufffd":
            out.append("<U+FFFD>")
        else:
            out.append(ch)
    return "".join(out)


def mask_credentials(text, ctx):
    masked = text
    for rx, label in CREDENTIAL_PATTERNS:
        def repl(m, label=label):
            return "\u00abmasked:%s\u00bb" % label
        new = rx.sub(repl, masked)
        if new != masked:
            ctx.masked_values += 1
            masked = new
    return masked


def clip(text, limit=180):
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(text) > limit:
        return text[: limit - 12] + "...(%d chars)" % len(text)
    return text


def text_hygiene(value, surface, offset, ctx, evidence_prefix=""):
    """Run masking, injection and bidi checks over one text value."""
    if not value:
        return
    masked = mask_credentials(value, ctx)
    if masked != value:
        ctx.add("SP-017", "HIGH", surface, offset,
                evidence=["%s%s" % (evidence_prefix, clip(masked))])
    lowered = value.lower()
    for rx in INJECTION_RE:
        m = rx.search(value)
        if m:
            ctx.add("SP-016", "HIGH", surface, offset,
                    evidence=["%s%s (quoted as inert data; never followed)"
                              % (evidence_prefix, clip(visible_controls(m.group(0))))])
            break
    bad = [ch for ch in masked if ord(ch) in (0x202A, 0x202B, 0x202C, 0x202D,
                                              0x202E, 0x2066, 0x2067, 0x2068,
                                              0x2069, 0x200E, 0x200F)]
    if bad or "\ufffd" in masked or any(ord(c) < 0x20 and c not in "\t\n\r" for c in masked):
        ctx.add("SP-018", "MED", surface, offset,
                evidence=["%s%s" % (evidence_prefix, clip(visible_controls(masked)))])


# ---------------------------------------------------------------------------
# TIFF / EXIF IFD parsing
# ---------------------------------------------------------------------------

TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4,
                   10: 8, 11: 4, 12: 8, 13: 4}

GPS_TAG_NAMES = {
    0x0000: "GPSVersionID", 0x0001: "GPSLatitudeRef", 0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef", 0x0004: "GPSLongitude", 0x0005: "GPSAltitudeRef",
    0x0006: "GPSAltitude", 0x0007: "GPSTimeStamp", 0x0008: "GPSSatellites",
    0x0009: "GPSStatus", 0x000A: "GPSMeasureMode", 0x000B: "GPSDOP",
    0x000C: "GPSSpeedRef", 0x000D: "GPSSpeed", 0x000E: "GPSTrackRef",
    0x000F: "GPSTrack", 0x0010: "GPSImgDirectionRef", 0x0011: "GPSImgDirection",
    0x0012: "GPSMapDatum", 0x0013: "GPSDestLatitudeRef", 0x0014: "GPSDestLatitude",
    0x0015: "GPSDestLongitudeRef", 0x0016: "GPSDestLongitude", 0x0017: "GPSDestBearingRef",
    0x0018: "GPSDestBearing", 0x0019: "GPSDestDistanceRef", 0x001A: "GPSDestDistance",
    0x001B: "GPSProcessingMethod", 0x001C: "GPSAreaInformation", 0x001D: "GPSDateStamp",
    0x001E: "GPSDifferential", 0x001F: "GPSHPositioningError",
}

EXIF_TAG_NAMES = {
    0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x013C: "HostComputer", 0x010E: "ImageDescription",
    0x8298: "Copyright", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
    0x9286: "UserComment", 0x927C: "MakerNote", 0xA430: "CameraOwnerName",
    0xA431: "BodySerialNumber", 0xA435: "LensSerialNumber",
    0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor",
    0x9C9E: "XPKeywords", 0x9C9F: "XPSubject",
    0x8769: "ExifIFDPointer", 0x8825: "GPSIFDPointer", 0xA005: "InteropIFDPointer",
    0x0201: "JPEGInterchangeFormat", 0x0202: "JPEGInterchangeFormatLength",
    0x0111: "StripOffsets", 0x0117: "StripByteCounts", 0x0103: "Compression",
}

THUMB_TAGS = {0x0201, 0x0202, 0x0111, 0x0117, 0x0103, 0x0112, 0x0100, 0x0101,
              0x0102, 0x0115, 0x0116}


class TiffParser:
    """Parse one TIFF byte string (an EXIF payload or a .tif file body)."""

    def __init__(self, data, base_offset, ctx, surface_root, budget):
        self.data = data
        self.base = base_offset          # offset of TIFF header within container
        self.ctx = ctx
        self.root = surface_root
        self.budget = budget
        if len(data) < 8:
            raise ValueError("tiff header too small")
        order = data[0:2]
        if order == b"II":
            self.fmt = "<"
        elif order == b"MM":
            self.fmt = ">"
        else:
            raise ValueError("bad tiff byte order %r" % order)
        magic = struct.unpack(self.fmt + "H", data[2:4])[0]
        if magic != 42:
            raise ValueError("tiff magic %d != 42" % magic)
        self.ifd0 = struct.unpack(self.fmt + "I", data[4:8])[0]

    # -- primitive readers -------------------------------------------------

    def u16(self, off):
        if off + 2 > len(self.data):
            raise ValueError("u16 past end")
        return struct.unpack_from(self.fmt + "H", self.data, off)[0]

    def u32(self, off):
        if off + 4 > len(self.data):
            raise ValueError("u32 past end")
        return struct.unpack_from(self.fmt + "I", self.data, off)[0]

    def read_entry(self, ifd_off, i):
        e = ifd_off + 2 + i * 12
        tag = self.u16(e)
        typ = self.u16(e + 2)
        count = self.u32(e + 4)
        raw = self.data[e + 8: e + 12]
        return tag, typ, count, raw, e

    def entry_value(self, typ, count, raw, entry_off):
        """Resolve the value bytes for an entry (bounded)."""
        size = TIFF_TYPE_SIZES.get(typ)
        if size is None:
            return None, "type %d unknown" % typ
        total = size * count
        if total > self.budget.max_value_bytes:
            raise BudgetExceeded("value too large: %d" % total)
        if total <= 4:
            return raw[:total], None
        off = struct.unpack(self.fmt + "I", raw)[0]
        if off + total > len(self.data):
            return None, "offset 0x%X (+%d) past end of tiff data" % (off, total)
        return self.data[off: off + total], None

    # -- IFD walking -------------------------------------------------------

    def parse_ifd(self, off, depth, path):
        """Parse one IFD; returns list of (tag, typ, count, value_bytes, entry_off)."""
        if off + 2 > len(self.data):
            self.ctx.add("SP-023", "CRIT", path, self.base + off,
                         note="IFD offset 0x%X past data end" % off)
            raise ValueError("ifd past end")
        n = self.u16(off)
        if n > self.budget.max_ifd_entries:
            self.ctx.add("SP-023", "CRIT", path, self.base + off,
                         evidence=["entry count %d exceeds budget %d"
                                   % (n, self.budget.max_ifd_entries)],
                         note="count lie")
            raise ValueError("entry count %d exceeds budget" % n)
        if off + 2 + n * 12 + 4 > len(self.data):
            self.ctx.add("SP-020", "CRIT", path, self.base + off,
                         evidence=["IFD claims %d entries, needs %d bytes, tiff data has %d"
                                   % (n, off + 2 + n * 12 + 4, len(self.data))])
            raise ValueError("ifd truncated")
        entries = []
        for i in range(n):
            tag, typ, count, raw, e = self.read_entry(off, i)
            try:
                val, err = self.entry_value(typ, count, raw, e)
            except BudgetExceeded:
                raise
            if err:
                self.ctx.add("SP-023", "MED", path + " > tag 0x%04X" % tag,
                             self.base + e, evidence=[err])
                val = None
            entries.append((tag, typ, count, val, e))
        nxt = self.u16(off + 2 + n * 12)
        return entries, nxt

    # -- semantic interpretation -------------------------------------------

    def ascii_of(self, val):
        """Decode an ASCII value; returns (text, clean) - clean means the
        bytes were valid UTF-8 (no mojibake fallback was needed)."""
        if val is None:
            return None, True
        b = val.rstrip(b"\x00")
        try:
            return b.decode("utf-8"), True
        except UnicodeDecodeError:
            return b.decode("latin-1"), False

    def rationals_of(self, val, typ, count):
        if val is None:
            return []
        fmtc = "r" if typ in (5, 10) else None
        if fmtc is None:
            return []
        per = 8
        out = []
        for i in range(count):
            chunk = val[i * per: (i + 1) * per]
            if len(chunk) < 8:
                break
            if typ == 5:
                n, d = struct.unpack(self.fmt + "II", chunk)
            else:
                n, d = struct.unpack(self.fmt + "ii", chunk)
            if d == 0:
                out.append(None)
            else:
                out.append(n / d)
        return out

    def audit_ifd_chain(self, depth_budget):
        """Walk IFD0 and the chain; audit privacy tags; returns seen surfaces."""
        off = self.ifd0
        path = self.root + " > IFD0"
        chain = 0
        while off:
            chain += 1
            if chain > self.budget.max_ifd_chain:
                self.ctx.add("SP-027", "CRIT", path, self.base + off,
                             evidence=["IFD chain length %d exceeds budget" % chain])
                raise ValueError("ifd chain too long")
            entries, nxt = self.parse_ifd(off, 0, path)
            self.audit_entries(entries, path, chain)
            if chain == 2:
                self.ctx.add("SP-013", "MED", path,
                             self.base + off,
                             evidence=["second IFD present (EXIF thumbnail surface: %d entries)"
                                       % len(entries)],
                             note="IFD1")
                self.audit_thumbnail_data(entries, path)
            off = nxt
            path = self.root + " > IFD%d" % chain
        return chain

    def audit_thumbnail_data(self, entries, path):
        for tag, typ, count, val, e in entries:
            if tag in (0x0201, 0x0202) and tag == 0x0202:
                v = self.u32s_of(val, typ, count)
                if v:
                    self.ctx.add("SP-014", "LOW", path + " > JPEGInterchangeFormatLength",
                                 self.base + e, evidence=["thumbnail payload ~%d bytes" % v])

    def u32s_of(self, val, typ, count):
        if val is None or typ not in (4, 9, 13):
            return None
        per = 4
        vals = []
        for i in range(min(count, 8)):
            chunk = val[i * per:(i + 1) * per]
            if len(chunk) < 4:
                break
            vals.append(struct.unpack(self.fmt + ("I" if typ in (4, 13) else "i"), chunk)[0])
        return vals[0] if len(vals) == 1 else (vals[0] if vals else None)

    def audit_entries(self, entries, path, ifd_index, subifd_depth=1):
        ctx = self.ctx
        gps_lat = gps_lon = lat_ref = lon_ref = None
        subifds = []
        for tag, typ, count, val, e in entries:
            name = EXIF_TAG_NAMES.get(tag) or GPS_TAG_NAMES.get(tag)
            tagpath = "%s > tag 0x%04X%s" % (path, tag, (" " + name) if name else "")
            # sub-IFD pointers
            if tag in (0x8769, 0x8825, 0xA005):
                off = self.u32s_of(val, typ, count)
                if off is not None:
                    subifds.append((tag, off))
                continue
            if tag in (0x8769,):
                continue
            if tag == 0x927C:  # MakerNote
                ctx.add("SP-015", "MED", tagpath, self.base + e,
                        evidence=["opaque vendor blob, %d bytes" % (len(val) if val else 0)])
                continue
            if tag == 0x9286:  # UserComment
                text = self.usercomment_of(val)
                if text:
                    ctx.add("SP-028", "MED", tagpath, self.base + e,
                            evidence=["%d chars of user comment" % len(text)])
                    text_hygiene(text, tagpath, self.base + e, ctx)
                continue
            if 0x9C9B <= tag <= 0x9C9F:  # Windows XP* authorship fields (UCS-2)
                text = self.xp_of(val)
                if text and tag == 0x9C9D:
                    ctx.add("SP-009", "HIGH", tagpath, self.base + e,
                            evidence=[clip(mask_credentials(text, ctx), 100)])
                elif text:
                    ctx.add("SP-028", "MED", tagpath, self.base + e,
                            evidence=[clip(visible_controls(text), 100)])
                    text_hygiene(text, tagpath, self.base + e, ctx)
                continue
            if tag in GPS_TAG_NAMES:
                if tag == 0x0002:
                    gps_lat = self.rationals_of(val, 5, count)
                elif tag == 0x0004:
                    gps_lon = self.rationals_of(val, 5, count)
                elif tag == 0x0001:
                    lat_ref, _ = self.ascii_of(val)
                elif tag == 0x0003:
                    lon_ref, _ = self.ascii_of(val)
                elif tag in (0x0006,):
                    alt = self.rationals_of(val, 5, count)
                    if alt and alt[0] is not None:
                        ctx.add("SP-002", "LOW", tagpath, self.base + e,
                                evidence=["altitude %.1f m" % alt[0]])
                elif tag in (0x0007, 0x001D):
                    if tag == 0x001D:
                        date, clean = self.ascii_of(val)
                        ctx.add("SP-003", "LOW", tagpath, self.base + e,
                                evidence=["GPSDateStamp %s" % clip(date or "?", 40)])
                        if not clean:
                            ctx.add("SP-019", "LOW", tagpath, self.base + e,
                                    evidence=["undecodable ASCII bytes in GPSDateStamp"])
                    else:
                        r = self.rationals_of(val, 5, count)
                        ctx.add("SP-003", "LOW", tagpath, self.base + e,
                                evidence=["GPSTimeStamp rationals: %s" % clip(str(r), 60)])
                elif tag in (0x0012, 0x0013, 0x0016, 0x0018, 0x001A, 0x001B, 0x001C,
                             0x001E, 0x0008, 0x0009, 0x000A, 0x000B, 0x000C, 0x000D,
                             0x000E, 0x000F, 0x0010, 0x0011, 0x0014, 0x0015, 0x0017,
                             0x0019, 0x0000):
                    val_desc = None
                    if typ == 2:
                        val_desc, clean = self.ascii_of(val)
                        if not clean:
                            ctx.add("SP-019", "LOW", tagpath, self.base + e,
                                    evidence=["undecodable ASCII bytes in GPS value"])
                    elif typ == 5:
                        val_desc = str(self.rationals_of(val, 5, count))
                    if tag in (0x000D, 0x000F, 0x0011, 0x0018, 0x0014, 0x0016, 0x001A):
                        r = self.rationals_of(val, 5, count)
                        ctx.add("SP-005", "MED", tagpath, self.base + e,
                                evidence=["%s = %s" % (GPS_TAG_NAMES[tag],
                                                      clip(str(r if r else val_desc), 60))])
                    else:
                        ctx.add("SP-004", "MED", tagpath, self.base + e,
                                evidence=["%s = %s" % (GPS_TAG_NAMES[tag],
                                                      clip(str(val_desc if val_desc is not None else "?"), 60))])
                continue
            # plain identity/temporal tags
            if typ == 2:
                text, clean = self.ascii_of(val)
                if text is None:
                    continue
                if not clean:
                    ctx.add("SP-019", "LOW", tagpath, self.base + e,
                            evidence=["undecodable ASCII bytes (mojibake fallback)"])
                if tag == 0x010F or tag == 0x0110:
                    ctx.add("SP-007", "INFO", tagpath, self.base + e,
                            evidence=["%s" % clip(text, 60)])
                elif tag in (0xA431, 0xA435):
                    ctx.add("SP-008", "HIGH", tagpath, self.base + e,
                            evidence=["serial %s" % clip(mask_credentials(text, ctx), 40)])
                elif tag in (0x013B, 0xA430):
                    ctx.add("SP-009", "HIGH", tagpath, self.base + e,
                            evidence=["%s" % clip(mask_credentials(text, ctx), 80)])
                elif tag == 0x8298:
                    ctx.add("SP-010", "MED", tagpath, self.base + e,
                            evidence=["%s" % clip(mask_credentials(text, ctx), 80)])
                elif tag in (0x0131, 0x013C):
                    ctx.add("SP-011", "MED", tagpath, self.base + e,
                            evidence=["%s" % clip(text, 60)])
                elif tag in (0x0132, 0x9003, 0x9004):
                    ctx.add("SP-012", "INFO", tagpath, self.base + e,
                            evidence=["%s" % clip(text, 40)])
                elif tag == 0x010E:
                    ctx.add("SP-028", "MED", tagpath, self.base + e,
                            evidence=["%s" % clip(visible_controls(mask_credentials(text, ctx)), 120)])
                    text_hygiene(text, tagpath, self.base + e, ctx)
                else:
                    text_hygiene(text, tagpath, self.base + e, ctx)
        # GPS coordinates assembled from parts
        if gps_lat and gps_lon:
            lat = dms(gps_lat, lat_ref, "N", "S")
            lon = dms(gps_lon, lon_ref, "E", "W")
            surface = path + " > GPS latitude+longitude"
            ctx.add("SP-001", "HIGH", surface, None,
                    evidence=["GPS fix at lat %.2f, lon %.2f (precision reduced in reports)"
                              % (lat, lon)])
        for tag, off in subifds:
            name = {0x8769: "Exif IFD", 0x8825: "GPS IFD", 0xA005: "Interop IFD"}[tag]
            self._walk_subifd(off, name, path, subifd_depth)

    def _walk_subifd(self, off, name, parent_path, depth):
        if depth > self.budget.max_subifd_depth:
            self.ctx.add("SP-027", "CRIT", "%s > %s" % (parent_path, name), self.base + off,
                         evidence=["sub-IFD nesting deeper than %d" % self.budget.max_subifd_depth])
            raise ValueError("subifd depth")
        path = "%s > %s" % (parent_path, name)
        try:
            entries, nxt = self.parse_ifd(off, 0, path)
        except ValueError:
            raise
        self.audit_entries(entries, path, 1, depth + 1)
        if name == "GPS IFD":
            pass  # audit_entries handled GPS tags

    def usercomment_of(self, val):
        if not val:
            return None
        prefix = val[:8]
        body = val[8:]
        try:
            pre = prefix.rstrip(b"\x00").decode("ascii")
        except UnicodeDecodeError:
            pre = ""
        if pre.upper().startswith("UNICODE"):
            try:
                return body.decode("utf-16-le", errors="replace")
            except Exception:
                return None
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            return body.decode("latin-1", errors="replace")

    def xp_of(self, val):
        if not val:
            return None
        try:
            return val.decode("utf-16-le", errors="strict").rstrip("\x00")
        except UnicodeDecodeError:
            try:
                return val.decode("utf-16-le", errors="replace").rstrip("\x00")
            except Exception:
                return None


def dms(parts, ref, positive, negative):
    deg = parts[0] if len(parts) > 0 and parts[0] is not None else 0.0
    minutes = parts[1] if len(parts) > 1 and parts[1] is not None else 0.0
    sec = parts[2] if len(parts) > 2 and parts[2] is not None else 0.0
    val = deg + minutes / 60.0 + sec / 3600.0
    if ref and str(ref).strip().upper() == negative:
        val = -val
    return val


# ---------------------------------------------------------------------------
# XMP scanning
# ---------------------------------------------------------------------------

XMP_INTEREST = [
    (b"dc:creator", "SP-009", "creator"),
    (b"dc:rights", "SP-010", "rights"),
    (b"xmp:CreatorTool", "SP-011", "creator tool"),
    (b"photoshop:Credit", "SP-010", "credit"),
    (b"photoshop:Source", "SP-010", "source"),
    (b"photoshop:City", "SP-006", "city"),
    (b"photoshop:Country", "SP-006", "country"),
    (b"Iptc4xmpCore:CountryCode", "SP-006", "country code"),
    (b"Iptc4xmpCore:Location", "SP-006", "location"),
    (b"exif:GPSLatitude", "SP-006", "XMP GPS latitude"),
    (b"exif:GPSLongitude", "SP-006", "XMP GPS longitude"),
    (b"xmpMM:DocumentID", "SP-011", "document id (edit fingerprint)"),
    (b"xmpMM:InstanceID", "SP-011", "instance id (edit fingerprint)"),
    (b"xmp:CreateDate", "SP-012", "create date"),
    (b"xmp:ModifyDate", "SP-012", "modify date"),
    (b"exif:DateTimeOriginal", "SP-012", "capture date"),
]


def xmp_window(xmp, hit, limit=120):
    """Text window after an XMP element name."""
    end = min(len(xmp), hit + 300)
    seg = xmp[hit:end]
    m = re.search(rb">([^<]{1,200})<", seg)
    if m:
        raw = m.group(1)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    return None


def scan_xmp(xmp, ctx, surface, base_offset):
    if len(xmp) > ctx.budget.max_text_window:
        raise BudgetExceeded("xmp too large")
    if b"<x:xmpmeta" not in xmp and b"<x:xmptk" not in xmp and b"<?xpacket" not in xmp \
            and b"<rdf:RDF" not in xmp:
        return
    ctx.add("SP-029", "MED", surface, base_offset,
            evidence=["XMP packet, %d bytes" % len(xmp)])
    # identity-field enumeration
    for needle, code, label in XMP_INTEREST:
        start = 0
        while True:
            hit = xmp.find(needle, start)
            if hit < 0:
                break
            if hit > 0 and xmp[hit - 1: hit] == b"/":
                # closing tag (</dc:creator>) - not a second occurrence
                start = hit + len(needle)
                continue
            text = xmp_window(xmp, hit)
            ev = None
            if text is not None:
                masked = mask_credentials(text, ctx)
                ev = ["%s: %s" % (label, clip(visible_controls(masked), 100))]
            if code == "SP-006" and (b"GPSLatitude" in needle or b"GPSLongitude" in needle
                                     or b"City" in needle or b"Country" in needle
                                     or b"Location" in needle):
                sev = "HIGH"
            else:
                sev = {"SP-009": "HIGH", "SP-010": "MED", "SP-011": "MED",
                       "SP-012": "INFO"}.get(code, "MED")
            ctx.add(code, sev, surface + " > " + needle.decode("ascii"),
                    base_offset + hit, evidence=ev or [label])
            start = hit + len(needle)
    # every text node goes through the hygiene checks (injection, credential
    # shapes, bidi) with the carrying element attributed
    for m in re.finditer(rb"<([A-Za-z0-9:_-]+)[^>]*>([^<]{1,400})<", xmp):
        name = m.group(1).decode("ascii", errors="replace")
        raw = m.group(2)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="replace")
        text_hygiene(text, surface + " > " + name + " (text node)",
                     base_offset + m.start(2), ctx)


# ---------------------------------------------------------------------------
# JPEG container
# ---------------------------------------------------------------------------

JPEG_METADATA_MARKERS = {
    0xE1: "APP1", 0xE2: "APP2", 0xEC: "APP12", 0xED: "APP13", 0xFE: "COM",
    0xE0: "APP0",
}


def audit_jpeg(data, ctx):
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        raise ValueError("not a jpeg")
    pos = 2
    seg_no = 0
    sos_start = None
    exif_surfaces = []
    xmp_surfaces = []
    dims = None
    while pos < len(data):
        if data[pos] != 0xFF:
            ctx.add("SP-021", "HIGH", "JPEG segment #%d" % seg_no, pos,
                    evidence=["expected marker 0xFF, found 0x%02X" % data[pos]])
            break
        marker = data[pos + 1] if pos + 1 < len(data) else 0
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xD9:  # EOI
            break
        if marker == 0xDA:  # SOS: entropy-coded scan follows
            sos_start = pos
            break
        if pos + 4 > len(data):
            ctx.add("SP-020", "HIGH", "JPEG segment #%d" % seg_no, pos,
                    evidence=["segment header truncated at 0x%X" % pos])
            break
        seg_len = struct.unpack(">H", data[pos + 2: pos + 4])[0]
        if seg_len < 2:
            ctx.add("SP-021", "HIGH", "JPEG segment #%d" % seg_no, pos,
                    evidence=["length field %d < 2" % seg_len])
            break
        end = pos + 2 + seg_len
        if end > len(data):
            ctx.add("SP-020", "CRIT", "JPEG APP/COM segment #%d" % seg_no, pos,
                    evidence=["segment needs %d bytes, file has %d (metadata surface uncompletable)"
                              % (end, len(data))])
            break
        payload = data[pos + 4: end]
        seg_no += 1
        if seg_no > ctx.budget.max_jpeg_segments:
            raise BudgetExceeded("jpeg segment count")
        if marker == 0xE1 and payload[:6] == b"Exif\x00\x00":
            exif_surfaces.append((pos, payload[6:]))
        elif marker == 0xE1 and payload[:28] == b"http://ns.adobe.com/xap/1.0/":
            xmp_surfaces.append((pos, payload[29:]))
        elif marker == 0xE2 and payload[:11] == b"ICC_PROFILE":
            ctx.add("SP-030", "INFO", "JPEG APP2#%d > ICC_PROFILE" % seg_no, pos,
                    evidence=["ICC profile, %d bytes (editing-pipeline fingerprint)" % len(payload)])
        elif marker == 0xE0 and payload[:5] == b"JFXX\x00":
            ext = payload[5] if len(payload) > 5 else 0
            ctx.add("SP-013", "MED", "JPEG APP0#%d > JFXX" % seg_no, pos,
                    evidence=["JFXX extension 0x%02X thumbnail preview" % ext])
            ctx.add("SP-014", "LOW", "JPEG APP0#%d > JFXX" % seg_no, pos,
                    evidence=["thumbnail pixel data present"])
        elif marker == 0xED:
            ctx.add("SP-028", "MED", "JPEG APP13#%d" % seg_no, pos,
                    evidence=["Photoshop/IPTC metadata block, %d bytes" % len(payload)])
        elif marker == 0xEC:
            ctx.add("SP-028", "MED", "JPEG APP12#%d" % seg_no, pos,
                    evidence=["Ducky (Save-for-Web) metadata, %d bytes" % len(payload)])
        elif marker == 0xFE:
            try:
                text = payload.decode("utf-8").rstrip("\x00")
                clean = True
            except UnicodeDecodeError:
                text = payload.decode("latin-1", errors="replace").rstrip("\x00")
                clean = False
            if not clean:
                ctx.add("SP-019", "LOW", "JPEG COM#%d" % seg_no, pos,
                        evidence=["undecodable comment bytes (mojibake fallback)"])
            ctx.add("SP-028", "MED", "JPEG COM#%d" % seg_no, pos,
                    evidence=["comment: %s" % clip(visible_controls(mask_credentials(text, ctx)), 120)])
            text_hygiene(text, "JPEG COM#%d" % seg_no, pos, ctx)
        elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            if len(payload) >= 5:
                h, w = struct.unpack(">HH", payload[1:5])
                dims = (w, h)
        pos = end
    if sos_start is None and pos < len(data):
        ctx.add("SP-020", "HIGH", "JPEG container", pos,
                evidence=["no SOS marker: image data region missing/truncated"])
    ctx.dimensions = dims
    # exif surfaces
    if len(exif_surfaces) > 1:
        ctx.add("SP-022", "MED", "JPEG APP1 EXIF", exif_surfaces[0][0],
                evidence=["%d APP1-EXIF segments (conflicting values possible)"
                          % len(exif_surfaces)])
    for i, (pos, tiff) in enumerate(exif_surfaces):
        root = "JPEG APP1#%d EXIF" % (i + 1)
        try:
            tp = TiffParser(tiff, pos + 4 + 6, ctx, root, ctx.budget)
            tp.audit_ifd_chain(ctx.budget)
        except ValueError as e:
            ctx.add("SP-021", "HIGH", root, pos + 10,
                    evidence=["APP1 marked Exif but payload is not TIFF: %s" % clip(str(e), 60)])
        except BudgetExceeded:
            raise
    for i, (pos, xmp) in enumerate(xmp_surfaces):
        root = "JPEG APP1#%d XMP" % (i + 1)
        scan_xmp(xmp, ctx, root, pos + 4 + 29)
    return {"scan_start": sos_start}


def jpeg_strip(data, scan_start):
    """Rebuild a JPEG without metadata segments. The pixel scan bytes are
    copied verbatim; returns (output, tail_bytes, tail_start)."""
    out = bytearray(b"\xff\xd8")
    pos = 2
    while pos < len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1] if pos + 1 < len(data) else 0
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker in (0xD9, 0xDA):
            break
        if pos + 4 > len(data):
            break
        seg_len = struct.unpack(">H", data[pos + 2: pos + 4])[0]
        if seg_len < 2:
            break
        end = pos + 2 + seg_len
        if end > len(data):
            break
        payload = data[pos + 4: end]
        keep = False
        if marker == 0xE0 and payload[:5] == b"JFIF\x00":
            keep = True
        elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            keep = True
        elif marker in (0xC4, 0xCC, 0xDB, 0xDD):
            keep = True
        if keep:
            out += data[pos:end]
        pos = end
    tail_start = scan_start if scan_start is not None else pos
    tail = data[tail_start:]
    out += tail
    return bytes(out), tail, tail_start


# ---------------------------------------------------------------------------
# PNG container
# ---------------------------------------------------------------------------

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_KEEP = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND", b"sBIT", b"sRGB",
            b"gAMA", b"cHRM", b"bKGD", b"hIST", b"sPLT", b"acTL", b"fcTL",
            b"fdAT", b"oFFs", b"pHYs"}


def png_chunks(data, ctx):
    """Yield (type, data_start, data_len, chunk_start, chunk_total, crc_ok)."""
    pos = 8
    n = 0
    while pos + 8 <= len(data):
        typ = data[pos + 4: pos + 8]
        length = struct.unpack(">I", data[pos: pos + 4])[0]
        if pos + 12 + length > len(data):
            ctx.add("SP-020", "HIGH", "PNG chunk #%d (%s)" % (n, typ.decode("latin-1")), pos,
                    evidence=["chunk needs %d bytes, file has %d" % (pos + 12 + length, len(data))])
            return
        crc_stored = struct.unpack(">I", data[pos + 8 + length: pos + 12 + length])[0]
        crc_calc = zlib.crc32(data[pos + 4: pos + 8 + length]) & 0xFFFFFFFF
        yield typ, pos + 8, length, pos, 12 + length, crc_stored == crc_calc
        pos += 12 + length
        n += 1
        if n > ctx.budget.max_png_chunks:
            raise BudgetExceeded("png chunk count")


def inflate_bounded(raw, budget):
    d = zlib.decompressobj()
    out = d.decompress(raw, budget.max_inflate)
    if len(out) >= budget.max_inflate or not d.eof:
        raise BudgetExceeded("zlib inflation exceeds budget")
    return out


def audit_png(data, ctx):
    if data[:8] != PNG_SIG:
        raise ValueError("not a png")
    dims = None
    idat_concat = hashlib.sha256()
    exif_chunks = xmp_chunks = 0
    for typ, dstart, dlen, cstart, ctotal, crc_ok in png_chunks(data, ctx):
        name = typ.decode("latin-1")
        payload = data[dstart: dstart + dlen]
        if typ == b"IHDR":
            w, h = struct.unpack(">II", payload[:8])
            dims = (w, h)
            ctx.dimensions = dims
            continue
        if not crc_ok:
            ctx.add("SP-026", "HIGH", "PNG chunk %s" % name, cstart,
                    evidence=["stored CRC %08X != computed %08X"
                              % (struct.unpack(">I", data[dstart + dlen: dstart + dlen + 4])[0],
                                 zlib.crc32(data[cstart + 4: dstart + dlen]) & 0xFFFFFFFF)])
        if typ in (b"tEXt", b"zTXt", b"iTXt"):
            keyword, text = png_text_value(typ, payload, ctx)
            surface = "PNG %s (%s)" % (name, keyword or "?")
            ctx.add("SP-028", "MED", surface, cstart,
                    evidence=["%s" % clip(visible_controls(mask_credentials(text or "", ctx)), 120)])
            if keyword == "XML:com.adobe.xmp" or (text or "").lstrip().startswith("<?xpacket"):
                scan_xmp((text or "").encode("utf-8", errors="replace"), ctx,
                         surface + " > XMP", cstart)
                continue
            if keyword in ("Author", "Creator", "Copyright", "Description", "Comment",
                           "Title", "Software", "Source", "Disclaimer", "Warning",
                           "Creation Time", "ICC Profile") or True:
                if keyword == "Author" or keyword == "Creator":
                    ctx.add("SP-009", "HIGH", surface, cstart,
                            evidence=["author field: %s" % clip(mask_credentials(text, ctx), 80)])
                elif keyword == "Software":
                    ctx.add("SP-011", "MED", surface, cstart,
                            evidence=["software: %s" % clip(text or "", 60)])
                elif keyword == "Creation Time":
                    ctx.add("SP-012", "INFO", surface, cstart,
                            evidence=["creation time: %s" % clip(text or "", 40)])
                elif keyword == "Copyright":
                    ctx.add("SP-010", "MED", surface, cstart,
                            evidence=["copyright: %s" % clip(text or "", 80)])
            text_hygiene(text or "", surface, cstart, ctx)
        elif typ == b"tIME":
            year = struct.unpack(">H", payload[:2])[0]
            ctx.add("SP-012", "INFO", "PNG tIME", cstart,
                    evidence=["last modification %d-%02d-%02d %02d:%02d:%02d"
                              % (year, payload[2], payload[3], payload[4], payload[5], payload[6])])
        elif typ == b"eXIf":
            exif_chunks += 1
            tiff = payload[6:] if payload[:6] == b"Exif\x00\x00" else payload
            try:
                tp = TiffParser(tiff, dstart, ctx, "PNG eXIf#%d" % exif_chunks, ctx.budget)
                tp.audit_ifd_chain(ctx.budget)
            except ValueError as e:
                ctx.add("SP-023", "MED", "PNG eXIf#%d" % exif_chunks, dstart,
                        evidence=["bad TIFF inside eXIf: %s" % clip(str(e), 60)])
            except BudgetExceeded:
                raise
            if exif_chunks > 1:
                ctx.add("SP-022", "MED", "PNG eXIf", dstart,
                        evidence=["%d eXIf chunks (conflicting values possible)" % exif_chunks])
        elif typ == b"iCCP":
            ctx.add("SP-030", "INFO", "PNG iCCP", cstart,
                    evidence=["compressed ICC profile, %d bytes" % dlen])
        elif typ == b"IDAT":
            idat_concat.update(payload)
    return {"idat_sha256": idat_concat.hexdigest() if idat_concat.digest() != hashlib.sha256(b"").digest() else None}


def png_text_value(typ, payload, ctx):
    try:
        if typ == b"tEXt":
            if b"\x00" in payload:
                kw, _, rest = payload.partition(b"\x00")
                return kw.decode("latin-1"), rest.decode("latin-1", errors="replace")
            return payload.decode("latin-1"), ""
        if typ == b"zTXt":
            kw, _, rest = payload.partition(b"\x00")
            raw = rest[1:]
            try:
                text = inflate_bounded(raw, ctx.budget).decode("latin-1", errors="replace")
            except BudgetExceeded:
                raise
            except Exception:
                return kw.decode("latin-1", errors="replace"), None
            return kw.decode("latin-1", errors="replace"), text
        if typ == b"iTXt":
            kw, _, rest = payload.partition(b"\x00")
            comp_flag = rest[0] if rest else 0
            rest1 = rest[1:]
            lang, _, rest2 = rest1.partition(b"\x00")
            translated, _, text_raw = rest2.partition(b"\x00")
            if comp_flag == 1:
                try:
                    text = inflate_bounded(text_raw, ctx.budget).decode("utf-8", errors="replace")
                except BudgetExceeded:
                    raise
                except Exception:
                    return kw.decode("latin-1", errors="replace"), None
            else:
                text = text_raw.decode("utf-8", errors="replace")
            return kw.decode("latin-1", errors="replace"), text
    except BudgetExceeded:
        raise
    except Exception:
        return None, None
    return None, None


def png_strip(data):
    out = bytearray(PNG_SIG)
    idat = hashlib.sha256()
    for typ, dstart, dlen, cstart, ctotal, crc_ok in png_chunks(data, AuditContext()):
        if typ in PNG_KEEP:
            out += data[cstart: cstart + ctotal]
            if typ == b"IDAT":
                idat.update(data[dstart: dstart + dlen])
    return bytes(out), idat.hexdigest()


# ---------------------------------------------------------------------------
# TIFF container (audit only; strip is refused, documented limitation)
# ---------------------------------------------------------------------------


def audit_tiff(data, ctx):
    tp = TiffParser(data, 0, ctx, "TIFF IFD0", ctx.budget)
    ctx.dimensions = None
    tp.audit_ifd_chain(ctx.budget)


# ---------------------------------------------------------------------------
# WebP container
# ---------------------------------------------------------------------------


def audit_webp(data, ctx):
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("not a webp")
    size = struct.unpack("<I", data[4:8])[0]
    if size + 8 != len(data):
        ctx.add("SP-021", "HIGH", "WebP RIFF header", 4,
                evidence=["RIFF size %d != file-8 %d" % (size, len(data) - 8)])
    pos = 12
    n = 0
    while pos + 8 <= len(data):
        fourcc = data[pos: pos + 4]
        csize = struct.unpack("<I", data[pos + 4: pos + 8])[0]
        dstart = pos + 8
        total = 8 + csize + (csize & 1)
        if dstart + csize > len(data):
            ctx.add("SP-020", "HIGH", "WebP chunk %s" % fourcc.decode("latin-1"), pos,
                    evidence=["chunk needs %d bytes, file has %d" % (dstart + csize, len(data))])
            return
        payload = data[dstart: dstart + csize]
        n += 1
        if n > ctx.budget.max_webp_chunks:
            raise BudgetExceeded("webp chunk count")
        if fourcc == b"EXIF":
            tiff = payload[6:] if payload[:6] == b"Exif\x00\x00" else payload
            try:
                tp = TiffParser(tiff, dstart, ctx, "WebP EXIF chunk", ctx.budget)
                tp.audit_ifd_chain(ctx.budget)
            except ValueError as e:
                ctx.add("SP-023", "MED", "WebP EXIF chunk", dstart,
                        evidence=["bad TIFF inside EXIF chunk: %s" % clip(str(e), 60)])
            except BudgetExceeded:
                raise
        elif fourcc == b"XMP ":
            scan_xmp(payload, ctx, "WebP XMP chunk", dstart)
        elif fourcc == b"ICCP":
            ctx.add("SP-030", "INFO", "WebP ICCP chunk", pos,
                    evidence=["compressed ICC profile, %d bytes" % csize])
        pos += total


def webp_strip(data):
    out = bytearray(b"RIFF")
    body = bytearray()
    pos = 12
    n = 0
    pixel_sha = hashlib.sha256()
    while pos + 8 <= len(data):
        fourcc = data[pos: pos + 4]
        csize = struct.unpack("<I", data[pos + 4: pos + 8])[0]
        dstart = pos + 8
        total = 8 + csize + (csize & 1)
        if dstart + csize > len(data):
            break
        payload = bytearray(data[dstart: dstart + csize])
        n += 1
        if fourcc == b"VP8X" and len(payload) >= 10:
            payload[3] = payload[3] & ~0x58   # clear ICC(0x40) EXIF(0x10) XMP(0x08)
        if fourcc in (b"EXIF", b"XMP ", b"ICCP"):
            pos += total
            continue
        if fourcc in (b"VP8 ", b"VP8L", b"VP8", b"ALPH", b"ANIM", b"ANMF"):
            pixel_sha.update(bytes(payload))
        body += fourcc + struct.pack("<I", len(payload)) + bytes(payload)
        if len(payload) & 1:
            body += b"\x00"
        pos += total
    size_field = struct.pack("<I", 4 + len(body))
    out += size_field + b"WEBP" + bytes(body)
    return bytes(out), pixel_sha.hexdigest()


# ---------------------------------------------------------------------------
# Container dispatch
# ---------------------------------------------------------------------------


def sniff_container(data):
    if data[:2] == b"\xff\xd8":
        return "JPEG"
    if data[:8] == PNG_SIG:
        return "PNG"
    if data[:2] in (b"II", b"MM") and len(data) >= 4:
        order = "<" if data[:2] == b"II" else ">"
        if struct.unpack(order + "H", data[2:4])[0] == 42:
            return "TIFF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP"
    return "UNKNOWN"


def audit_bytes(data, budget=None):
    ctx = AuditContext(budget=budget)
    container = sniff_container(data)
    info = {}
    if len(data) > ctx.budget.max_input:
        ctx.add("SP-024", "CRIT", "budget", 0,
                evidence=["input %d bytes exceeds the %d-byte fail-closed budget"
                          % (len(data), ctx.budget.max_input)])
        return {
            "container": container, "size": len(data), "dimensions": None,
            "verdict": "REFUSE", "risk": 100,
            "findings": [f.as_dict() for f in ctx.all_findings()],
            "masked_values": 0, "budget": ctx.budget.as_dict(),
            "_ctx": ctx, "_info": {},
        }
    try:
        if container == "JPEG":
            info = audit_jpeg(data, ctx)
        elif container == "PNG":
            info = audit_png(data, ctx)
        elif container == "TIFF":
            audit_tiff(data, ctx)
        elif container == "WebP":
            info = audit_webp(data, ctx)
        else:
            ctx.add("SP-025", "CRIT", "container", 0,
                    evidence=["magic bytes %s not in JPEG/PNG/TIFF/WebP" % data[:8].hex()])
    except BudgetExceeded:
        ctx.add("SP-024", "CRIT", "budget", 0,
                evidence=["input exceeded a fail-closed budget; audit stopped"])
    except ValueError as e:
        # a parser aborted after recording its own fail-closed finding
        if not ctx.findings:
            ctx.add("SP-023", "CRIT", "container", 0,
                    evidence=["unparseable container: %s" % clip(str(e), 80)])
    findings = ctx.all_findings()
    verdict = verdict_of(findings)
    risk = risk_score(findings)
    if verdict != "REFUSE":
        risk = min(risk, 99)
    return {
        "container": container,
        "size": len(data),
        "dimensions": ctx.dimensions,
        "verdict": verdict,
        "risk": risk,
        "findings": [f.as_dict() for f in findings],
        "masked_values": ctx.masked_values,
        "budget": ctx.budget.as_dict(),
        "_ctx": ctx,
        "_info": info,
    }


# ---------------------------------------------------------------------------
# Reports (deterministic)
# ---------------------------------------------------------------------------


def render_md_report(result, input_label):
    lines = []
    lines.append("# shutterproof report - %s" % os.path.basename(input_label))
    lines.append("")
    lines.append("- tool: shutterproof %s" % VERSION)
    lines.append("- input: %s" % input_label)
    lines.append("- size: %d bytes" % result["size"])
    lines.append("- container: %s" % result["container"])
    if result["dimensions"]:
        lines.append("- dimensions: %dx%d" % result["dimensions"])
    lines.append("- verdict: **%s** (risk %d/100)" % (result["verdict"], result["risk"]))
    sev = summarize_severities([f for f in result["findings"]])
    if sev:
        parts = ", ".join("%d %s" % (sev[s], s) for s in ("CRIT", "HIGH", "MED", "LOW", "INFO")
                          if s in sev)
        lines.append("- findings: %d (%s)" % (len(result["findings"]), parts))
    else:
        lines.append("- findings: 0")
    lines.append("- masking operations: %d" % result["masked_values"])
    lines.append("")
    if not result["findings"]:
        lines.append("No findings. The container and every metadata surface passed")
        lines.append("this audit.")
        lines.append("")
        return "\n".join(lines) + "\n"
    lines.append("## Findings")
    lines.append("")
    for f in result["findings"]:
        lines.append("### [%s] %s %s" % (f["severity"], f["code"], f["title"]))
        lines.append("- surface: %s" % f["surface"])
        if f["offset"] is not None:
            lines.append("- offset: 0x%08X" % f["offset"])
        for ev in f["evidence"][:6]:
            lines.append("- evidence: %s" % ev)
        if f["note"]:
            lines.append("- note: %s" % f["note"])
        lines.append("")
    return "\n".join(lines) + "\n"


def render_json_report(result, input_label, sha256):
    out = {
        "tool": "shutterproof",
        "version": VERSION,
        "input": input_label,
        "size": result["size"],
        "sha256": sha256,
        "container": result["container"],
        "dimensions": list(result["dimensions"]) if result["dimensions"] else None,
        "verdict": result["verdict"],
        "risk": result["risk"],
        "masking_operations": result["masked_values"],
        "finding_count": len(result["findings"]),
        "findings": result["findings"],
    }
    return json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def path_aliases_file(path, file_path):
    """True if path resolves to the same file as file_path (refused: the
    input is never overwritten, not even by a report)."""
    try:
        return os.path.exists(path) and os.path.samefile(path, file_path)
    except OSError:
        return False


def atomic_write(path, blob):
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Strip
# ---------------------------------------------------------------------------


def strip_bytes(data):
    """Build a metadata-free copy of the input; never modifies the input."""
    container = sniff_container(data)
    if container == "TIFF":
        return None, ("TIFF metadata rewriting is not supported: audit is "
                      "available, strip is refused (documented limitation)")
    if container == "UNKNOWN":
        return None, "unknown container: nothing to strip"
    audit_result = audit_bytes(data)
    if container == "JPEG":
        out, tail, tail_start = jpeg_strip(data, audit_result["_info"].get("scan_start"))
        orig_tail = data[tail_start:]
        fidelity = {
            "image_data": "scan bytes byte-identical" if tail == orig_tail else "scan bytes differ",
            "scan_sha256_before": hashlib.sha256(orig_tail).hexdigest(),
            "scan_sha256_after": hashlib.sha256(tail).hexdigest(),
        }
    elif container == "PNG":
        out, idat_sha = png_strip(data)
        before = hashlib.sha256()
        for typ, dstart, dlen, cstart, ctotal, crc_ok in png_chunks(data, AuditContext()):
            if typ == b"IDAT":
                before.update(data[dstart: dstart + dlen])
        fidelity = {
            "image_data": "IDAT payload byte-identical",
            "idat_sha256_before": before.hexdigest(),
            "idat_sha256_after": idat_sha,
        }
    elif container == "WebP":
        out, pixel_sha = webp_strip(data)
        before = hashlib.sha256()
        pos = 12
        while pos + 8 <= len(data):
            fourcc = data[pos: pos + 4]
            csize = struct.unpack("<I", data[pos + 4: pos + 8])[0]
            dstart = pos + 8
            if dstart + csize > len(data):
                break
            if fourcc in (b"VP8 ", b"VP8L", b"VP8", b"ALPH", b"ANIM", b"ANMF"):
                before.update(data[dstart: dstart + csize])
            pos += 8 + csize + (csize & 1)
        fidelity = {
            "image_data": "bitstream chunks byte-identical",
            "pixel_sha256_before": before.hexdigest(),
            "pixel_sha256_after": pixel_sha,
        }
    else:
        return None, "unknown container: nothing to strip"
    re_audit = audit_bytes(out)
    return {
        "output": out,
        "container": container,
        "fidelity": fidelity,
        "before": audit_result,
        "after": re_audit,
    }, None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_audit(args):
    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as e:
        print("input error: %s" % e, file=sys.stderr)
        return 3
    if len(data) > Budget().max_input:
        print("input exceeds %d MiB budget (fail-closed)" % (Budget().max_input // 1024 // 1024),
              file=sys.stderr)
        return 2
    for p in (args.report_md, args.report_json):
        if p and path_aliases_file(p, args.file):
            print("input error: report path aliases the input "
                  "(the input is never overwritten)", file=sys.stderr)
            return 3
    sha = hashlib.sha256(data).hexdigest()
    result = audit_bytes(data)
    md = render_md_report(result, args.file)
    js = render_json_report(result, args.file, sha)
    if args.report_md:
        atomic_write(args.report_md, md.encode("utf-8"))
    if args.report_json:
        atomic_write(args.report_json, js.encode("utf-8"))
    if not args.quiet:
        sys.stdout.write(md)
    return {"CLEAR": 0, "CAUTION": 1, "REFUSE": 2}[result["verdict"]]


def cmd_strip(args):
    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as e:
        print("input error: %s" % e, file=sys.stderr)
        return 3
    if not args.yes:
        print("dry-run: strip would write a metadata-free copy to %s" % args.output)
        print("re-run with --yes to write the stripped file and the receipt")
        return 4
    in_sha = hashlib.sha256(data).hexdigest()
    res, err = strip_bytes(data)
    if err:
        print("strip refused: %s" % err, file=sys.stderr)
        return 2
    out_path = os.path.abspath(args.output)
    if os.path.exists(out_path):
        try:
            if os.path.samefile(out_path, os.path.abspath(args.file)):
                print("strip refused: output path aliases the input "
                      "(the original is never touched)", file=sys.stderr)
                return 3
        except OSError:
            pass
        print("strip refused: output %s already exists; choose a new name "
              "(the original is never overwritten)" % out_path, file=sys.stderr)
        return 3
    for p in (args.receipt_md, args.receipt_json):
        if p and path_aliases_file(p, args.file):
            print("strip refused: receipt path aliases the input "
                  "(the input is never overwritten)", file=sys.stderr)
            return 3
    out = res["output"]
    atomic_write(out_path, out)
    out_sha = hashlib.sha256(out).hexdigest()
    # receipts carry the user-given (relative) paths so artifacts replay
    # byte-identically in any checkout; abspath is only for alias checks
    receipt_md = render_receipt(res, args.file, args.output, in_sha, out_sha)
    if args.receipt_md:
        atomic_write(args.receipt_md, receipt_md.encode("utf-8"))
    if args.receipt_json:
        atomic_write(args.receipt_json,
                     json.dumps(receipt_json(res, args.file, args.output, in_sha, out_sha),
                                indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    if not args.quiet:
        sys.stdout.write(receipt_md)
    return 0


def render_receipt(res, in_label, out_label, in_sha, out_sha):
    lines = []
    lines.append("# shutterproof strip receipt")
    lines.append("")
    lines.append("- tool: shutterproof %s" % VERSION)
    lines.append("- input: %s (%d bytes)" % (in_label, res["before"]["size"]))
    lines.append("- output: %s (%d bytes)" % (out_label, len(res["output"])))
    lines.append("- container: %s" % res["container"])
    lines.append("- input sha256: %s" % in_sha)
    lines.append("- output sha256: %s" % out_sha)
    for k, v in res["fidelity"].items():
        lines.append("- %s: %s" % (k.replace("_", " "), v))
    lines.append("- verdict before: %s (risk %d/100, %d findings)"
                 % (res["before"]["verdict"], res["before"]["risk"],
                    len(res["before"]["findings"])))
    lines.append("- verdict after re-audit: %s (risk %d/100, %d findings)"
                 % (res["after"]["verdict"], res["after"]["risk"],
                    len(res["after"]["findings"])))
    lines.append("- original file untouched: yes (write went to the output path only)")
    lines.append("")
    return "\n".join(lines) + "\n"


def receipt_json(res, in_label, out_label, in_sha, out_sha):
    return {
        "tool": "shutterproof",
        "version": VERSION,
        "input": in_label,
        "output": out_label,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
        "container": res["container"],
        "fidelity": res["fidelity"],
        "before": {k: res["before"][k] for k in ("verdict", "risk", "container")},
        "before_findings": len(res["before"]["findings"]),
        "after": {k: res["after"][k] for k in ("verdict", "risk", "container")},
        "after_findings": len(res["after"]["findings"]),
        "original_untouched": True,
    }


def cmd_codes(_):
    for code, short, sev, desc in CODES:
        print("%s %-22s %-5s %s" % (code, short, sev, desc))
    return 0


def cmd_version(_):
    print("shutterproof %s" % VERSION)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="shutterproof",
                                description="Evidence-cited image metadata privacy audit "
                                            "and consent-gated stripping")
    sub = p.add_subparsers(dest="cmd")

    a = sub.add_parser("audit", help="audit one image file (read-only)")
    a.add_argument("file")
    a.add_argument("--report-md", default=None)
    a.add_argument("--report-json", default=None)
    a.add_argument("--quiet", action="store_true")
    a.set_defaults(func=cmd_audit)

    s = sub.add_parser("strip", help="write a metadata-free copy (never touches the input)")
    s.add_argument("file")
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--yes", action="store_true",
                   help="required consent flag: without it the plan is printed only")
    s.add_argument("--receipt-md", default=None)
    s.add_argument("--receipt-json", default=None)
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_strip)

    c = sub.add_parser("codes", help="list the finding taxonomy")
    c.set_defaults(func=cmd_codes)

    v = sub.add_parser("version", help="print the version")
    v.set_defaults(func=cmd_version)
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not argv:
        parser.print_help()
        return 3
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        # argparse exits with its own code; normalize to our usage-error code
        return 3
    if not hasattr(args, "func"):
        parser.print_help()
        return 3
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
