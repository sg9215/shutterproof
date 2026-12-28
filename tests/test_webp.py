"""WebP container: RIFF walking, EXIF/XMP chunks, size lies, truncation and
the strip path (flag clearing + RIFF size recomputation)."""

import struct
import unittest

import util
from util import sp, fixture, codes_of


def webp_chunk(fourcc, payload):
    pad = b"\x00" if len(payload) & 1 else b""
    return fourcc + struct.pack("<I", len(payload)) + payload + pad


def webp_wrap(chunks, size_field=None):
    body = b"".join(chunks)
    size = 4 + len(body) if size_field is None else size_field
    return b"RIFF" + struct.pack("<I", size) + b"WEBP" + body


VP8L = webp_chunk(b"VP8L", b"\x2f\x00\x00\x10\x08\x54\x00\x00\xff")


class TestWebP(unittest.TestCase):
    def test_geotag_webp_audit(self):
        res = sp.audit_bytes(fixture("geotag.webp"))
        self.assertEqual(res["container"], "WebP")
        self.assertEqual(res["verdict"], "CAUTION")
        codes = codes_of(res)
        for code in ("SP-001", "SP-006", "SP-008", "SP-029"):
            self.assertIn(code, codes, code)
        text = sp.render_md_report(res, "g.webp")
        self.assertIn("lat 40.75, lon -73.99", text)

    def test_riff_size_lie_flagged(self):
        blob = webp_wrap([VP8L], size_field=9999)
        res = sp.audit_bytes(blob)
        self.assertIn("SP-021", codes_of(res))

    def test_truncated_chunk_flagged(self):
        good = webp_wrap([webp_chunk(b"EXIF", b"II\x2a\x00\x08\x00\x00\x00")])
        cut = good[: 20]
        res = sp.audit_bytes(cut)
        self.assertIn("SP-020", codes_of(res))

    def test_chunk_budget_fail_closed(self):
        chunks = [webp_chunk(b"VP8 ", b"\x00" * 8) for _ in range(8)]
        blob = webp_wrap(chunks)
        res = sp.audit_bytes(blob, sp.Budget(max_webp_chunks=2))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-024", codes_of(res))

    def test_not_a_webp(self):
        res = sp.audit_bytes(b"RIFFxxxxWXYZ" + b"\x00" * 16)
        self.assertEqual(res["container"], "UNKNOWN")
        self.assertEqual(res["verdict"], "REFUSE")

    def test_exif_chunk_with_prefix_ignored(self):
        tiff = fixture("gps.tif")
        blob = webp_wrap([webp_chunk(b"EXIF", b"Exif\x00\x00" + tiff), VP8L])
        res = sp.audit_bytes(blob)
        self.assertIn("SP-001", codes_of(res))


class TestWebPStrip(unittest.TestCase):
    def test_strip_drops_metadata(self):
        data = fixture("geotag.webp")
        out, err = sp.strip_bytes(data)
        self.assertIsNone(err)
        res = sp.audit_bytes(out["output"])
        self.assertEqual(res["verdict"], "CLEAR")
        self.assertEqual(res["container"], "WebP")

    def test_strip_clears_vp8x_flags(self):
        data = fixture("geotag.webp")
        out, _ = sp.strip_bytes(data)
        blob = out["output"]
        self.assertEqual(blob[12:16], b"VP8X")
        flags = blob[20]
        self.assertEqual(flags & 0x58, 0, "EXIF/XMP/ICC flag bits must be cleared")

    def test_strip_fixes_riff_size(self):
        data = fixture("geotag.webp")
        out, _ = sp.strip_bytes(data)
        blob = out["output"]
        size = struct.unpack("<I", blob[4:8])[0]
        self.assertEqual(size, len(blob) - 8)

    def test_strip_pixel_hash_equal(self):
        data = fixture("geotag.webp")
        out, _ = sp.strip_bytes(data)
        fid = out["fidelity"]
        self.assertEqual(fid["pixel_sha256_before"], fid["pixel_sha256_after"])

    def test_strip_idempotent(self):
        data = fixture("geotag.webp")
        out1, _ = sp.strip_bytes(data)
        out2, _ = sp.strip_bytes(out1["output"])
        self.assertEqual(out1["output"], out2["output"])


if __name__ == "__main__":
    unittest.main()
