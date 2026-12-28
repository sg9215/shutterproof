"""PNG container: chunk walking, textual metadata surfaces, eXIf geotags,
CRC lies, truncation and chunk/inflate budgets."""

import struct
import unittest
import zlib

import util
from util import sp, fixture, codes_of

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def chunk(typ, payload, crc=None):
    if crc is None:
        crc = zlib.crc32(typ + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + typ + payload + struct.pack(">I", crc)


def png(*chunks):
    return PNG_SIG + b"".join(chunks)


def header(w=1, h=1):
    return chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))


IDAT = chunk(b"IDAT", zlib.compress(b"\x00\x80", 0))
IEND = chunk(b"IEND", b"")


class TestPngBasics(unittest.TestCase):
    def test_clean_png_clear(self):
        res = sp.audit_bytes(fixture("clean.png"))
        self.assertEqual(res["verdict"], "CLEAR")
        self.assertEqual(res["container"], "PNG")
        self.assertEqual(res["dimensions"], (1, 1))

    def test_synthetic_text_author(self):
        blob = png(header(), chunk(b"tEXt", b"Author\x00Jason Adventurer"),
                   IDAT, IEND)
        res = sp.audit_bytes(blob)
        codes = codes_of(res)
        self.assertIn("SP-009", codes)
        self.assertIn("SP-028", codes)
        self.assertEqual(res["verdict"], "CAUTION")

    def test_synthetic_text_software_and_time(self):
        blob = png(header(),
                   chunk(b"tEXt", b"Software\x00editor 1.0"),
                   chunk(b"tIME", struct.pack(">HBBBBB", 2026, 3, 15, 10, 30, 0)),
                   IDAT, IEND)
        codes = codes_of(sp.audit_bytes(blob))
        self.assertIn("SP-011", codes)
        self.assertIn("SP-012", codes)

    def test_synthetic_text_copyright(self):
        blob = png(header(), chunk(b"tEXt", b"Copyright\x00(c) me"), IDAT, IEND)
        codes = codes_of(sp.audit_bytes(blob))
        self.assertIn("SP-010", codes)

    def test_ztxt_compressed_disclaimer(self):
        payload = b"Disclaimer\x00\x00" + zlib.compress(b"internal only, do not share", 0)
        blob = png(header(), chunk(b"zTXt", payload), IDAT, IEND)
        res = sp.audit_bytes(blob)
        codes = codes_of(res)
        self.assertIn("SP-028", codes)
        self.assertIn("internal only", sp.render_md_report(res, "p.png"))

    def test_itxt_xmp_geotag(self):
        xmp = (b"<x:xmpmeta><rdf:RDF><rdf:Description>"
               b"<exif:GPSLatitude>40,45.12N</exif:GPSLatitude>"
               b"<dc:creator>Jason Adventurer</dc:creator>"
               b"</rdf:Description></rdf:RDF></x:xmpmeta>")
        itxt = b"XML:com.adobe.xmp\x00\x00\x00en\x00en\x00" + xmp
        blob = png(header(), chunk(b"iTXt", itxt), IDAT, IEND)
        codes = codes_of(sp.audit_bytes(blob))
        self.assertIn("SP-029", codes)
        self.assertIn("SP-006", codes)
        self.assertIn("SP-009", codes)

    def test_exif_chunk_gps(self):
        import examples.build_fixtures as bf  # noqa: F401
        t = bf.ExifBuilder()
        t.ifd0 = [(0x010F, 2, 5, bf.ascii_value("Acme"))]
        t.gps = bf.gps_pack_nyc()
        blob = png(header(), chunk(b"eXIf", t.build()), IDAT, IEND)
        res = sp.audit_bytes(blob)
        codes = codes_of(res)
        self.assertIn("SP-001", codes)
        self.assertIn("SP-007", codes)

    def test_duplicate_exif_chunks(self):
        import examples.build_fixtures as bf
        t = bf.ExifBuilder()
        t.ifd0 = [(0x010F, 2, 5, bf.ascii_value("Acme"))]
        t.gps = bf.gps_pack_nyc()
        ex = chunk(b"eXIf", t.build())
        blob = png(header(), ex, ex, IDAT, IEND)
        codes = codes_of(sp.audit_bytes(blob))
        self.assertIn("SP-022", codes)


class TestPngIntegrity(unittest.TestCase):
    def test_crc_mismatch_flagged(self):
        bad = chunk(b"tEXt", b"Comment\x00hi", crc=0xDEADBEEF)
        blob = png(header(), bad, IDAT, IEND)
        res = sp.audit_bytes(blob)
        self.assertIn("SP-026", codes_of(res))
        self.assertEqual(res["verdict"], "CAUTION")

    def test_truncated_chunk_flagged(self):
        good = chunk(b"tEXt", b"Comment\x00hi")
        blob = png(header(), good[: 6], IDAT, IEND)
        res = sp.audit_bytes(blob)
        self.assertIn("SP-020", codes_of(res))

    def test_iccp_flagged(self):
        iccp = chunk(b"iCCP", b"name\x00\x00" + zlib.compress(b"\x00" * 64, 0))
        blob = png(header(), iccp, IDAT, IEND)
        self.assertIn("SP-030", codes_of(sp.audit_bytes(blob)))

    def test_chunk_budget_fail_closed(self):
        blob = fixture("meta.png")
        res = sp.audit_bytes(blob, sp.Budget(max_png_chunks=1))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-024", codes_of(res))

    def test_inflate_budget_fail_closed(self):
        # a zTXt that inflates past a deliberately tiny budget
        payload = b"Disclaimer\x00\x00" + zlib.compress(b"A" * 100000, 9)
        blob = png(header(), chunk(b"zTXt", payload), IDAT, IEND)
        res = sp.audit_bytes(blob, sp.Budget(max_inflate=1024))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-024", codes_of(res))

    def test_input_budget_fail_closed(self):
        blob = fixture("meta.png")
        res = sp.audit_bytes(blob, sp.Budget(max_input=10))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-024", codes_of(res))

    def test_not_a_png(self):
        res = sp.audit_bytes(b"\x89PNGxxxx")
        self.assertEqual(res["container"], "UNKNOWN")


class TestPngMetaFixture(unittest.TestCase):
    def test_meta_png_full_surface(self):
        res = sp.audit_bytes(fixture("meta.png"))
        codes = codes_of(res)
        for code in ("SP-001", "SP-006", "SP-009", "SP-010", "SP-011",
                     "SP-012", "SP-028", "SP-029"):
            self.assertIn(code, codes, code)
        self.assertEqual(res["verdict"], "CAUTION")
        self.assertEqual(res["dimensions"], (64, 48))


if __name__ == "__main__":
    unittest.main()
