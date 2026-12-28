"""JPEG container: segment walking, EXIF GPS/identity findings, XMP, COM,
duplicates, truncation, count lies and segment budgets."""

import struct
import unittest

import util
from util import sp, fixture, codes_of


def jpeg_with_app1(tiff):
    return (b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(tiff) + 2 + 6) +
            b"Exif\x00\x00" + tiff + b"\xff\xd9")


def jpeg_with_xmp(xmp):
    sig = b"http://ns.adobe.com/xap/1.0/\x00"
    return (b"\xff\xd8" + b"\xff\xe1" +
            struct.pack(">H", len(sig) + len(xmp) + 2) + sig + xmp + b"\xff\xd9")


class TestJpegBasics(unittest.TestCase):
    def test_clean_jpeg_clear(self):
        res = sp.audit_bytes(fixture("clean.jpg"))
        self.assertEqual(res["verdict"], "CLEAR")
        self.assertEqual(res["container"], "JPEG")
        self.assertEqual(res["dimensions"], (64, 48))

    def test_gps_jpeg_caution(self):
        res = sp.audit_bytes(fixture("gps.jpg"))
        self.assertEqual(res["verdict"], "CAUTION")
        codes = codes_of(res)
        for code in ("SP-001", "SP-002", "SP-003", "SP-004", "SP-005",
                     "SP-007", "SP-008", "SP-009", "SP-010", "SP-011", "SP-012"):
            self.assertIn(code, codes, code)

    def test_gps_coordinates_precision_reduced(self):
        res = sp.audit_bytes(fixture("gps.jpg"))
        text = sp.render_md_report(res, "x.jpg")
        self.assertIn("lat 40.75, lon -73.99", text)
        # full-precision value must not appear anywhere in the report
        self.assertNotIn("40.7499", text)

    def test_gps_serial_and_owner_evidence_masked_style(self):
        res = sp.audit_bytes(fixture("gps.jpg"))
        ev = [f for f in res["findings"] if f["code"] == "SP-008"]
        self.assertTrue(ev)
        self.assertIn("DF123456789", ev[0]["evidence"][0])

    def test_app1_not_tiff_flagged(self):
        blob = (b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", 2 + 6 + 4) +
                b"Exif\x00\x00" + b"XXXX" + b"\xff\xd9")
        res = sp.audit_bytes(blob)
        self.assertIn("SP-021", codes_of(res))

    def test_jfxx_thumbnail_flagged(self):
        payload = b"JFXX\x00\x10" + b"\x00" * 8
        blob = (b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", len(payload) + 2) +
                payload + b"\xff\xd9")
        res = sp.audit_bytes(blob)
        codes = codes_of(res)
        self.assertIn("SP-013", codes)
        self.assertIn("SP-014", codes)

    def test_icc_profile_flagged(self):
        payload = b"ICC_PROFILE\x00\x10" + b"\x00" * 8
        blob = (b"\xff\xd8" + b"\xff\xe2" + struct.pack(">H", len(payload) + 2) +
                payload + b"\xff\xd9")
        res = sp.audit_bytes(blob)
        self.assertIn("SP-030", codes_of(res))

    def test_segment_marker_garbage_flagged(self):
        blob = b"\xff\xd8" + b"\x12\x34" + b"\xff\xd9"
        res = sp.audit_bytes(blob)
        self.assertIn("SP-021", codes_of(res))


class TestJpegXmp(unittest.TestCase):
    def test_xmp_packet_findings(self):
        res = sp.audit_bytes(fixture("xmp.jpg"))
        codes = codes_of(res)
        for code in ("SP-006", "SP-009", "SP-010", "SP-011", "SP-016",
                     "SP-017", "SP-029"):
            self.assertIn(code, codes, code)

    def test_injection_is_inert_data(self):
        res = sp.audit_bytes(fixture("xmp.jpg"))
        # the injection text must never escalate the verdict beyond CAUTION
        self.assertEqual(res["verdict"], "CAUTION")

    def test_credential_never_in_report(self):
        res = sp.audit_bytes(fixture("xmp.jpg"))
        text = sp.render_md_report(res, "x.jpg")
        self.assertNotIn("ghp_0123456789abcdefghijklmnopqrstuv", text)  # foundry:ignore (fabricated test token, proves masking)
        self.assertIn("«masked:github-token»", text)


class TestJpegCom(unittest.TestCase):
    def test_com_comment_findings(self):
        res = sp.audit_bytes(fixture("inject.jpg"))
        codes = codes_of(res)
        self.assertIn("SP-016", codes)
        self.assertIn("SP-019", codes)
        self.assertIn("SP-028", codes)

    def test_com_injection_quoted_inert(self):
        res = sp.audit_bytes(fixture("inject.jpg"))
        inj = [f for f in res["findings"] if f["code"] == "SP-016"][0]
        joined = " ".join(inj["evidence"])
        self.assertIn("inert", joined)


class TestJpegStructure(unittest.TestCase):
    def test_duplicate_exif_surfaces(self):
        res = sp.audit_bytes(fixture("dup.jpg"))
        codes = codes_of(res)
        self.assertIn("SP-022", codes)
        self.assertEqual(codes.count("SP-001"), 2)

    def test_truncated_metadata_refuses(self):
        res = sp.audit_bytes(fixture("truncated.jpg"))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-020", codes_of(res))

    def test_count_lie_refuses(self):
        res = sp.audit_bytes(fixture("countlie.jpg"))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-023", codes_of(res))

    def test_segment_budget_fail_closed(self):
        data = fixture("gps.jpg")
        res = sp.audit_bytes(data, sp.Budget(max_jpeg_segments=1))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-024", codes_of(res))

    def test_thumbnail_second_gps_surface(self):
        res = sp.audit_bytes(fixture("thumbnail.jpg"))
        codes = codes_of(res)
        self.assertIn("SP-013", codes)
        self.assertEqual(codes.count("SP-001"), 2)
        text = sp.render_md_report(res, "t.jpg")
        self.assertIn("lat 51.52", text)


class TestJpegScanRegion(unittest.TestCase):
    def test_scan_region_identified(self):
        res = sp.audit_bytes(fixture("gps.jpg"))
        self.assertIsNotNone(res["_info"].get("scan_start"))


if __name__ == "__main__":
    unittest.main()
