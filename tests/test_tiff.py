"""TIFF container: direct IFD audits, endianness, chain/depth budgets."""

import struct
import unittest

import util
from util import sp, fixture, codes_of

sys_path = None


def big_endian_gps_tiff():
    """An MM-order TIFF with a GPS sub-IFD."""
    # header: MM, magic 42, IFD0 at 8
    # IFD0: 1 entry (Artist) + GPS pointer; GPS IFD after; values last
    ifd0_off = 8
    n0 = 2
    ifd0_sz = 2 + 12 * n0 + 4
    gps_off = 8 + ifd0_sz
    lat = struct.pack(">IIIIII", 51, 1, 30, 1, 0, 1)
    lon = struct.pack(">IIIIII", 0, 1, 7, 1, 3000, 100)
    vals_off = gps_off + (2 + 12 * 4 + 4)
    blob = bytearray(b"MM\x00\x2a" + struct.pack(">I", ifd0_off))
    # IFD0: Artist (typ2, count 5, offset) + GPSIFDPointer (typ4 inline)
    blob += struct.pack(">H", n0)
    blob += struct.pack(">HHI", 0x013B, 2, 5) + struct.pack(">I", vals_off)
    blob += struct.pack(">HHI", 0x8825, 4, 1) + struct.pack(">I", gps_off)
    blob += struct.pack(">I", 0)
    # GPS IFD: 4 entries (latref, lat, lonref, lon)
    blob += struct.pack(">H", 4)
    blob += struct.pack(">HHI", 0x0001, 2, 2) + b"N\x00\x00\x00"
    blob += struct.pack(">HHI", 0x0002, 5, 3) + struct.pack(">I", vals_off + 6)
    blob += struct.pack(">HHI", 0x0003, 2, 2) + b"E\x00\x00\x00"
    blob += struct.pack(">HHI", 0x0004, 5, 3) + struct.pack(">I", vals_off + 6 + 24)
    blob += struct.pack(">I", 0)
    blob += b"Janet\x00" + lat + lon
    return bytes(blob)


class TestTiff(unittest.TestCase):
    def test_gps_tif_audit(self):
        res = sp.audit_bytes(fixture("gps.tif"))
        self.assertEqual(res["container"], "TIFF")
        self.assertEqual(res["verdict"], "CAUTION")
        codes = codes_of(res)
        self.assertIn("SP-001", codes)
        self.assertIn("SP-009", codes)
        self.assertIn("SP-011", codes)
        text = sp.render_md_report(res, "gps.tif")
        self.assertIn("lat 40.75, lon -73.99", text)

    def test_big_endian_gps(self):
        res = sp.audit_bytes(big_endian_gps_tiff())
        self.assertEqual(res["container"], "TIFF")
        codes = codes_of(res)
        self.assertIn("SP-001", codes)
        self.assertIn("SP-009", codes)
        # 51.5 N, 0.12 E
        text = sp.render_md_report(res, "mm.tif")
        self.assertIn("lat 51.50, lon 0.12", text)

    def test_bad_magic_refuses(self):
        blob = b"II\x2b\x00\x08\x00\x00\x00"
        res = sp.audit_bytes(blob)
        self.assertEqual(res["verdict"], "REFUSE")

    def test_ifd_chain_budget_fail_closed(self):
        # IFD0 -> IFD1 -> IFD2 -> ... self-referencing chain
        # craft: IFD0 with 0 entries pointing to itself repeatedly
        blob = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
        blob += struct.pack("<H", 0) + struct.pack("<I", 8)  # IFD0 at 8 -> itself
        res = sp.audit_bytes(bytes(blob), sp.Budget(max_ifd_chain=3))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-027", codes_of(res))

    def test_subifd_depth_budget_fail_closed(self):
        # IFD0 with ExifIFDPointer pointing at IFD0 itself -> infinite nesting
        blob = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
        blob += struct.pack("<H", 1)
        blob += struct.pack("<HHI", 0x8769, 4, 1) + struct.pack("<I", 8)
        blob += struct.pack("<I", 0)
        res = sp.audit_bytes(bytes(blob), sp.Budget(max_subifd_depth=2))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-027", codes_of(res))

    def test_entry_count_lie_refuses(self):
        blob = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
        blob += struct.pack("<H", 0x7FFF)
        res = sp.audit_bytes(bytes(blob))
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertIn("SP-023", codes_of(res))

    def test_ifd_offset_past_end(self):
        blob = bytearray(b"II\x2a\x00" + struct.pack("<I", 0xFFFF))
        blob += struct.pack("<H", 0)
        res = sp.audit_bytes(bytes(blob))
        self.assertEqual(res["verdict"], "REFUSE")


if __name__ == "__main__":
    unittest.main()
