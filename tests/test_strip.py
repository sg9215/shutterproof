"""Strip behavior: fidelity receipts, consent gating, alias refusal,
unsupported containers and re-audit honesty."""

import hashlib
import os
import tempfile
import unittest

import util
from util import sp, fixture, codes_of, run_cli


class TestJpegStrip(unittest.TestCase):
    def test_gps_jpg_strips_to_clear(self):
        data = fixture("gps.jpg")
        out, err = sp.strip_bytes(data)
        self.assertIsNone(err)
        self.assertEqual(out["before"]["verdict"], "CAUTION")
        self.assertEqual(out["after"]["verdict"], "CLEAR")
        self.assertEqual(out["after"]["findings"], [])

    def test_scan_bytes_identical(self):
        data = fixture("gps.jpg")
        out, _ = sp.strip_bytes(data)
        self.assertIn("byte-identical", out["fidelity"]["image_data"])
        self.assertEqual(out["fidelity"]["scan_sha256_before"],
                         out["fidelity"]["scan_sha256_after"])

    def test_jfif_and_sof_kept(self):
        data = fixture("gps.jpg")
        out, _ = sp.strip_bytes(data)
        blob = out["output"]
        self.assertIn(b"JFIF\x00", blob)          # structural APP0 kept
        self.assertTrue(blob.startswith(b"\xff\xd8"))
        self.assertIn(b"\xff\xc0", blob)           # SOF kept
        self.assertTrue(blob.endswith(b"\xff\xd9"))
        self.assertNotIn(b"Exif\x00\x00", blob)
        self.assertNotIn(b"adobe.com/xap", blob)

    def test_idempotent(self):
        data = fixture("gps.jpg")
        out1, _ = sp.strip_bytes(data)
        out2, _ = sp.strip_bytes(out1["output"])
        self.assertEqual(out1["output"], out2["output"])

    def test_thumbnail_gps_removed(self):
        data = fixture("thumbnail.jpg")
        out, _ = sp.strip_bytes(data)
        self.assertEqual(out["after"]["verdict"], "CLEAR")


class TestPngStrip(unittest.TestCase):
    def test_meta_png_strips_to_clear(self):
        data = fixture("meta.png")
        out, err = sp.strip_bytes(data)
        self.assertIsNone(err)
        self.assertEqual(out["before"]["verdict"], "CAUTION")
        self.assertEqual(out["after"]["verdict"], "CLEAR")

    def test_idat_payload_identical(self):
        data = fixture("meta.png")
        out, _ = sp.strip_bytes(data)
        self.assertEqual(out["fidelity"]["idat_sha256_before"],
                         out["fidelity"]["idat_sha256_after"])
        self.assertIn("byte-identical", out["fidelity"]["image_data"])

    def test_textual_chunks_gone_structure_kept(self):
        data = fixture("meta.png")
        out, _ = sp.strip_bytes(data)
        blob = out["output"]
        self.assertNotIn(b"tEXt", blob)
        self.assertNotIn(b"iTXt", blob)
        self.assertNotIn(b"zTXt", blob)
        self.assertNotIn(b"eXIf", blob)
        self.assertNotIn(b"tIME", blob)
        self.assertTrue(blob.startswith(b"\x89PNG"))
        self.assertIn(b"IDAT", blob)
        # IEND is the final chunk: type string present, followed by its CRC
        self.assertIn(b"IEND", blob)
        import struct as _s
        import zlib as _z
        crc = _s.pack(">I", _z.crc32(b"IEND") & 0xFFFFFFFF)
        self.assertTrue(blob.endswith(b"IEND" + crc))

    def test_badcrc_reaudit_honest(self):
        """A CRC-lie in the image data survives the strip: the receipt must
        say CLEAR only if it is true; here SP-026 remains (the corrupt chunk
        is kept structural IDAT? no - the corrupt chunk is a tEXt and is
        dropped; craft one where the bad-CRC chunk is IDAT)."""
        import struct
        import zlib
        bad_idat = (struct.pack(">I", 2) + b"IDAT" + b"\x00\x80" +
                    struct.pack(">I", 0xDEADBEEF))
        blob = (b"\x89PNG\r\n\x1a\n" +
                struct.pack(">I", 13) + b"IHDR" +
                struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0) +
                struct.pack(">I", zlib.crc32(b"IHDR" + struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) & 0xFFFFFFFF) +
                bad_idat +
                struct.pack(">I", 0) + b"IEND" + struct.pack(">I", 0))
        out, err = sp.strip_bytes(blob)
        self.assertIsNone(err)
        # IDAT is kept (image data) so the CRC lie persists and the
        # re-audit verdict must honestly remain CAUTION
        self.assertEqual(out["after"]["verdict"], "CAUTION")
        self.assertIn("SP-026", [f["code"] for f in out["after"]["findings"]])

    def test_idempotent(self):
        data = fixture("meta.png")
        out1, _ = sp.strip_bytes(data)
        out2, _ = sp.strip_bytes(out1["output"])
        self.assertEqual(out1["output"], out2["output"])


class TestStripRefusals(unittest.TestCase):
    def test_tiff_strip_refused(self):
        out, err = sp.strip_bytes(fixture("gps.tif"))
        self.assertIsNone(out)
        self.assertIn("not supported", err)

    def test_unknown_strip_refused(self):
        out, err = sp.strip_bytes(fixture("unknown.dat"))
        self.assertIsNone(out)
        self.assertIn("unknown container", err)

    def test_output_aliasing_input_refused(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "gps.jpg")
            with open(src, "wb") as fh:
                fh.write(fixture("gps.jpg"))
            rc, _, err = run_cli(["strip", src, "-o", src, "--yes"])
            self.assertEqual(rc, 3)
            self.assertIn("aliases the input", err)
            # the input must be untouched
            with open(src, "rb") as fh:
                self.assertEqual(fh.read(), fixture("gps.jpg"))

    def test_existing_output_refused(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "gps.jpg")
            out = os.path.join(td, "out.jpg")
            with open(src, "wb") as fh:
                fh.write(fixture("gps.jpg"))
            with open(out, "wb") as fh:
                fh.write(b"existing artifact")
            rc, _, err = run_cli(["strip", src, "-o", out, "--yes"])
            self.assertEqual(rc, 3)
            self.assertIn("already exists", err)
            with open(out, "rb") as fh:
                self.assertEqual(fh.read(), b"existing artifact")

    def test_consent_required(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "gps.jpg")
            out = os.path.join(td, "out.jpg")
            with open(src, "wb") as fh:
                fh.write(fixture("gps.jpg"))
            rc, out_text, _ = run_cli(["strip", src, "-o", out])
            self.assertEqual(rc, 4)
            self.assertIn("dry-run", out_text)
            self.assertFalse(os.path.exists(out))

    def test_strip_writes_receipts(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "gps.jpg")
            out = os.path.join(td, "out.jpg")
            rmd = os.path.join(td, "r.md")
            rjs = os.path.join(td, "r.json")
            with open(src, "wb") as fh:
                fh.write(fixture("gps.jpg"))
            rc, _, _ = run_cli(["strip", src, "-o", out, "--yes",
                                 "--receipt-md", rmd, "--receipt-json", rjs])
            self.assertEqual(rc, 0)
            with open(rmd) as fh:
                text = fh.read()
            self.assertIn("strip receipt", text)
            self.assertIn("verdict after re-audit: CLEAR", text)
            self.assertIn("original file untouched: yes", text)
            with open(rjs) as fh:
                meta = util.json.load(fh)
            self.assertEqual(meta["after"]["verdict"], "CLEAR")
            self.assertTrue(meta["original_untouched"])


class TestStripReceiptContent(unittest.TestCase):
    def test_receipt_fields(self):
        data = fixture("gps.jpg")
        res, _ = sp.strip_bytes(data)
        receipt = sp.render_receipt(res, "gps.jpg", "gps.stripped.jpg",
                                    "a" * 64, "b" * 64)
        self.assertIn("input sha256", receipt)
        self.assertIn("output sha256", receipt)
        self.assertIn("scan bytes byte-identical", receipt)
        self.assertIn("verdict before: CAUTION", receipt)
        self.assertIn("verdict after re-audit: CLEAR", receipt)

    def test_receipt_json_fields(self):
        data = fixture("gps.jpg")
        res, _ = sp.strip_bytes(data)
        meta = sp.receipt_json(res, "gps.jpg", "gps.stripped.jpg",
                               "a" * 64, "b" * 64)
        self.assertEqual(meta["container"], "JPEG")
        self.assertEqual(meta["after"]["verdict"], "CLEAR")
        self.assertTrue(meta["original_untouched"])


if __name__ == "__main__":
    unittest.main()
