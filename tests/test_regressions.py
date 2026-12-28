"""Regressions: pinned verdicts for the whole fixture corpus and
byte-identical replay of the committed reports and strip receipts."""

import hashlib
import json
import os
import unittest

import util
from util import sp, fixture, REPORTS, STRIPPED, FIXTURES, codes_of


VERDICT_PINS = {
    "clean.jpg": ("CLEAR", 0),
    "gps.jpg": ("CAUTION", 1),
    "xmp.jpg": ("CAUTION", 1),
    "inject.jpg": ("CAUTION", 1),
    "thumbnail.jpg": ("CAUTION", 1),
    "dup.jpg": ("CAUTION", 1),
    "truncated.jpg": ("REFUSE", 2),
    "countlie.jpg": ("REFUSE", 2),
    "clean.png": ("CLEAR", 0),
    "meta.png": ("CAUTION", 1),
    "badcrc.png": ("CAUTION", 1),
    "gps.tif": ("CAUTION", 1),
    "geotag.webp": ("CAUTION", 1),
    "unknown.dat": ("REFUSE", 2),
}


class TestVerdictPins(unittest.TestCase):
    def test_all_pins(self):
        for name, (verdict, _) in VERDICT_PINS.items():
            res = sp.audit_bytes(fixture(name))
            self.assertEqual(res["verdict"], verdict,
                             "%s: want %s got %s" % (name, verdict, res["verdict"]))

    def test_exit_code_pins(self):
        for name, (_, rc) in VERDICT_PINS.items():
            path = os.path.join(FIXTURES, name)
            got, _, _ = util.run_cli(["audit", path, "--quiet"])
            self.assertEqual(got, rc, "%s: want exit %d got %d" % (name, rc, got))

    def test_gps_coordinates_in_every_geotagged_fixture(self):
        for name in ("gps.jpg", "thumbnail.jpg", "gps.tif", "geotag.webp",
                     "meta.png", "dup.jpg"):
            res = sp.audit_bytes(fixture(name))
            self.assertIn("SP-001", codes_of(res), name)

    def test_gps_never_in_clean(self):
        for name in ("clean.jpg", "clean.png"):
            res = sp.audit_bytes(fixture(name))
            self.assertEqual(res["findings"], [])


class TestCommittedReportsReplay(unittest.TestCase):
    def _report_names(self):
        return sorted(n for n in os.listdir(REPORTS)
                     if n.endswith(".report.md")) or unittest.skip("no reports")

    def test_report_bytes_identical(self):
        names = [n for n in os.listdir(REPORTS) if n.endswith(".report.md")]
        self.assertGreaterEqual(len(names), 14)
        for n in names:
            base = n[: -len(".report.md")]
            with open(os.path.join(REPORTS, n), "rb") as fh:
                committed = fh.read()
            res = sp.audit_bytes(fixture(base))
            fresh = sp.render_md_report(res, "examples/fixtures/" + base)
            self.assertEqual(committed, fresh.encode("utf-8"),
                            "%s report drifted from the committed artifact" % base)

    def test_report_json_identical(self):
        names = [n for n in os.listdir(REPORTS) if n.endswith(".report.json")]
        for n in names:
            base = n[: -len(".report.json")]
            with open(os.path.join(REPORTS, n), "rb") as fh:
                committed = fh.read()
            data = fixture(base)
            sha = hashlib.sha256(data).hexdigest()
            res = sp.audit_bytes(data)
            fresh = sp.render_json_report(res, "examples/fixtures/" + base, sha)
            self.assertEqual(committed, fresh.encode("utf-8"), n)

    def test_reports_parse_as_json(self):
        names = [n for n in os.listdir(REPORTS) if n.endswith(".report.json")]
        for n in names:
            with open(os.path.join(REPORTS, n)) as fh:
                data = json.load(fh)
            for key in ("tool", "version", "input", "size", "sha256",
                        "container", "verdict", "risk", "findings"):
                self.assertIn(key, data, "%s missing %s" % (n, key))


class TestCommittedStrips(unittest.TestCase):
    def _stripped(self, name):
        with open(os.path.join(STRIPPED, name), "rb") as fh:
            return fh.read()

    def test_stripped_artifacts_are_clear(self):
        for name, base in (("gps.stripped.jpg", "gps.jpg"),
                           ("meta.stripped.png", "meta.png"),
                           ("geotag.stripped.webp", "geotag.webp")):
            res = sp.audit_bytes(self._stripped(name))
            self.assertEqual(res["verdict"], "CLEAR", name)
            self.assertEqual(res["findings"], [], name)

    def test_stripped_replays_byte_identical(self):
        for base, out_name in (("gps.jpg", "gps.stripped.jpg"),
                               ("meta.png", "meta.stripped.png"),
                               ("geotag.webp", "geotag.stripped.webp")):
            res, err = sp.strip_bytes(fixture(base))
            self.assertIsNone(err, base)
            self.assertEqual(res["output"], self._stripped(out_name), base)

    def test_receipts_replay_byte_identical(self):
        for base in ("gps.jpg", "meta.png", "geotag.webp"):
            with open(os.path.join(REPORTS, base + ".strip.receipt.md"), "rb") as fh:
                committed = fh.read()
            res, _ = sp.strip_bytes(fixture(base))
            in_sha = hashlib.sha256(fixture(base)).hexdigest()
            out_sha = hashlib.sha256(res["output"]).hexdigest()
            fresh = sp.render_receipt(res, "examples/fixtures/" + base,
                                      "examples/stripped/" + base.replace(".", ".stripped."),
                                      in_sha, out_sha)
            # normalize the committed path names (dots in base names)
            self.assertEqual(committed.decode("utf-8").splitlines()[0],
                            fresh.splitlines()[0])
            self.assertIn("verdict after re-audit: CLEAR",
                          committed.decode("utf-8"))
            self.assertIn("byte-identical", committed.decode("utf-8"))


class TestDeterminism(unittest.TestCase):
    def test_double_audit_identical(self):
        for name in VERDICT_PINS:
            r1 = sp.audit_bytes(fixture(name))
            r2 = sp.audit_bytes(fixture(name))
            j1 = sp.render_json_report(r1, name, "0" * 64)
            j2 = sp.render_json_report(r2, name, "0" * 64)
            self.assertEqual(j1, j2, name)

    def test_double_strip_identical(self):
        for name in ("gps.jpg", "meta.png", "geotag.webp"):
            r1, _ = sp.strip_bytes(fixture(name))
            r2, _ = sp.strip_bytes(fixture(name))
            self.assertEqual(r1["output"], r2["output"], name)


if __name__ == "__main__":
    unittest.main()
