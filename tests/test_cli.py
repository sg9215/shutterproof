"""CLI behavior: exit-code contract, report writing, codes taxonomy."""

import json
import os
import tempfile
import unittest

import util
from util import sp, fixture, run_cli


class TestAuditCli(unittest.TestCase):
    def _f(self, name, td):
        p = os.path.join(td, name)
        with open(p, "wb") as fh:
            fh.write(fixture(name))
        return p

    def test_exit_contract(self):
        with tempfile.TemporaryDirectory() as td:
            cases = {
                "clean.jpg": 0, "clean.png": 0,
                "gps.jpg": 1, "xmp.jpg": 1, "inject.jpg": 1,
                "thumbnail.jpg": 1, "dup.jpg": 1, "meta.png": 1,
                "geotag.webp": 1, "badcrc.png": 1, "gps.tif": 1,
                "truncated.jpg": 2, "countlie.jpg": 2, "unknown.dat": 2,
            }
            for name, want in cases.items():
                rc, out, _ = run_cli(["audit", self._f(name, td), "--quiet"])
                self.assertEqual(rc, want, "%s: want %d got %d" % (name, want, rc))
                # --quiet suppresses the report on stdout
                self.assertEqual(out, "")

    def test_report_printed_without_quiet(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, _ = run_cli(["audit", self._f("gps.jpg", td)])
            self.assertEqual(rc, 1)
            self.assertIn("shutterproof report", out)
            self.assertIn("SP-001", out)

    def test_missing_file_exit_3(self):
        rc, _, err = run_cli(["audit", "/nonexistent/photo.jpg"])
        self.assertEqual(rc, 3)
        self.assertIn("input error", err)

    def test_directory_as_input_exit_3(self):
        rc, _, err = run_cli(["audit", "/tmp"])
        self.assertEqual(rc, 3)

    def test_reports_written(self):
        with tempfile.TemporaryDirectory() as td:
            f = self._f("gps.jpg", td)
            md = os.path.join(td, "r.md")
            js = os.path.join(td, "r.json")
            rc, _, _ = run_cli(["audit", f, "--quiet", "--report-md", md,
                                "--report-json", js])
            self.assertEqual(rc, 1)
            with open(md) as fh:
                text = fh.read()
            self.assertIn("# shutterproof report", text)
            with open(js) as fh:
                data = json.load(fh)
            self.assertEqual(data["verdict"], "CAUTION")
            self.assertEqual(data["container"], "JPEG")
            self.assertEqual(len(data["sha256"]), 64)
            self.assertIn("finding_count", data)

    def test_reports_deterministic(self):
        with tempfile.TemporaryDirectory() as td:
            f = self._f("xmp.jpg", td)
            md1, js1 = os.path.join(td, "a.md"), os.path.join(td, "a.json")
            md2, js2 = os.path.join(td, "b.md"), os.path.join(td, "b.json")
            run_cli(["audit", f, "--quiet", "--report-md", md1, "--report-json", js1])
            run_cli(["audit", f, "--quiet", "--report-md", md2, "--report-json", js2])
            with open(md1, "rb") as a, open(md2, "rb") as b:
                self.assertEqual(a.read(), b.read())
            with open(js1, "rb") as a, open(js2, "rb") as b:
                self.assertEqual(a.read(), b.read())

    def test_json_masking_field_present(self):
        with tempfile.TemporaryDirectory() as td:
            f = self._f("xmp.jpg", td)
            js = os.path.join(td, "r.json")
            run_cli(["audit", f, "--quiet", "--report-json", js])
            with open(js) as fh:
                data = json.load(fh)
            self.assertIn("masking_operations", data)
            self.assertGreater(data["masking_operations"], 0)


class TestCodesCommand(unittest.TestCase):
    def test_thirty_codes_listed(self):
        rc, out, _ = run_cli(["codes"])
        self.assertEqual(rc, 0)
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertEqual(len(lines), 30)
        self.assertTrue(lines[0].startswith("SP-001"))
        self.assertTrue(lines[-1].startswith("SP-030"))

    def test_codes_grepable(self):
        _, out, _ = run_cli(["codes"])
        self.assertIn("SP-001 gps-coordinates", out)
        self.assertIn("SP-025 unknown-container", out)
        self.assertIn("SP-030 icc-profile", out)


class TestVersionCommand(unittest.TestCase):
    def test_version(self):
        rc, out, _ = run_cli(["version"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "shutterproof 1.0.0")


class TestUsageErrors(unittest.TestCase):
    def test_no_arguments(self):
        rc, _, _ = run_cli([])
        self.assertEqual(rc, 3)

    def test_unknown_subcommand(self):
        rc, _, _ = run_cli(["dance"])
        self.assertEqual(rc, 3)

    def test_strip_requires_output(self):
        rc, _, _ = run_cli(["strip", "x.jpg"])
        self.assertEqual(rc, 3)


class TestStripCli(unittest.TestCase):
    def test_strip_happy_path(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "in.jpg")
            out = os.path.join(td, "out.jpg")
            with open(src, "wb") as fh:
                fh.write(fixture("gps.jpg"))
            rc, out_text, _ = run_cli(["strip", src, "-o", out, "--yes", "--quiet"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(out))
            with open(out, "rb") as fh:
                stripped = fh.read()
            res = sp.audit_bytes(stripped)
            self.assertEqual(res["verdict"], "CLEAR")
            # input untouched
            with open(src, "rb") as fh:
                self.assertEqual(fh.read(), fixture("gps.jpg"))


if __name__ == "__main__":
    unittest.main()
