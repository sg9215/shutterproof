"""Shared test helpers: import the engine from the repo root."""

import contextlib
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import shutterproof as sp  # noqa: E402

FIXTURES = os.path.join(ROOT, "examples", "fixtures")
REPORTS = os.path.join(ROOT, "examples", "reports")
STRIPPED = os.path.join(ROOT, "examples", "stripped")


def fixture(name):
    with open(os.path.join(FIXTURES, name), "rb") as fh:
        return fh.read()


def codes_of(result):
    return [f["code"] for f in result["findings"]]


def run_cli(argv):
    """Run the CLI in-process; returns (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = sp.main(list(argv))
    return rc, out.getvalue(), err.getvalue()
