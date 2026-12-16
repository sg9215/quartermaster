"""CLI contract tests: exit codes, report/json writes, taxonomy command."""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import quartermaster as qm
from util import ArchiveCase


class InspectCLI(ArchiveCase):

    def run_cli(self, argv):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = qm.main(argv)
        return rc, stdout.getvalue()

    def test_clear_exits_zero(self):
        p = self.make_zip("t.zip", [("a.txt", "x")])
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 0)
        self.assertIn("CLEAR", out)

    def test_caution_exits_one(self):
        p = self.make_zip("t.zip", [("invoice.pdf.exe", "MZxx")])
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 1)
        self.assertIn("CAUTION", out)

    def test_allow_caution_exits_zero(self):
        p = self.make_zip("t.zip", [("invoice.pdf.exe", "MZxx")])
        rc, _ = self.run_cli(["inspect", p, "--allow-caution"])
        self.assertEqual(rc, 0)

    def test_refuse_exits_two(self):
        p = self.make_zip("t.zip", [("../evil.txt", "x")])
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 2)
        self.assertIn("REFUSE", out)

    def test_unreadable_exits_two(self):
        p = self.path("t.zip")
        open(p, "wb").write(b"junkjunk")
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 2)
        self.assertIn("UNREADABLE", out)

    def test_missing_archive_exits_two_with_stderr(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = qm.main(["inspect", self.path("nope.zip")])
        self.assertEqual(rc, 2)
        self.assertIn("not found", stderr.getvalue())

    def test_report_and_json_written(self):
        p = self.make_zip("t.zip", [("../evil.txt", "x")])
        report = self.path("r.md")
        jsonfile = self.path("r.json")
        rc, out = self.run_cli(
            ["inspect", p, "--report", report, "--json", jsonfile])
        self.assertEqual(rc, 2)
        self.assertTrue(os.path.isfile(report))
        self.assertTrue(os.path.isfile(jsonfile))
        written = open(report, encoding="utf-8").read()
        self.assertEqual(written.count("QM-003"), out.count("QM-003"))
        payload = json.loads(open(jsonfile, encoding="utf-8").read())
        self.assertEqual(payload["verdict"], "REFUSE")

    def test_report_is_valid_utf8_json_deterministic(self):
        p = self.make_zip("t.zip", [("résumé-中文.txt", "x")])
        jf = self.path("r.json")
        rc, _ = self.run_cli(["inspect", p, "--json", jf])
        self.assertEqual(rc, 0)
        payload = json.loads(open(jf, encoding="utf-8").read())
        self.assertEqual(payload["verdict"], "CLEAR")

    def test_codes_command_prints_taxomony(self):
        rc, out = self.run_cli(["codes"])
        self.assertEqual(rc, 0)
        lines = [ln for ln in out.splitlines() if ln.startswith("QM-")]
        self.assertEqual(len(lines), 14)
        self.assertIn("QM-001 bomb-ratio", out)
        self.assertIn("QM-014 unreadable", out)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as cm:
            qm.main(["--version"])
        self.assertEqual(cm.exception.code, 0)

    def test_no_sniff_flag(self):
        p = self.make_zip("t.zip", [("notes.txt", b"MZ" + b"A" * 40)])
        rc, out = self.run_cli(["inspect", p, "--no-sniff"])
        self.assertEqual(rc, 0)
        self.assertNotIn("QM-008", out)

    def test_custom_ratio_threshold_cli(self):
        payload = bytes(((i * 31) % 256) if (i % 16 == 0) else 0
                        for i in range(8192))
        p = self.make_zip("t.zip", [("data.bin", payload)])
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 0)
        rc2, out2 = self.run_cli(["inspect", p, "--ratio", "5"])
        self.assertEqual(rc2, 2)  # QM-001 is refuse-class
        self.assertIn("QM-001", out2)

    def test_custom_budget_cli(self):
        p = self.make_stored_zip("t.zip", [("big.bin", b"x" * 4096)])
        rc, out = self.run_cli(["inspect", p, "--budget", "1024"])
        self.assertEqual(rc, 2)
        self.assertIn("QM-002", out)

    def test_plan_cap_cli(self):
        entries = [(f"f{i:02d}.txt", "x") for i in range(50)]
        p = self.make_zip("t.zip", entries)
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 0)
        self.assertIn("and 10 more entries", out)

    def test_tar_and_gz_via_cli(self):
        members = [{"name": "a.txt", "data": "hi\n"}]
        p = self.make_tar("t.tar.gz", members, compress="gz")
        rc, out = self.run_cli(["inspect", p])
        self.assertEqual(rc, 0)
        self.assertIn("tar (stream)", out)

    def test_exit_note_on_stderr(self):
        p = self.make_zip("t.zip", [("../evil.txt", "x")])
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with contextlib.redirect_stdout(io.StringIO()):
                qm.main(["inspect", p])
        self.assertIn("verdict REFUSE -> exit 2", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()


import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))