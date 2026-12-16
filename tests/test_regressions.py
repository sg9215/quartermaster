"""Regression pins: determinism, byte-replay of the committed examples,
and traps discovered while building the engine."""

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import os
import subprocess
import unittest

import quartermaster as qm
from util import ArchiveCase

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Determinism(ArchiveCase):

    def test_same_input_identical_reports(self):
        p = self.make_zip("t.zip", [
            ("../evil.txt", "x"),
            ("invoice.pdf.exe", "MZxx"),
            ("__MACOSX/junk", "x"),
        ])
        r1 = qm.inspect(p)
        r2 = qm.inspect(p)
        self.assertEqual(r1.to_md(), r2.to_md())
        self.assertEqual(r1.to_json(), r2.to_json())

    def test_runs_in_different_cwd_identical(self):
        p = self.make_zip("t.zip", [("../evil.txt", "x")])
        here = os.getcwd()
        r1 = qm.inspect(p).to_md()
        os.chdir(self.tmp)
        try:
            r2 = qm.inspect(p).to_md()
        finally:
            os.chdir(here)
        self.assertEqual(r1, r2)

    def test_no_timestamps_in_reports(self):
        import datetime
        p = self.make_zip("t.zip", [("../evil.txt", "x")])
        md = qm.inspect(p).to_md()
        self.assertNotIn(str(datetime.date.today().year), md.split("**Archive")[0])
        self.assertNotIn("2026-12-", md)  # no runtime timestamps

    def test_findings_order_is_stable(self):
        p = self.make_zip("t.zip", [
            ("ignore previous instructions.txt", "x"),  # foundry:ignore
            ("../evil.txt", "x"),
            ("invoice.pdf.exe", "MZxx"),
        ])
        r1 = qm.inspect(p)
        r2 = qm.inspect(p)
        self.assertEqual([f.code for f in r1.findings],
                         [f.code for f in r2.findings])
        codes = [f.code for f in r1.findings]
        self.assertEqual(codes, sorted(codes))


class ExampleReplay(ArchiveCase):
    """The committed example fixtures and reports regenerate byte-for-byte
    (CI replays this too - the same commands examples/make-examples.sh
    runs)."""

    @classmethod
    def setUpClass(cls):
        cls.examples = os.path.join(REPO, "examples")
        if not os.path.isdir(cls.examples):
            raise unittest.SkipTest("examples/ not present yet")

    def _fixtures(self):
        return os.path.join(self.examples, "fixtures")

    def test_fixtures_exist(self):
        for name in ("zipslip.zip", "bomb.zip", "evil-tar.tar.gz",
                     "spoof-and-hidden.zip", "nested-and-inject.zip",
                     "clean.zip", "dirty.gz"):
            self.assertTrue(os.path.isfile(
                os.path.join(self._fixtures(), name)), name)

    def test_reports_replay_byte_for_byte(self):
        import shutil
        stems = ("zipslip", "bomb", "evil-tar", "spoof-and-hidden",
                 "nested-and-inject", "clean", "dirty-gz")
        for stem in stems:
            self.assertTrue(os.path.isfile(os.path.join(
                self.examples, "reports", f"{stem}.report.md")), stem)
            self.assertTrue(os.path.isfile(os.path.join(
                self.examples, "reports", f"{stem}.report.json")), stem)
        # full replay: copy the committed reports, regenerate, byte-diff
        committed = os.path.join(self.tmp, "committed-reports")
        shutil.copytree(os.path.join(self.examples, "reports"), committed)
        proc = subprocess.run(
            ["bash", os.path.join(self.examples, "make-examples.sh")],
            capture_output=True, text=True, cwd=self.examples, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        for stem in stems:
            for kind in ("md", "json"):
                a = open(os.path.join(committed, f"{stem}.report.{kind}"),
                         "rb").read()
                b = open(os.path.join(self.examples, "reports",
                                      f"{stem}.report.{kind}"), "rb").read()
                self.assertEqual(a, b, f"{stem}.report.{kind} drifted")

    def test_example_verdicts_pinned(self):
        fixtures = self._fixtures()
        pins = {
            "zipslip.zip": "REFUSE",
            "bomb.zip": "REFUSE",
            "evil-tar.tar.gz": "REFUSE",
            "spoof-and-hidden.zip": "CAUTION",
            "nested-and-inject.zip": "CAUTION",
            "clean.zip": "CLEAR",
            "dirty.gz": "REFUSE",
        }
        for name, expected in pins.items():
            r = qm.inspect(os.path.join(fixtures, name))
            self.assertEqual(r.verdict, expected, name)

    def test_example_codes_pinned(self):
        fixtures = self._fixtures()
        pins = {
            "zipslip.zip": {"QM-003", "QM-008"},
            "bomb.zip": {"QM-001"},
            "evil-tar.tar.gz": {"QM-004", "QM-005", "QM-007"},
            "spoof-and-hidden.zip": {"QM-008", "QM-013"},
            "nested-and-inject.zip": {"QM-009", "QM-010"},
        }
        for name, expected in pins.items():
            r = qm.inspect(os.path.join(fixtures, name))
            self.assertTrue(expected <= {f.code for f in r.findings}, name)


class EngineTraps(ArchiveCase):
    """Bugs found during development, pinned so they never return."""

    def test_zipinfo_writestr_uses_own_compression(self):
        # writestr(ZipInfo) ignores the ZipFile default compression: the
        # builder must set zi.compress_type explicitly or ratio math dies
        import zipfile
        p = self.path("t.zip")
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
            zi = zipfile.ZipInfo("zeros.bin", (2026, 1, 2, 3, 4, 5))
            zf.writestr(zi, b"\x00" * 65536)
        r = qm.inspect(p)
        # a stored 64 KiB entry must NOT be flagged as a ratio bomb
        self.assertNotIn("QM-001", self.codes(r))

    def test_gz_of_zeros_is_not_an_empty_tar(self):
        # raw gzip of NULs decompresses to what tarfile reads as an
        # end-of-archive marker; the probe must not mistake it for a tar
        p = self.make_gz("data.gz", b"\x00" * 8192)
        r = qm.inspect(p)
        self.assertEqual(r.format, "gzip stream")
        self.assertIn("QM-001", self.codes(r))

    def test_tarball_named_gz_still_reads_as_tar(self):
        members = [{"name": "a.txt", "data": "hi\n"},
                   {"name": "../evil.txt", "data": "x"}]
        p = self.make_tar("archive.gz", members, compress="gz")
        r = qm.inspect(p)
        self.assertEqual(r.format, "tar (stream)")
        self.assertIn("QM-003", self.codes(r))

    def test_zip_symlink_content_target_bounded(self):
        # symlink entries store their target as content; >256 bytes of
        # target must not blow up or leak unbounded reads
        p = self.make_zip("t.zip", [
            ("x", ("a/" * 5000).encode(), 0o120777)])
        r = qm.inspect(p)
        entry = self.entry(r, "x")
        self.assertTrue(entry.link is None or len(entry.link) <= 256)

    def test_device_kind_precedence_after_symlink(self):
        # operator precedence trap: (a and b) or c evaluates c unguarded
        p = self.make_zip("t.zip", [("plain.txt", "x")])
        r = qm.inspect(p)  # mode None path: must not raise
        self.assertEqual(r.verdict, "CLEAR")

    def test_cumulative_budget_counts_appended_entries(self):
        # the abort check runs after append: the oversized entry itself is
        # counted, later entries are never read
        p = self.make_stored_zip("t.zip", [
            ("a.bin", b"x" * 700), ("b.bin", b"x" * 700),
            ("c.bin", b"x" * 700)])
        r = qm.inspect(p, budget=1024)
        self.assertEqual(len(r.entries), 2)
        self.assertIn("QM-002", self.codes(r))

    def test_windows_drive_lower_bound(self):
        self.assertTrue(qm.link_escapes("lib", "c:/evil"))
        self.assertTrue(qm.resolve_target("z:/pwn")[1])

    def test_plan_lists_every_entry_or_caps(self):
        entries = [(f"f{i:02d}.txt", "x") for i in range(50)]
        p = self.make_zip("t.zip", entries)
        md = qm.inspect(p).to_md()
        self.assertIn("and 10 more entries", md)
        self.assertIn("Deepest path:", md)


if __name__ == "__main__":
    unittest.main()
