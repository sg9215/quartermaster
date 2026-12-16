"""Shared helpers for the quartermaster test suite. Builds throwaway
archives with crafted hostile metadata; nothing here touches the
network or anything outside self.tmp."""

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import gzip
import io
import os
import shutil
import struct
import tarfile
import tempfile
import unittest
import warnings
import zipfile

import quartermaster as engine


class ArchiveCase(unittest.TestCase):
    """Test case with a temp directory and archive builders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qm-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    # -- builders ---------------------------------------------------------

    def path(self, name):
        return os.path.join(self.tmp, name)

    def make_zip(self, name, entries, comment=b""):
        """entries: list of (filename, data[, raw_unix_mode]).
        raw_unix_mode is shifted into external_attr (unix create_system)."""
        p = self.path(name)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
                for spec in entries:
                    fname, data = spec[0], spec[1]
                    mode = spec[2] if len(spec) > 2 else None
                    zi = zipfile.ZipInfo(fname, date_time=(2026, 1, 2, 3, 4, 5))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    if mode is not None:
                        zi.external_attr = (mode << 16) | 0o0000
                    if isinstance(data, str):
                        data = data.encode("utf-8")
                    zf.writestr(zi, data)
                if comment:
                    zf.comment = comment
        return p

    def make_stored_zip(self, name, entries):
        """ZIP_STORED, for exact ratio control."""
        p = self.path(name)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as zf:
                for fname, data in entries:
                    if isinstance(data, str):
                        data = data.encode("utf-8")
                    zf.writestr(zipfile.ZipInfo(
                        fname, date_time=(2026, 1, 2, 3, 4, 5)), data)
        return p

    def make_tar(self, name, members, compress=None):
        """members: list of dicts for TarInfo + payload, or TarInfo + fileobj.
        compress: None | 'gz' | 'bz2' | 'xz' (deterministic gzip mtime=0)."""
        p = self.path(name)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for m in members:
                ti = tarfile.TarInfo(m["name"])
                ti.mode = m.get("mode", 0o644)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mtime = 1735689600
                if m.get("type"):
                    ti.type = m["type"]
                if m.get("linkname"):
                    ti.linkname = m["linkname"]
                if m.get("pax"):
                    ti.pax_headers = m["pax"]
                if m.get("devmajor") is not None:
                    ti.devmajor = m["devmajor"]
                    ti.devminor = m.get("devminor", 0)
                payload = m.get("data", b"")
                if isinstance(payload, str):
                    payload = payload.encode("utf-8")
                ti.size = len(payload)
                if m.get("type") == tarfile.SYMTYPE or \
                        m.get("type") == tarfile.LNKTYPE:
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    tf.addfile(ti, io.BytesIO(payload))
        raw = buf.getvalue()
        if compress == "gz":
            with open(p, "wb") as fh:
                gz = gzip.GzipFile(fileobj=fh, mode="wb", mtime=0)
                gz.write(raw)
                gz.close()
        elif compress in ("bz2", "xz"):
            import bz2
            import lzma
            opener = bz2.open if compress == "bz2" else lzma.open
            with opener(p, "wb") as fh:
                fh.write(raw)
        else:
            with open(p, "wb") as fh:
                fh.write(raw)
        return p

    def make_gz(self, name, payload, fname=None, mtime=0):
        """Raw gzip with an optional FNAME header field."""
        p = self.path(name)
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        with open(p, "wb") as fh:
            gz = gzip.GzipFile(filename=fname, fileobj=fh, mode="wb",
                               mtime=mtime)
            gz.write(payload)
            gz.close()
        return p

    def make_raw_gz(self, name, payload, fname_bytes=None, comment_bytes=None):
        """Hand-built gzip stream: full control over FNAME/FHCNAME fields
        (the stdlib only writes basenames, so traversal names need this)."""
        p = self.path(name)
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        flags = 0
        fname_field = comment_field = b""
        if fname_bytes is not None:
            flags |= 0x8
            fname_field = fname_bytes + b"\x00"
        if comment_bytes is not None:
            flags |= 0x10
            comment_field = comment_bytes + b"\x00"
        body = gzip.compress(payload, mtime=0)[10:-8]  # deflate stream only
        header = b"\x1f\x8b\x08" + bytes([flags]) + \
            struct.pack("<I", 0) + b"\x00\x03"
        trailer = struct.pack("<II", 0, len(payload) & 0xFFFFFFFF)
        with open(p, "wb") as fh:
            fh.write(header + fname_field + comment_field + body + trailer)
        return p

    # -- runners ----------------------------------------------------------

    def inspect(self, path, **kw):
        return engine.inspect(path, **kw)

    def codes(self, result):
        return sorted({f.code for f in result.findings})

    def entry(self, result, name):
        for e in result.entries:
            if e.name == name:
                return e
        return None
