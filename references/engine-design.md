# Engine design

One engine file (`quartermaster.py`), stdlib only, Python >= 3.10.
Design goals, in priority order: (1) never cause the harm it detects,
(2) deterministic outputs, (3) honest limits.

## Pipeline

```
archive path
   |
   detect_probe_order()      extension first, magic fallback
   |                          (.gz: one 512-byte decompressed block,
   |                           tar-header checksum verified)
   v
 format parser  ---  zip: central directory index (no decompression)
 (one of)      ---  tar: single streaming pass, budget-aborted
               ---  gz:  header fields + ISIZE (mod 2^32) + bounded sniff
   |
   per-entry checks (names, modes, links, sizes, comments, pax, magic)
   |
   collision pass  ->  aggregate bomb math  ->  finalize (sorted findings)
   |
   verdict + risk  ->  Markdown + JSON reports (atomic writes)
```

## The never-extract invariant

The engine reads archives through `zipfile`, `tarfile` and `gzip`
**parse** APIs only:

- **zip** entries are enumerated from the central directory index.
  Per-entry compressed sizes and declared sizes come from the index
  without decompressing anything.
- **tar** archives are opened in stream mode (`r|*`) and walked with
  `next()`; content sniffing happens at the current stream position via
  `extractfile(member).read(cap)` before advancing. Stream mode never
  seeks backwards, so no member is ever decompressed twice and no data
  is ever written to disk.
- **gz** streams are read via the 10-byte header, optional FEXTRA/
  FNAME/FHCNAME fields, and the 4-byte ISIZE trailer (seek, no
  decompression) plus a bounded sniff of at most 512 bytes.
- The extraction plan in each report is computed from names by pure
  string math (`resolve_target`), not by touching the filesystem.

## Bounded everything

| Bound | Default | Where |
|---|---|---|
| per-entry sniff cap | 4096 B | `--sniff-cap` |
| total sniff budget | 8 MiB | `--sniff-budget` |
| declared-bytes budget | 1 GiB | `--budget` |
| entry-count cap | 100,000 | `--max-entries` |
| ratio threshold | 100:1 | `--ratio` |
| plan rows | 40 | `--max-plan` |

Budget semantics differ per parser, by necessity:

- **zip**: enumeration is index-only, so the entry-count and
  cumulative-declared budget checks stop the *loop* but the whole
  central directory was already read cheaply.
- **tar (stream)**: enumeration itself decompresses the stream, so
  aborting at the cumulative budget bounds the decompression work to
  roughly one budget's worth of bytes; the tail is explicitly marked
  "never read" in the report (`enumeration_aborted`). This asymmetry is
  honest: zip bomb math is free, tar bomb math pays for what it has
  already walked.
- **gz**: the `.gz`-vs-tar probe reads exactly one 512-byte decompressed
  block (tar header checksum test); a gzip bomb never gets fully
  decompressed during detection.

When the sniff budget is exhausted, later entries are not
content-checked; the report says so under "Limits & honesty" and the
affected magic-based codes are simply absent rather than guessed.

## Probe order (the `.gz` ambiguity)

A file ending in `.gz` may be a tarball or raw data. The stdlib writes
only basenames into FNAME, so raw-gzip metadata is fully controllable
by attackers and cannot be trusted for format detection. Decision
procedure:

1. extensions `.tgz/.tar.gz/.tar.bz2/.tar.xz/.tbz2/.txz/.tar` -> tar
2. `.zip` -> zip
3. `.gz` -> decompress ONE 512-byte block and verify the tar header
   checksum (sum of header bytes with the checksum field treated as
   spaces). A valid checksum means tarball; anything else, including an
   all-zero block (which tar would read as end-of-archive), means raw
   gzip. An empty tarball named `.gz` is therefore reported as a gzip
   stream - documented ambiguity.
4. unknown extension -> magic bytes (`PK`, `\x1f\x8b`, `BZh`,
   `\xfd7zXZ`), then the `.gz` procedure for `1f 8b`; total fallback
   tries zip, tar, gzip in order.

## Symlink and hardlink reasoning

- tar symlinks/hardlinks carry their target in the member header
  (`linkname`), read directly.
- zip symlinks are unix-mode entries (`S_IFLNK` in `external_attr`)
  whose target is the entry's *content*; quartermaster reads at most
  256 bytes of content to recover the target. Zips created by
  non-unix tools carry no mode bits and cannot be classified as
  symlinks at all - documented limitation.
- `link_escapes()` walks the target from the link's directory with a
  stack against the root: any `..` that climbs above the root escapes,
  as does any absolute target.

## Determinism

- findings sorted by (code, entry, evidence); notes in emission order
- no timestamps, no absolute paths, no randomness anywhere
- identical inputs produce byte-identical Markdown and JSON reports
- committed example fixtures are byte-pinned inputs; CI regenerates the
  reports from them and diffs byte-for-byte, so replay does not depend
  on the zlib version that built the fixtures

## Exit-code contract

| exit | meaning |
|---|---|
| 0 | CLEAR (or CAUTION with `--allow-caution`) |
| 1 | CAUTION - findings exist but none refuse-class |
| 2 | REFUSE, UNREADABLE, usage/input error |

The contract is stable and CI-gateable; `make-examples.sh` pins the
expected exit code of every example fixture.

## Report schema (JSON)

```
tool, version, archive, format, verdict, risk, limits,
entries { seen, kinds, declared_total, stored_total,
          unknown_total, enumeration_aborted },
findings [ { code, slug, severity, entry, evidence } ],
notes [ ... ]
```

Evidence strings quote entry names and metadata verbatim (masked for
credential shapes) so every claim is checkable against the archive.
