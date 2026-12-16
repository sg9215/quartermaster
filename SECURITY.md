# Security Policy

## Supported versions

Only the latest release line receives security fixes.

## Reporting a vulnerability

Open a private security advisory via the GitHub
"Report a vulnerability" option, or contact the maintainer through a
GitHub issue asking for a private channel. Please include a minimal
archive that reproduces the issue and the finding code you believe
is affected. Reports are triaged within 7 days.

## What this project considers a security issue

- Any path by which content from an inspected archive could be
  executed, evaluated, extracted to disk, or used to change engine
  behavior beyond the reported findings.
- Any leak of a credential-shaped string from archive metadata into
  an unmasked report location.
- Any write outside the report files explicitly requested on the
  command line.
- Any unbounded read (a crafted archive that makes the engine
  decompress more than the documented caps, or loop without the
  budget aborts).
- A verdict of CLEAR on an archive that should be REFUSE or
  UNREADABLE (fail-open behavior).

## Design guarantees (and their tests)

- The engine imports only stdlib modules (`argparse`, `gzip`, `json`,
  `os`, `posixpath`, `re`, `stat`, `struct`, `sys`, `tarfile`,
  `unicodedata`, `zipfile`) - no subprocess, socket or urllib, and no
  `eval`/`exec`/`shell=True` anywhere in the source (test-pinned). <!-- foundry:ignore -->
- Archives are read through parse APIs only; tests hash the archive
  before and after inspection and assert no filesystem changes.
- Bounded reads are pinned by tests (`sniffed_bytes <= cap`, budget
  exhaustion behavior, bomb-not-decompressed-during-detection).
- Metadata is treated as data: injection phrases and invisible
  characters are flagged (QM-010) and cannot change any verdict;
  credential shapes are masked in every output surface.
- Corrupt/truncated archives fail closed as UNREADABLE (QM-014) —
  pinned by tests including the process-level exit code.

## Out of scope by design

- Extracting, repairing or neutralizing archives (the engine is a
  triage layer, deliberately without write capability for content).
- Judging the semantic content of entries beyond the first 4 KiB.
- The safety of the extractor the operator chooses to run afterward.
