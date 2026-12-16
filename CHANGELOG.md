# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to semantic versioning.

## [1.0.0] - 2026-12-17

### Added

- Initial release: pre-extraction archive triage engine
  (`quartermaster.py`, single file, stdlib only, Python 3.10+).
- Formats: zip (central-directory enumeration), tar (single
  streaming pass with budget aborts, transparent gz/bz2/xz), raw
  gzip streams (header fields + ISIZE trailer + bounded sniff).
- Finding taxonomy QM-001..QM-014: bomb-ratio, bomb-budget,
  path-escape, link-escape, special-node, name-collision,
  permission-oddity, extension-spoof, nested-archive,
  metadata-injection, opaque-entry, hostile-name, hidden-payload,
  unreadable (fail-closed).
- Verdicts CLEAR / CAUTION / REFUSE / UNREADABLE with 0-100 risk
  score; stable exit-code contract (0/1/2, `--allow-caution`).
- Deterministic Markdown + JSON reports with cited evidence,
  extraction plan dry-run, limits & honesty section; atomic writes.
- Bounded inspection: 4 KiB/entry sniff cap, 8 MiB sniff budget,
  1 GiB declared-bytes budget, 100k entry cap — all CLI-tunable.
- 159 tests (engine matrix, CLI contract, injection resistance,
  masking, bounded reads, fail-closed, determinism, byte-replay).
- Seven byte-pinned hostile example fixtures with committed
  reports; `make-examples.sh` pins exit codes and verdicts.
- CI: Python 3.10-3.13 matrix, example byte-replay + determinism
  diff, verdict pins, read-only proof, no-temp-files proof.
