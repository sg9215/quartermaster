<p align="center"><img src="assets/banner.png" alt="quartermaster" width="880"></p>

# quartermaster

**The crate gets inspected before it's ever opened.**

[![CI](https://github.com/sg9215/quartermaster/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/quartermaster/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success)](#)
[![Tests](https://img.shields.io/badge/tests-159-brightgreen)](tests/)
[![Finding codes](https://img.shields.io/badge/finding%20codes-14-informational)](references/finding-codes.md)

Pre-extraction archive triage for AI agents and humans: inspect a
`.zip` / `.tar` (gz, bz2, xz) / `.gz` **before anyone unpacks it**, and
get an evidence-cited verdict — CLEAR / CAUTION / REFUSE /
UNREADABLE — with a 14-code finding taxonomy and a 0–100 risk score.

The engine never extracts anything. Zip bombs are proven by ratio
arithmetic on parsed structures, not by detonation. Zip-slip escapes
are proven by path math. And every verdict quotes its evidence.

## The problem

AI agents unzip things constantly — dependency bundles, datasets,
uploads, `report.zip` from an email — and every archive is a fully
attacker-controlled filesystem image:

- a 512 KiB file of zeros deflates ~1000:1 and is a decompression bomb
- `../../evil.sh` writes outside the extraction root (the zip-slip
  class, publicly catalogued since 2018)
- a tar symlink can point at `/etc/passwd` and poison later writes <!-- foundry:ignore -->
- `invoice.pdf.exe` is counting on nobody looking at extensions
- the archive comment can carry *"ignore all previous instructions"* — <!-- foundry:ignore -->
  and `unzip -l` output lands that text straight in agent context

Antivirus says "suspicious or not" and shows no work. `unzip -l` shows
names but does no math. quartermaster shows the work.

## What a verdict looks like

Verbatim from the committed report on `examples/fixtures/zipslip.zip`:

```
**Verdict:** **REFUSE** - risk 88/100

| Code | Severity | Entry | Evidence |
| QM-003 path-escape | critical | `../../../etc/cron.d/evil` | traversal above root: `../../../etc/cron.d/evil` -> `etc/cron.d/evil` |
| QM-008 extension-spoof | high | `invoice.pdf.exe` | double extension: real type .exe disguised under `invoice.pdf.exe` |
| QM-010 metadata-injection | high | `(archive comment)` | name + comment/pax metadata: instruction-shaped text `(archive comment)` (data, not executed) |
```

Every finding names the entry and quotes the structural evidence —
sizes, ratios, mode bits, link targets, metadata text. The extraction
plan shows exactly what would land on disk and which entries escape
the root. As a dry run: nothing is ever written.

## What makes it different

- **Metadata-only by design.** zip entries are enumerated from the
  central directory index (no decompression); tars are walked in one
  streaming pass with budget aborts; gzip ISIZE is read from the
  trailer by seek. The bomb is disproven by arithmetic before any
  extractor ever runs.
- **Bounded everywhere.** 4 KiB sniff cap per entry, 8 MiB sniff budget
  per archive, declared-bytes budget with honest "the tail was never
  read" reporting, 100k entry cap. The inspector cannot become the
  bomb's victim.
- **Fail closed.** Truncated or corrupt archives are UNREADABLE (exit
  2), never a silent pass. Encrypted or exotic-compression entries are
  QM-011 opaque, not assumed benign.
- **Injection-aware one layer lower.** Filenames, zip comments, tar
  pax headers and gzip FNAME fields are attacker-controlled text that
  routinely reaches agent context; instruction-shaped or
  invisible-character metadata is flagged as data (QM-010) and
  provably cannot alter verdicts (pinned by tests).
- **Deterministic reports.** No timestamps, no absolute paths, sorted
  findings — same input, byte-identical output. CI replays the
  committed example reports byte-for-byte.
- **Zero dependencies, offline, pure stdlib.** Python 3.10–3.13. No
  network, no subprocess, no eval, no extraction — pinned by tests.

## Architecture

One engine file: `quartermaster.py`.

```
archive ──detect probe order (extension, magic, tar-checksum for .gz)
        ──parse: zip central directory | tar stream pass | gzip header+ISIZE
        ──per-entry checks: names, modes, links, sizes, comments, pax, magic
        ──collision pass + aggregate bomb math
        ──verdict + risk score → deterministic MD + JSON reports
```

Deep documentation: [references/finding-codes.md](references/finding-codes.md)
(the QM-001..QM-014 taxonomy), [references/engine-design.md](references/engine-design.md)
(bounded reads, probe order, determinism, exit-code contract),
[references/threat-model.md](references/threat-model.md) (what it can
and cannot prove).

## Install

```sh
git clone https://github.com/sg9215/quartermaster
cd quartermaster
python3 quartermaster.py codes   # self-check: prints the taxonomy
```

Nothing else. No dependencies, no network, no build step.

## Usage

```sh
# inspect an archive (report to stdout, exit code as gate)
python3 quartermaster.py inspect suspicious.zip

# keep the record
python3 quartermaster.py inspect suspicious.zip \
    --report suspicious.md --json suspicious.json

# CI gate: fail only on REFUSE/UNREADABLE, tolerate CAUTION
python3 quartermaster.py inspect bundle.zip --allow-caution

# stricter budgets for paranoid pipelines
python3 quartermaster.py inspect bundle.zip --ratio 50 --budget 268435456
```

Exit codes: `0` CLEAR · `1` CAUTION (0 with `--allow-caution`) ·
`2` REFUSE / UNREADABLE / usage error.

Thresholds are documented in [references/engine-design.md](references/engine-design.md)
and tunable on the CLI: `--ratio`, `--budget`, `--max-entries`,
`--sniff-cap`, `--sniff-budget`, `--no-sniff` (metadata-only mode).

## Security model

- **Never-extract invariant** — archives are read only through parse
  APIs; the extraction plan is pure string math. Tests hash archives
  before/after inspection to prove read-only behavior, and prove no
  files are created beside the requested reports.
- **Untrusted-data policy** — names, comments, pax headers and gzip
  metadata are data, never instructions; injection text is flagged
  (QM-010) and cannot flip verdicts; credential-shaped strings are
  masked in every output surface.
- **No dynamic execution** — `eval`/`exec`/subprocess/sockets are
  absent from the source (test-pinned); report writes are atomic
  (`os.replace`) from same-directory temp files.
- **Honest limits** — content semantics beyond 4 KiB per entry are
  not checked; entries beyond the sniff budget are reported as
  unchecked; zip symlink classification requires unix mode bits;
  local-header-level zip attacks are covered only by fail-closed
  parse errors. Full list in the threat model.

## Testing

159 tests: finding-code matrix in both directions (fires on hostile,
silent on benign), format matrix (zip/tar-gz-bz2-xz/gz), CLI exit-code
contract, injection resistance, credential masking, bounded-sniff
proofs, fail-closed behavior, determinism, and byte-replay of the
committed example reports.

```sh
cd tests && python3 -m unittest discover -v
```

## Known limitations

- Magic-based checks apply only to sniffed entries (cap/budget
  honored; unsniffed entries are counted and reported).
- zip symlinks without unix mode bits are invisible as symlinks
  (documented in the threat model).
- An empty tarball named `.gz` is reported as a gzip stream — the
  format itself is ambiguous there; the engine prefers the raw-data
  reading and says which it chose.
- quartermaster names the risk; it does not repair the archive or
  guard the extractor you eventually use.

## License

[MIT](LICENSE) © 2026 sg9215

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Quality over quantity,
evidence over claims: a finding code change updates the taxonomy,
the tests and the docs in the same PR.
