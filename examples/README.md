# Examples — deliberately hostile archives, byte-pinned

These fixtures are real, small, inert attack archives. They contain
malicious **names, mode bits, link targets and comments** — never live
exploits: the zipslip file writes `boom` to a traversal path only if
someone extracts it, and nothing here is executed by quartermaster.
Do not extract them by hand; that is the whole point.

| fixture | verdict | what it demonstrates |
|---|---|---|
| `zipslip.zip` | REFUSE | `..` traversal (QM-003), double extension + magic mismatch (QM-008), archive-comment injection (QM-010) |
| `bomb.zip` | REFUSE | 512 KiB of zeros deflates ~1000:1 (QM-001) |
| `evil-tar.tar.gz` | REFUSE | symlink escape (QM-004), character device (QM-005), setuid root (QM-007) |
| `spoof-and-hidden.zip` | CAUTION | ELF disguised as PNG (QM-008), hidden executable dotfile + `__MACOSX` sidecar (QM-013) |
| `nested-and-inject.zip` | CAUTION | zip-in-zip (QM-009), zero-width injection filename (QM-010) |
| `clean.zip` | CLEAR | ordinary project archive — the engine stays silent when nothing is wrong |
| `dirty.gz` | REFUSE | raw gzip with a traversal FNAME header (QM-003) |

## How the artifacts are produced

- `build-fixtures.py` crafted each archive once with fixed timestamps
  and member order; the committed bytes are the pinned inputs.
- `make-examples.sh` re-runs the engine over the committed fixtures
  and regenerates `reports/*.report.md` + `*.report.json`, pinning each
  fixture's exit code (0/1/2) and verdict on every run.
- CI replays the reports byte-for-byte: it copies the committed
  reports, runs the script and diffs. Because the fixtures are pinned
  inputs and the engine is deterministic, the replay never depends on
  the zlib version that compressed anything.

## Reading a report

Start at the verdict, then work the findings table top-down; every row
names the exact entry and quotes the structural evidence. The
extraction plan is a dry run - nothing is ever written. The "Limits &
honesty" section states exactly what was and was not inspected.
