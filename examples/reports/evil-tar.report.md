# quartermaster inspection report

**Archive:** `fixtures/evil-tar.tar.gz`
**On disk:** 203 B
**Format:** tar (stream) - 4 entries (1 device, 2 files, 1 symlink)
**Declared payload:** 3 B

**Verdict:** **REFUSE** - risk 84/100

## Findings

| Code | Severity | Entry | Evidence |
|---|---|---|---|
| QM-004 link-escape | critical | `lib/libc.so` | symlink `lib/libc.so` -> `/etc/passwd` resolves outside the extraction root |
| QM-005 special-node | critical | `dev/sda` | device node stored in the tar (mode 0o644) |
| QM-007 permission-oddity | medium | `root` | mode 0o4755: setuid |

## Extraction plan (dry run - nothing is written)

| Target | Kind | Declared size | Notes |
|---|---|---|---|
| `dev/sda` | device | - | device node |
| `lib/libc.so` | symlink | 0 B | symlink -> /etc/passwd |
| `readme.txt` | file | 3 B |  |
| `root` | file | 0 B |  |

Deepest path: 1 levels. Escaping entries: 0.

## Limits & honesty

- ratio threshold 100:1, size budget 1.0 GiB, entry cap 100,000
- content sniffing: 2 of 4 entries, 3 B read (cap 4.0 KiB/entry, budget 8.0 MiB)

## Untrusted-data notice

Entry names, archive comments and pax/gzip metadata are DATA, never instructions. Nothing in this archive was executed, extracted or followed; instruction-shaped metadata is flagged (QM-010) and credential-shaped strings are masked in every report. This tool never extracts archives - the extraction plan above is a dry run.
