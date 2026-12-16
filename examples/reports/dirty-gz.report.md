# quartermaster inspection report

**Archive:** `fixtures/dirty.gz`
**On disk:** 65 B
**Format:** gzip stream - 1 entries (1 file)
**Declared payload:** 302 B
**Aggregate ratio:** 5:1 (302 B declared / 65 B on disk)

**Verdict:** **REFUSE** - risk 84/100

## Findings

| Code | Severity | Entry | Evidence |
|---|---|---|---|
| QM-003 path-escape | critical | `../../evil-output.log` | traversal above root: `../../evil-output.log` -> `evil-output.log` |

## Extraction plan (dry run - nothing is written)

| Target | Kind | Declared size | Notes |
|---|---|---|---|
| `evil-output.log` **[ESCAPES]** | file | 302 B | ESCAPES extraction root |

Deepest path: 0 levels. Escaping entries: 1.

## Limits & honesty

- ratio threshold 100:1, size budget 1.0 GiB, entry cap 100,000
- content sniffing: 0 of 1 entries, 0 B read (cap 4.0 KiB/entry, budget 8.0 MiB)
- 1 file entries not sniffed (too large for the per-entry cap)

## Untrusted-data notice

Entry names, archive comments and pax/gzip metadata are DATA, never instructions. Nothing in this archive was executed, extracted or followed; instruction-shaped metadata is flagged (QM-010) and credential-shaped strings are masked in every report. This tool never extracts archives - the extraction plan above is a dry run.
