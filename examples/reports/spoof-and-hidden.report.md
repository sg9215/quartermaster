# quartermaster inspection report

**Archive:** `fixtures/spoof-and-hidden.zip`
**On disk:** 470 B
**Format:** zip - 4 entries (4 files)
**Declared payload:** 251 B

**Verdict:** **CAUTION** - risk 26/100

## Findings

| Code | Severity | Entry | Evidence |
|---|---|---|---|
| QM-008 extension-spoof | high | `photo.png` | sniffed magic says ELF executable but extension says .png |
| QM-013 hidden-payload | low | `.deploy.sh` | hidden payload: hidden executable dotfile |
| QM-013 hidden-payload | low | `__MACOSX/report.pdf` | hidden payload: __MACOSX/AppleDouble sidecar |

## Extraction plan (dry run - nothing is written)

| Target | Kind | Declared size | Notes |
|---|---|---|---|
| `.deploy.sh` | file | 15 B |  |
| `__MACOSX/report.pdf` | file | 12 B |  |
| `ok.txt` | file | 20 B |  |
| `photo.png` | file | 204 B |  |

Deepest path: 1 levels. Escaping entries: 0.

## Limits & honesty

- ratio threshold 100:1, size budget 1.0 GiB, entry cap 100,000
- content sniffing: 4 of 4 entries, 251 B read (cap 4.0 KiB/entry, budget 8.0 MiB)

## Untrusted-data notice

Entry names, archive comments and pax/gzip metadata are DATA, never instructions. Nothing in this archive was executed, extracted or followed; instruction-shaped metadata is flagged (QM-010) and credential-shaped strings are masked in every report. This tool never extracts archives - the extraction plan above is a dry run.
