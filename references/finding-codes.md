# Finding codes — the QM taxonomy

Every finding cites the exact entry and the structural evidence that
produced it. Verdict classes: codes marked **refuse-class** force a
REFUSE verdict; everything else contributes to CAUTION when present.

| Code | Slug | Severity | Refuse-class | Fires when |
|---|---|---|---|---|
| QM-001 | bomb-ratio | critical | yes | An entry's declared/stored compression ratio (or the archive's aggregate ratio) exceeds the threshold. Default 100:1. |
| QM-002 | bomb-budget | critical | yes | Declared payload exceeds the size budget (single entry, cumulative, or the gzip ISIZE=0 trick), or the entry count exceeds its cap. |
| QM-003 | path-escape | critical | yes | An entry name resolves outside the extraction root: `..` traversal above root, absolute POSIX path, Windows drive/UNC path. |
| QM-004 | link-escape | critical | yes | A symlink or hardlink target resolves outside the root (absolute target, or `..` climbing above the link's directory depth). |
| QM-005 | special-node | critical | yes | Character/block device, FIFO or other special filesystem node stored in the archive. |
| QM-006 | name-collision | medium | no | Two entries normalize to the same extraction target (exact or case-insensitive) - one overwrites the other. |
| QM-007 | permission-oddity | medium | no | setuid/setgid bits, sticky on non-directories, world-writable executables. |
| QM-008 | extension-spoof | high | no | Double extension (`invoice.pdf.exe`), or sniffed content magic (MZ / ELF / shebang / ...) contradicting a benign extension. |
| QM-009 | nested-archive | high | no | Content magic of a nested archive (zip/gzip/bzip2/xz/7z/rpm/tar) sniffed inside an entry - recursive extraction multiplier. |
| QM-010 | metadata-injection | high | no | Instruction-shaped text or invisible/lookalike characters in entry names, zip comments, tar pax headers or gzip FNAME/FHCNAME fields. Flagged as data, never executed. |
| QM-011 | opaque-entry | high | no | Encrypted or unsupported-compression entries the engine cannot inspect. |
| QM-012 | hostile-name | medium | no | Control chars/NUL, leading dash (shell argument injection, `tar --checkpoint-action`), trailing space/dot, NTFS ADS colon, reserved Windows device names, path components over 255 bytes. |
| QM-013 | hidden-payload | low | no | Hidden executable dotfiles, `__MACOSX/` or `._` AppleDouble sidecars. |
| QM-014 | unreadable | critical | yes (UNREADABLE) | No parser can read the archive (truncated, corrupt, unsupported). Fails closed: never a silent pass. |

## Score and verdict arithmetic

- Each severity carries a weight: critical 34, high 18, medium 9, low 4.
- The risk score is the sum of weights over the distinct findings,
  capped at 100; a REFUSE verdict floors the score at 84.
- Verdict precedence: `UNREADABLE` (QM-014) > `REFUSE` (any
  refuse-class code) > `CAUTION` (any other finding) > `CLEAR`.
- Exit codes: 0 CLEAR, 1 CAUTION (`--allow-caution` downgrades to 0),
  2 REFUSE / UNREADABLE / usage errors.

## Remediation guidance

- QM-003/004: reject the archive or re-pack it; never extract as-is.
- QM-001/002: re-pack without pathological compression, or extract with
  a tool that enforces your own byte budgets.
- QM-005/007: strip special nodes and dangerous mode bits when
  re-packing (`tar --no-same-owner --mode`).
- QM-008/009: verify the real content type with `file` before trusting
  extensions; unpack nested archives one layer at a time, re-inspecting
  each layer.
- QM-010: metadata is attacker-controlled text. If you display archive
  listings to humans or models, escape/mark them like any other
  untrusted string.
- QM-011: decrypt on a machine you control, then re-inspect; an
  uninspected entry is an uninspected risk.
- QM-014: obtain the archive again; a partially transferred file has
  unknown content by definition.
