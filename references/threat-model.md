# Threat model and alternatives

## What quartermaster defends against

An AI agent (or human) about to extract an archive it did not build.
The attacker controls the entire archive: entry names, timestamps, mode
bits, link targets, comments, pax headers, compression choices and
content. The failure modes addressed, with their finding codes:

1. **Resource-exhaustion bombs** - decompression bombs by ratio
   (QM-001), by declared-budget arithmetic (QM-002, including the gzip
   ISIZE mod-2^32 trick), or by entry-count floods. quartermaster
   proves the bomb by arithmetic on parsed structures, never by
   detonating it: bounded sniff reads and budget-aborted enumeration
   mean the engine itself cannot be the bomb's victim.
2. **Path escapes** - zip-slip directory traversal (QM-003) and
   symlink/hardlink escapes (QM-004), the archive-extraction
   vulnerability classes catalogued publicly since the 2018 zip-slip
   disclosure and still appearing in tar implementations (e.g. GNU tar
   traversal CVE-2025-45582, node-tar symlink poisoning).
3. **Special and privileged nodes** - device/FIFO members (QM-005) and
   setuid/setgid/world-writable mode bits (QM-007) that many extractors
   faithfully reproduce.
4. **Camouflage** - double extensions and content-magic mismatches
   (QM-008), nested archives that multiply recursively (QM-009),
   hidden dotfile executables and AppleDouble sidecars (QM-013),
   hostile filenames (control chars, leading dashes that become
   argument-injection against `tar --checkpoint-action`-style CLI
   options, NTFS alternate-data-stream colons, reserved device names).
5. **Metadata as an injection channel** - instruction-shaped or
   invisible-character text in names/comments/pax/gzip fields (QM-010).
   Archive listings are routinely fed into agent context; this is the
   same untrusted-data problem as web pages and emails, one layer
   lower. quartermaster flags such text as data and never follows it.
6. **Unreadable input** - truncated/corrupt archives fail closed
   (QM-014) instead of passing silently.

## What quartermaster cannot prove

- **Content semantics.** It sniffs at most 4 KiB per entry. A PE
  executable renamed `.txt` inside a 4 GiB entry is only caught if the
  extension smells wrong; entries larger than the sniff cap get no
  magic check at all, and the report says so.
- **Zip structural attacks below the index level.** Overlapping local
  headers, local-vs-central-directory disagreements and prepended
  garbage are not detected (zipfile hides the local side); if the
  central directory disagrees fatally the archive fails closed as
  UNREADABLE, which is the safe direction.
- **Zip symlink classification without unix mode bits.** Archives
  created by non-unix tools carry no symlink markers; entries are then
  treated as regular files (contents still sniffed/quoted).
- **Anything inside encrypted or exotic-compression entries** (QM-011).
  The engine reports the opacity; the decision to trust blind is left
  to the operator.
- **The extractor's own bugs.** A REFUSE verdict names what the archive
  contains; the operator must still use an extractor that honors the
  verdict. quartermaster never extracts, so it cannot enforce.
- **Sparse tars and crafted pax extensions** are surfaced through
  declared-size budget arithmetic rather than decoded.
- **Social-engineering payloads in ordinary content** (a phishing PDF
  inside a clean archive) are out of scope: the gate protects the
  *machine*, not the reader.

## Alternatives landscape

- **Extraction libraries with guard rails** (e.g. Python's own
  `shutil.unpack_archive` with `filter="data"`, bug-ops/exarch with
  hardlink validation and ratio limits): they enforce safety at
  extraction time, inside the process that is about to be harmed.
  quartermaster is deliberately the *decision* layer before that -
  evidence-cited, verdict-form, agent-facing, and independent of any
  particular extractor.
- **Antivirus/EDR zip-bomb heuristics**: binary classifiers with no
  auditable evidence trail; not embeddable as an agent skill, and not
  deterministic-report shaped.
- **Metadata-only web checkers**: none of the agent-skills variety
  cover symlink/device/name-collision/injection channels together with
  bomb arithmetic in one offline pass.
- **Just running `unzip -l` / `tar -tvf`**: shows names but no budget
  math, no link-escape resolution, no spoof detection, and the listing
  text itself is an injection channel if pasted into agent context.

## What the engine never does

No network access, no subprocesses, no dynamic execution
(`eval`/`exec`/`shell=True` absent from the source, pinned by tests), no <!-- foundry:ignore -->
extraction to disk, no writing anywhere except explicitly requested
report paths (atomic `os.replace` from a same-directory temp file).
Archives are hashed before/after in tests to prove read-only behavior.
Credential-shaped strings found in attacker metadata are masked in
every output surface; real exposed secrets must be rotated.
