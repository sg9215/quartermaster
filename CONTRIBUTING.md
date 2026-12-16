# Contributing

## Ground rules

- **Quality over quantity.** A small, tested, honest change beats a
  large impressive one.
- **Evidence over claims.** Do not weaken or remove a test to make a
  change pass; fix the change or document why the test was wrong.
- **Docs are claims.** If your change alters CLI flags, thresholds,
  finding codes or report fields, update `references/` and the
  examples in the same PR — CI replays the committed reports
  byte-for-byte and fails on drift.

## Development setup

Python 3.10+ and nothing else - the project has zero dependencies.

```sh
git clone https://github.com/sg9215/quartermaster
cd quartermaster
cd tests && python3 -m unittest discover -v
```

## Adding a finding code

1. Extend `CATALOG` in `quartermaster.py` (code, slug, severity,
   description) and decide its verdict class.
2. Implement detection in the right parser path; every finding must
   cite entry + evidence.
3. Add tests in BOTH directions: fires on a crafted hostile fixture,
   stays silent on benign archives.
4. Update `references/finding-codes.md`, `SKILL.md`, the taxonomy
   count badge/claims in `README.md`, and the `codes`-command test.
5. Regenerate examples if any fixture should now demonstrate the new
   code: `python3 examples/build-fixtures.py && bash
   examples/make-examples.sh` — commit both fixtures and reports.

## Adding a format

Parsers live in `parse_*` functions behind `detect_probe_order`.
Keep the never-extract invariant: parse APIs only, bounded reads,
budget aborts, and a `QM-014` fail-closed path. Document the
enumeration cost in `references/engine-design.md`.

## Before opening a PR

```sh
cd tests && python3 -m unittest discover        # all green
bash examples/make-examples.sh                  # verdict pins pass
python3 quartermaster.py inspect examples/fixtures/clean.zip   # exit 0
```

CI additionally replays the committed reports byte-for-byte, so
regenerate them if you touched report rendering.

## Style

One engine file, stdlib only. No new dependencies. Prefer boring,
maintainable code over impressive architecture — the whole point of
this project is that the boring version is verifiable.
