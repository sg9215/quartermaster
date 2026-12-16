#!/usr/bin/env bash
# Regenerate the committed example REPORTS from the committed fixtures.
# The fixtures themselves are built once by build-fixtures.py and are
# byte-pinned inputs; this script only re-runs the engine on them, so
# the reports are byte-replayable in CI regardless of zlib versions.
#
# Usage: bash examples/make-examples.sh   (from anywhere; paths are
# resolved relative to this script's directory)
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
ENGINE="$HERE/../quartermaster.py"
REPORTS="$HERE/reports"
mkdir -p "$REPORTS"

run() {  # run <fixture> <stem> <expected-exit>
    local fixture="$1" stem="$2" want="$3"
    set +e
    python3 "$ENGINE" inspect "fixtures/$fixture" \
        --report "reports/$stem.report.md" \
        --json "reports/$stem.report.json" > /dev/null 2>&1
    local got=$?
    set -e
    if [ "$got" -ne "$want" ]; then
        echo "FAIL: $fixture expected exit $want, got $got" >&2
        exit 1
    fi
    echo "ok: $fixture (exit $got)"
}

set -e
run zipslip.zip          zipslip          2   # REFUSE
run bomb.zip             bomb             2   # REFUSE
run evil-tar.tar.gz      evil-tar         2   # REFUSE
run spoof-and-hidden.zip spoof-and-hidden 1   # CAUTION
run nested-and-inject.zip nested-and-inject 1   # CAUTION
run clean.zip            clean            0   # CLEAR
run dirty.gz             dirty-gz         2   # REFUSE

# verdict pins: the committed reports must carry the right verdicts
for stem_verdict in "zipslip REFUSE" "bomb REFUSE" "evil-tar REFUSE" \
                    "spoof-and-hidden CAUTION" "nested-and-inject CAUTION" \
                    "clean CLEAR" "dirty-gz REFUSE"; do
    set -- $stem_verdict
    if ! grep -q "\*\*Verdict:\*\* \*\*$2\*\*" "reports/$1.report.md"; then
        echo "FAIL: $1 report is not $2" >&2
        exit 1
    fi
done

echo "all example reports regenerated and pinned"
