#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build/test"
[ -x "$SRC/mayhem/build/oracle_selftest" ] && [ -f "$B/CTestTestfile.cmake" ] || { echo "test build missing — run mayhem/build.sh" >&2; emit_ctrf "ctest+oracle" 0 1 0; exit 1; }

passed=0; failed=0; skipped=0

# 1) Upstream's own ObjC test suite (Test/, via ctest). Each test is one JUnit testcase.
junit="$(mktemp)"
(cd "$B" && ctest -j"$MAYHEM_JOBS" --timeout 120 --output-junit "$junit") >/tmp/ctest.log 2>&1
tail -5 /tmp/ctest.log
p=$(grep -c '<testcase .*status="run"' "$junit" || true)
f=$(grep -c '<failure' "$junit" || true)
s=$(grep -c '<skipped' "$junit" || true)
total=$(grep -c '<testcase ' "$junit" || true)
rm -f "$junit"
if [ "$total" -eq 0 ]; then failed=$((failed + 1)); fi
passed=$((passed + total - f - s)); failed=$((failed + f)); skipped=$((skipped + s))

# 2) Known-answer oracle: the runtime APIs the fuzz targets drive, diffed against golden output.
#    (ctest only checks exit codes; this asserts values, so a neutered runtime fails here.)
if "$SRC/mayhem/build/oracle_selftest" > /tmp/oracle.out 2>&1 && diff -u "$SRC/mayhem/oracle_selftest.expected" /tmp/oracle.out; then
  passed=$((passed + 1))
else
  echo "oracle_selftest: output differs from mayhem/oracle_selftest.expected" >&2
  failed=$((failed + 1))
fi

emit_ctrf "ctest+oracle" "$passed" "$failed" "$skipped"
