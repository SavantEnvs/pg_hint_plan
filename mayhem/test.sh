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

# EDIT: RUN the test runner that mayhem/build.sh produced, then map its output to counts.
#   ctest:        (cd build-tests && ctest) ; parse "<P> tests passed, <F> failed out of <T>"
#   gtest binary: ./build-tests/<prog> ; parse "[==========] N ... ran." / "[  PASSED  ] P" / "[ SKIPPED ] S"
#   make/minunit: ./out/<runner> ; parse its pass/fail/total
# Do NOT compile here — if the runner is absent, fail (build.sh should have produced it).

# Upstream's regression suite (pg_regress golden-output diffs over sql/*.sql vs expected/*.out),
# run against a throwaway cluster that preloads the module mayhem/build.sh built with normal flags.
# Left out: hypopg (needs the third-party hypopg extension) and oldextversions (walks every
# historical extension version).
: "${PG_DEPS:=/opt/toolchains/deps/postgres-20devel-b7822f9}"
PGBIN="$PG_DEPS/bin"
B="$SRC/mayhem/build"
REGRESS="$("$PGBIN/pg_config" --pkglibdir)/pgxs/src/test/regress/pg_regress"
TESTS="init base_plan pg_hint_plan ut-init ut-A ut-S ut-J ut-L ut-G ut-R ut-fdw ut-W ut-T ut-fini plpgsql hint_table disable_index query_parser"
for f in "$REGRESS" "$PGBIN/postgres" "$B/test/lib/pg_hint_plan.so"; do
  [ -x "$f" ] || [ -f "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf pg_regress 0 1 0; exit 1; }
done
W="$(mktemp -d "${TMPDIR:-/tmp}/php-test.XXXXXX")"
PORT=5497
cleanup() { "$PGBIN/pg_ctl" -D "$W/data" -m immediate -w stop >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
"$PGBIN/initdb" -D "$W/data" -U postgres --no-sync --encoding=UTF8 --locale=C >/dev/null || { emit_ctrf pg_regress 0 1 0; exit 1; }
cat >> "$W/data/postgresql.conf" <<CONF
shared_preload_libraries = 'pg_hint_plan'
dynamic_library_path = '\$libdir:$B/test/lib'
extension_control_path = '\$system:$B/test/share'
listen_addresses = ''
dynamic_shared_memory_type = mmap
CONF
"$PGBIN/pg_ctl" -D "$W/data" -o "-k $W -p $PORT" -w -l "$W/server.log" start >/dev/null \
  || { cat "$W/server.log" >&2; emit_ctrf pg_regress 0 1 0; exit 1; }
cd "$SRC"
"$REGRESS" --inputdir="$SRC" --outputdir="$W/out" --bindir="$PGBIN" --host="$W" --port="$PORT" \
  --user=postgres --dbname=contrib_regression --encoding=UTF8 $TESTS > "$W/regress.log" 2>&1
rc=$?
cat "$W/regress.log"
[ -f "$W/out/regression.diffs" ] && head -100 "$W/out/regression.diffs"
passed=$(grep -cE '^ok [0-9]+' "$W/regress.log")
failed=$(grep -cE '^not ok [0-9]+' "$W/regress.log")
expected=$(echo $TESTS | wc -w)
# every requested test must have reported (a run that dies early must not pass)
missing=$(( expected - passed - failed )); [ "$missing" -gt 0 ] && failed=$(( failed + missing ))
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1
emit_ctrf pg_regress "$passed" "$failed" 0
