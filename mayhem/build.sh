#!/usr/bin/env bash
#
# mayhem/build.sh — build pg_hint_plan's fuzz harnesses and its regression-test module.
#
# pg_hint_plan is a PostgreSQL extension; PostgreSQL (pinned, uninstrumented) is prebuilt in the
# image under $PG_DEPS (see mayhem/Dockerfile). Everything this script writes goes to
# mayhem/build/ (gitignored), so it is re-runnable, offline, and works from a `git clean -ffdX` tree.
#
#   1) the extension with its normal PGXS flags  -> mayhem/build/test/{lib,share/extension}
#      (loaded by test.sh's regression run and by the template data directory below)
#   2) a template data directory with the regression schemas (sql/init.sql, sql/ut-init.sql) and a non-superuser
#      role "fuzz"                                -> mayhem/build/pgdata-template
#   3) the extension with $SANITIZER_FLAGS + SanCov, linked in-process with the PostgreSQL backend
#      and mayhem/harness/pg_hint_plan_fuzz.c, three modes, each also as a -standalone reproducer
#                                                 -> mayhem/build/fuzz_{sql,hint,hint_table}[-standalone]
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${PG_DEPS:=/opt/toolchains/deps/postgres-20devel-b7822f9}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

PG_CONFIG="$PG_DEPS/bin/pg_config"
PGBIN="$PG_DEPS/bin"
INC="-I$SRC -I$($PG_CONFIG --includedir-server)"
B="$SRC/mayhem/build"
cd "$SRC"
mkdir -p "$B/test/lib" "$B/test/share/extension" "$B/fuzz"

# The lexer, generated as upstream's PGXS build does (flex query_scan.l).
flex -o "$B/query_scan.c" query_scan.l

# 1) Regression-test module, normal PGXS flags (what `make` would use).
TEST_CFLAGS="$($PG_CONFIG --cflags) $($PG_CONFIG --cflags_sl) $COVERAGE_FLAGS"
$CC $TEST_CFLAGS $INC -c pg_hint_plan.c -o "$B/test/pg_hint_plan.o"
$CC $TEST_CFLAGS $INC -c "$B/query_scan.c" -o "$B/test/query_scan.o"
$CC -shared $COVERAGE_FLAGS "$B/test/pg_hint_plan.o" "$B/test/query_scan.o" -o "$B/test/lib/pg_hint_plan.so"
cp pg_hint_plan.control pg_hint_plan--*.sql "$B/test/share/extension/"

# 2) Template data directory for the fuzzers: initdb + the regression schema + role "fuzz".
T="$B/pgdata-template"
SOCK="$(mktemp -d "${TMPDIR:-/tmp}/phpsock.XXXXXX")"
rm -rf "$T"
"$PGBIN/initdb" -D "$T" -U postgres --no-sync --encoding=UTF8 --locale=C >/dev/null
cat >> "$T/postgresql.conf" <<CONF
shared_preload_libraries = '$B/test/lib/pg_hint_plan'
extension_control_path = '\$system:$B/test/share'
compute_query_id = on
listen_addresses = ''
dynamic_shared_memory_type = mmap
CONF
"$PGBIN/pg_ctl" -D "$T" -o "-k $SOCK -p 5498" -w -l "$B/pgdata-template.log" start >/dev/null
trap '"$PGBIN/pg_ctl" -D "$T" -m fast -w stop >/dev/null 2>&1 || true; rm -rf "$SOCK"' EXIT
PSQL=("$PGBIN/psql" -X -q -v ON_ERROR_STOP=1 -h "$SOCK" -p 5498 -U postgres -d postgres)
"${PSQL[@]}" -f sql/init.sql >/dev/null
"${PSQL[@]}" -f sql/ut-init.sql >/dev/null
"${PSQL[@]}" <<'SQL'
CREATE ROLE fuzz;
GRANT CREATE, USAGE ON SCHEMA public TO fuzz;
GRANT USAGE ON SCHEMA s0, s1, s2, hint_plan TO fuzz;
-- read-only on the template's tables: a rolled-back write would still leave dead rows that change
-- later plans (DML is still planned with its hints; the permission check fails at executor start)
GRANT SELECT ON ALL TABLES IN SCHEMA public, s0, s1, s2, hint_plan TO fuzz;
-- frozen and analyzed, so the harness's periodic VACUUM (FREEZE) changes no table's size or stats
VACUUM (FREEZE, ANALYZE);
SQL
"$PGBIN/pg_ctl" -D "$T" -m fast -w stop >/dev/null
trap 'rm -rf "$SOCK"' EXIT
rm -f "$T/postmaster.pid" "$T/postmaster.opts"
# readable by any uid that runs a fuzzer (each copies it into a private, 0700 scratch dir)
chmod -R a+rX "$T"

# 3) Fuzz harnesses: the extension instrumented, the backend linked in-process.
# UBSan's -fsanitize=function is relaxed (only when sanitizers are on): pg_hint_plan dispatches every
# hint through generic Hint function pointers whose targets take the concrete subtype (e.g.
# LeadingHintParse(LeadingHint *, ...)), so that check fires on the first hint of every input.
# ASan and the rest of UBSan stay on and halting.
RELAX=""; case "$SANITIZER_FLAGS" in *undefined*) RELAX="-fno-sanitize=function" ;; esac
FUZZ_CFLAGS="$SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -fwrapv -fno-strict-aliasing -fexcess-precision=standard -Wno-unused-command-line-argument"
$CC $FUZZ_CFLAGS $INC -c pg_hint_plan.c -o "$B/fuzz/pg_hint_plan.o"
$CC $FUZZ_CFLAGS $INC -c "$B/query_scan.c" -o "$B/fuzz/query_scan.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"
PGLIBS="-Wl,--whole-archive $PG_DEPS/lib/libpostgres_backend.a -Wl,--no-whole-archive \
  $PG_DEPS/lib/libpgcommon_srv.a $PG_DEPS/lib/libpgport_srv.a -lm -ldl -lpthread -rdynamic"
for mode in sql:FUZZ_SQL hint:FUZZ_HINT hint_table:FUZZ_HINT_TABLE; do
  name="fuzz_${mode%%:*}"
  $CC $FUZZ_CFLAGS $INC -DFUZZ_MODE="${mode#*:}" -DPG_BIN="\"$PGBIN/postgres\"" -DFUZZ_TEMPLATE="\"$T\"" \
    -c mayhem/harness/pg_hint_plan_fuzz.c -o "$B/fuzz/$name.o"
  OBJS="$B/fuzz/$name.o $B/fuzz/pg_hint_plan.o $B/fuzz/query_scan.o $B/fuzz/lsan_off.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $OBJS $PGLIBS -o "$B/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" $OBJS $PGLIBS -o "$B/$name-standalone"
done
ls -l "$B"/fuzz_*
