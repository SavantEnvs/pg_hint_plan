/*
 * In-process libFuzzer harness for pg_hint_plan.
 *
 * pg_hint_plan is a PostgreSQL extension: its only untrusted input is SQL text (its leading
 * hint comment) or a row of the hint_plan.hints table, read inside a backend.
 * This harness links the PostgreSQL backend (pinned build under /opt/toolchains/deps, without
 * main.o) together with the sanitized pg_hint_plan objects, boots a standalone (single-user)
 * backend once on a private copy of a template data directory, calls the extension's own
 * _PG_init() in place of shared_preload_libraries, and then, per input, runs SQL through
 * SPI inside a transaction that is always rolled back.
 *
 * Build-time mode (-DFUZZ_MODE=...):
 *   FUZZ_SQL         input = a whole (multi-statement) SQL string, allow-listed statement kinds
 *   FUZZ_HINT        input = hint text, run as a leading hint comment of fixed EXPLAIN queries
 *   FUZZ_HINT_TABLE  input = hints column of hint_plan.hints for a fixed query's query_id
 *
 * State kept across inputs, on purpose: the booted backend and its database. Every input runs
 * in its own transaction that is aborted, so what it did (DDL, DML, SET) is invisible to the
 * next input; session state a rollback does not undo is reset explicitly after each input
 * (prepared statements, advisory locks). Inputs run as the non-superuser role "fuzz" inside a
 * security-restricted operation, so they cannot change role, signal the backend, or read/write
 * server files.
 *
 * A rolled-back write still leaves dead row versions on disk and uses up a transaction ID, and a
 * single-user backend has no autovacuum. The planner sizes tables from their real block count,
 * so dead rows would make plans drift over a run; unfrozen XIDs would end in wraparound. So:
 *   - "fuzz" may only SELECT from the template's tables (mayhem/build.sh). INSERT/UPDATE/DELETE/
 *     MERGE on them are still parsed and planned with the hint, as permissions are checked at
 *     executor start, after planning; then they fail. Tables an input creates go away with its
 *     transaction (their files are unlinked at abort).
 *   - fuzz_hint_table's own row in hint_plan.hints is vacuumed away (VACUUM (FREEZE), run as a
 *     top-level command) after every input, which truncates the table back to its template size.
 *     The row is inserted with a fixed id, so the table's identity sequence (nextval() is not
 *     rolled back) never moves.
 *   - Every VACUUM_ALL_EVERY inputs that used an XID (catalog rows of a rolled-back CREATE, say),
 *     the whole database is VACUUM (FREEZE)d, which bounds catalog bloat and keeps the database far
 *     from wraparound. The template is VACUUM (FREEZE, ANALYZE)d at build time, so this changes no
 *     user table's size or statistics.
 * What still persists: dead catalog rows between two whole-database vacuums (catalog sizes do
 * not enter the cost of a user query's plan) and free index space a vacuum recycles.
 *
 * ereport(ERROR) is the backend's normal way to reject input; it unwinds through the
 * backend's own PG_TRY/PG_CATCH (sigsetjmp), which is how every PostgreSQL caller handles
 * errors, and the transaction is then aborted.
 */
#include "postgres.h"

#include <dirent.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/pg_type.h"
#include "commands/prepare.h"
#include "commands/vacuum.h"
#include "executor/spi.h"
#include "miscadmin.h"
#include "nodes/parsenodes.h"
#include "parser/parse_node.h"
#include "parser/parser.h"
#include "postmaster/postmaster.h"
#include "storage/fd.h"
#include "storage/ipc.h"
#include "storage/lock.h"
#include "storage/proc.h"
#include "storage/shmem_internal.h"
#include "tcop/tcopprot.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/memutils.h"
#include "utils/snapmgr.h"
#include "utils/timeout.h"

#ifndef PG_BIN
#error "PG_BIN must name the postgres binary of the linked backend build"
#endif
#ifndef FUZZ_TEMPLATE
#error "FUZZ_TEMPLATE must name the template data directory"
#endif

#define FUZZ_SQL 1
#define FUZZ_HINT 2
#define FUZZ_HINT_TABLE 3
#ifndef FUZZ_MODE
#define FUZZ_MODE FUZZ_SQL
#endif

extern void _PG_init(void);

/*
 * Defined by the backend's main/main.c, which is not linked (the harness is the program).
 * The only dispatch option this harness passes is "--single".
 */
const char *progname;

DispatchOption
parse_dispatch_option(const char *name)
{
	return strcmp(name, "single") == 0 ? DISPATCH_SINGLE : DISPATCH_POSTMASTER;
}

static MemoryContext fuzz_cxt;
static Oid	fuzz_role = InvalidOid;
static int64 table_query_id = 0;

/* Fixed, plannable queries over the sql/init.sql schema (joins, inheritance, CTE, subquery). */
static const char *const fixed_queries[] = {
	"EXPLAIN (COSTS false) SELECT * FROM t1, t2, t3 WHERE t1.id = t2.id AND t2.id = t3.id AND t1.val < 10",
	"EXPLAIN (COSTS false) SELECT * FROM p1 JOIN t1 ON p1.id = t1.id WHERE p1.id >= 50 AND p1.id <= 51",
	"EXPLAIN (COSTS false) WITH c1 AS (SELECT max(t1.id) FROM t1 WHERE t1.id < 10) "
	"SELECT * FROM t2, c1 WHERE t2.id = c1.max AND t2.id IN (SELECT id FROM t3 WHERE val > 1)",
	"EXPLAIN (COSTS false) SELECT * FROM p2 WHERE val > '1' AND id < 10 ORDER BY val",
};
#define TABLE_QUERY "SELECT * FROM t1, t2 WHERE t1.id = t2.id AND t1.val < 10"

static char scratch_dir[MAXPGPATH];

/*
 * While the backend is being set up, a FATAL report would make PostgreSQL exit(1) quietly (its
 * message filtered by log_min_messages): turn it into an abort with the message on stderr, so a
 * setup failure in any runtime environment is a visible crash, never a silent exit.
 */
static bool in_setup = true;

static void
setup_fatal_hook(ErrorData *edata)
{
	if (in_setup && edata->elevel >= FATAL)
	{
		fprintf(stderr, "pg_hint_plan_fuzz: setup failed: %s\n",
				edata->message ? edata->message : "?");
		abort();
	}
}

/* $TMPDIR, then /tmp, then the working directory: the first one that is writable */
static const char *
scratch_parent(void)
{
	static char cwdbuf[MAXPGPATH];
	const char *tmp = getenv("TMPDIR");

	if (tmp && *tmp && access(tmp, W_OK | X_OK) == 0)
		return tmp;
	if (access("/tmp", W_OK | X_OK) == 0)
		return "/tmp";
	if (getcwd(cwdbuf, sizeof(cwdbuf)) != NULL && access(cwdbuf, W_OK | X_OK) == 0)
		return cwdbuf;
	fprintf(stderr, "pg_hint_plan_fuzz: no writable scratch directory ($TMPDIR, /tmp, cwd)\n");
	abort();
}

static void
remove_tree(const char *path)
{
	DIR		   *d = opendir(path);
	struct dirent *de;
	char		p[MAXPGPATH];

	if (d)
	{
		while ((de = readdir(d)) != NULL)
		{
			struct stat st;

			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
				continue;
			snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
			if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode))
				remove_tree(p);
			else
				unlink(p);
		}
		closedir(d);
	}
	rmdir(path);
}

/* remove this process's private copy of the data directory when the fuzzer exits */
static void
remove_scratch(void)
{
	if (scratch_dir[0])
		remove_tree(scratch_dir);
}

/* copy a directory tree (the template data directory) */
static void
copy_tree(const char *from, const char *to)
{
	DIR		   *d;
	struct dirent *de;
	struct stat st;
	char		a[MAXPGPATH], b[MAXPGPATH];

	if (mkdir(to, 0700) != 0)
	{
		perror(to);
		abort();
	}
	d = opendir(from);
	if (!d)
	{
		perror(from);
		abort();
	}
	while ((de = readdir(d)) != NULL)
	{
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
			strcmp(de->d_name, "postmaster.pid") == 0)
			continue;
		snprintf(a, sizeof(a), "%s/%s", from, de->d_name);
		snprintf(b, sizeof(b), "%s/%s", to, de->d_name);
		if (lstat(a, &st) != 0)
			abort();
		if (S_ISDIR(st.st_mode))
			copy_tree(a, b);
		else
		{
			FILE	   *in = fopen(a, "rb"), *out = fopen(b, "wb");
			char		buf[65536];
			size_t		n;

			if (!in || !out)
			{
				perror(b);
				abort();
			}
			while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
				fwrite(buf, 1, n, out);
			fclose(in);
			fclose(out);
			chmod(b, 0600);
		}
	}
	closedir(d);
}

#ifndef VACUUM_ALL_EVERY
#define VACUUM_ALL_EVERY 65536
#endif
static uint64 xid_inputs = 0;

/*
 * Run one VACUUM as a top-level utility command, as the bootstrap superuser: VACUUM manages its
 * own transactions and refuses to run inside a transaction block or SPI (PreventInTransactionBlock).
 * Its parse tree and PortalContext (ExecVacuum's cross-transaction storage) live in a context of
 * their own that survives VACUUM's internal commits. A failure is a harness bug: abort.
 */
static void
vacuum_toplevel(const char *sql)
{
	MemoryContext vcxt = AllocSetContextCreate(TopMemoryContext, "fuzz vacuum",
											   ALLOCSET_DEFAULT_SIZES);
	MemoryContext save_portal = PortalContext;

	StartTransactionCommand();
	PortalContext = vcxt;
	PG_TRY();
	{
		MemoryContext old = MemoryContextSwitchTo(vcxt);
		List	   *raw = raw_parser(sql, RAW_PARSE_DEFAULT);
		ParseState *pstate = make_parsestate(NULL);

		pstate->p_sourcetext = sql;
		MemoryContextSwitchTo(old);
		ExecVacuum(pstate, castNode(VacuumStmt, linitial_node(RawStmt, raw)->stmt), true);
	}
	PG_CATCH();
	{
		ErrorData  *edata;

		MemoryContextSwitchTo(TopMemoryContext);
		edata = CopyErrorData();
		fprintf(stderr, "pg_hint_plan_fuzz: \"%s\" failed: %s\n", sql,
				edata->message ? edata->message : "?");
		abort();
	}
	PG_END_TRY();
	CommitTransactionCommand();
	PortalContext = save_portal;
	MemoryContextDelete(vcxt);
	MemoryContextSwitchTo(fuzz_cxt);
}

/*
 * Run one SQL string through SPI in a transaction that is always rolled back.  If setup is set,
 * it runs first (as the same user, with the nargs parameters) and must insert one row: it is the
 * harness's own statement, so if it fails the harness aborts instead of fuzzing nothing.
 */
static void
run_sql(const char *sql, bool check_allowlist, bool as_fuzz_role,
		const char *setup, int nargs, Oid *argtypes, Datum *values)
{
	bool		used_xid;
	volatile bool in_setup_stmt = false;

	MemoryContextSwitchTo(fuzz_cxt);
	StartTransactionCommand();
	if (as_fuzz_role)
		SetUserIdAndSecContext(fuzz_role, SECURITY_RESTRICTED_OPERATION);
	PG_TRY();
	{
		bool		ok = true;

		debug_query_string = sql;
		if (check_allowlist)
		{
			List	   *raw = raw_parser(sql, RAW_PARSE_DEFAULT);
			ListCell   *lc;

			foreach(lc, raw)
			{
				Node	   *stmt = castNode(RawStmt, lfirst(lc))->stmt;

				switch (nodeTag(stmt))
				{
					case T_SelectStmt:
					case T_InsertStmt:
					case T_UpdateStmt:
					case T_DeleteStmt:
					case T_MergeStmt:
					case T_ExplainStmt:
					case T_VariableSetStmt:
					case T_DoStmt:
					case T_CreateStmt:
					case T_IndexStmt:
					case T_ViewStmt:
					case T_CreateTableAsStmt:
					case T_CreateFunctionStmt:
						break;
					case T_VacuumStmt:
						/* ANALYZE only (transactional); VACUUM cannot run in a transaction */
						if (((VacuumStmt *) stmt)->is_vacuumcmd)
							ok = false;
						break;
					default:
						ok = false;
				}
			}
		}
		if (ok)
		{
			SPI_connect();
			PushActiveSnapshot(GetTransactionSnapshot());
			if (setup)
			{
				int			rc;

				in_setup_stmt = true;
				rc = SPI_execute_with_args(setup, nargs, argtypes, values, NULL, false, 0);
				if (rc != SPI_OK_INSERT || SPI_processed != 1)
				{
					fprintf(stderr, "pg_hint_plan_fuzz: setup statement returned %d (%llu rows)\n",
							rc, (unsigned long long) SPI_processed);
					abort();
				}
				in_setup_stmt = false;
			}
			SPI_execute(sql, false, 0);
			PopActiveSnapshot();
			SPI_finish();
		}
	}
	PG_CATCH();
	{
		MemoryContextSwitchTo(fuzz_cxt);
		if (in_setup_stmt)
		{
			ErrorData  *edata = CopyErrorData();

			fprintf(stderr, "pg_hint_plan_fuzz: setup statement failed: %s\n", edata->message);
			abort();
		}
		FlushErrorState();
	}
	PG_END_TRY();
	debug_query_string = NULL;
	used_xid = TransactionIdIsValid(GetTopTransactionIdIfAny());
	AbortCurrentTransaction();
	MemoryContextSwitchTo(fuzz_cxt);
	/* session state that a transaction abort does not undo */
	DropAllPreparedStatements();
	LockReleaseAll(USER_LOCKMETHOD, true);
	MemoryContextReset(fuzz_cxt);
	/* on-disk state that it does not undo (see the header comment) */
#if FUZZ_MODE == FUZZ_HINT_TABLE
	vacuum_toplevel("VACUUM (FREEZE) hint_plan.hints");
#endif
	if (used_xid && ++xid_inputs % VACUUM_ALL_EVERY == 0)
		vacuum_toplevel("VACUUM (FREEZE)");
}

/* query_id of TABLE_QUERY, read from EXPLAIN (VERBOSE) */
static int64
lookup_query_id(void)
{
	int64		qid = 0;

	StartTransactionCommand();
	SPI_connect();
	PushActiveSnapshot(GetTransactionSnapshot());
	if (SPI_execute("EXPLAIN (VERBOSE, COSTS false) " TABLE_QUERY, false, 0) == SPI_OK_UTILITY)
	{
		for (uint64 i = 0; i < SPI_processed; i++)
		{
			char	   *line = SPI_getvalue(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1);
			char	   *p = line ? strstr(line, "Query Identifier: ") : NULL;

			if (p)
				qid = strtoll(p + strlen("Query Identifier: "), NULL, 10);
		}
	}
	PopActiveSnapshot();
	SPI_finish();
	CommitTransactionCommand();
	return qid;
}

/* defined only when linked with libFuzzer */
extern int	LLVMFuzzerRunDriver(int *argc, char ***argv,
								int (*cb) (const uint8_t *, size_t)) __attribute__((weak));

/* "<cwd>/<rel>" for a relative path, or the path itself */
static char *
absolutize(const char *cwd, const char *path)
{
	char	   *r;

	if (path[0] == '/' || path[0] == '\0')
		return strdup(path);
	r = malloc(strlen(cwd) + strlen(path) + 2);
	sprintf(r, "%s/%s", cwd, path);
	return r;
}

/*
 * The backend works relative to its data directory (ChangeToDataDir() below), and libFuzzer
 * (and the standalone driver) only read argv AFTER LLVMFuzzerInitialize returns.  So every
 * path argument is made absolute against the original working directory here, and crash
 * artifacts default to that directory instead of the data directory.
 */
static void
absolutize_args(int *argc, char ***argv)
{
	static const char *const path_flags[] = {
		"-artifact_prefix=", "-exact_artifact_path=", "-dict=", "-seed_inputs=",
		"-merge_control_file=", "-features_dir=", "-mutation_graph_file=",
		"-dump_coverage_dir=", "-stop_file=", NULL
	};
	char		cwd[MAXPGPATH];
	char	  **nv;
	int			n = 0;
	bool		have_prefix = false;

	if (!argc || !argv || !*argv || getcwd(cwd, sizeof(cwd)) == NULL)
		return;
	nv = calloc(*argc + 2, sizeof(char *));
	for (int i = 0; i < *argc; i++)
	{
		const char *a = (*argv)[i];
		char	   *out = NULL;

		if (i == 0)
			out = strdup(a);
		else if (a[0] != '-')
			out = absolutize(cwd, a);
		else
		{
			for (int k = 0; path_flags[k]; k++)
			{
				size_t		l = strlen(path_flags[k]);

				if (strncmp(a, path_flags[k], l) == 0)
				{
					char	   *p = absolutize(cwd, a + l);

					out = malloc(l + strlen(p) + 1);
					sprintf(out, "%s%s", path_flags[k], p);
					free(p);
					if (k == 0)
						have_prefix = true;
					break;
				}
			}
			if (!out)
				out = strdup(a);
		}
		nv[n++] = out;
	}
	/* libFuzzer only: the standalone driver treats every argument as an input file */
	if (!have_prefix && n > 0 && LLVMFuzzerRunDriver != NULL)
	{
		char	   *p = malloc(strlen(cwd) + sizeof("-artifact_prefix=/"));

		sprintf(p, "-artifact_prefix=%s/", cwd);
		nv[n++] = p;
	}
	nv[n] = NULL;
	*argc = n;
	*argv = nv;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char		datadir[MAXPGPATH];
	const char *tmp;
	char		dopt[MAXPGPATH + 2];
	char	   *av[] = {
		(char *) PG_BIN, "--single", dopt,
		"-c", "shared_preload_libraries=",
		"-c", "session_preload_libraries=",
		"-c", "local_preload_libraries=",
		"-c", "log_min_messages=fatal",
		"-c", "client_min_messages=error",
		"-c", "compute_query_id=on",
		"-c", "fsync=off",
		"-c", "dynamic_shared_memory_type=mmap",
		"-c", "max_parallel_workers_per_gather=0",
		"-c", "shared_buffers=16MB",
		NULL
	};
	int			ac = lengthof(av) - 1;
	const char *dbname = NULL;

	/*
	 * PostgreSQL's checkDataDir() sets the process umask to 077 for its data files. The umask is
	 * restored once the backend is up: under 077 every corpus entry and crash artifact libFuzzer
	 * writes would be owner-only, which Mayhem cannot read back (the run then fails with an
	 * "internal error" before fuzzing starts). The backend creates its own files with explicit
	 * modes, so it is unaffected.
	 */
	mode_t		saved_umask = umask(022);

	umask(saved_umask);
	absolutize_args(argc, argv);
	tmp = scratch_parent();
	snprintf(datadir, sizeof(datadir), "%s/pg_hint_plan_fuzz.XXXXXX", tmp);
	if (!mkdtemp(datadir))
	{
		perror("mkdtemp");
		abort();
	}
	strlcpy(scratch_dir, datadir, sizeof(scratch_dir));
	atexit(remove_scratch);
	strlcat(datadir, "/data", sizeof(datadir));
	copy_tree(FUZZ_TEMPLATE, datadir);
	snprintf(dopt, sizeof(dopt), "-D%s", datadir);

	/* what the backend's main() does before dispatching to single-user mode */
	progname = "postgres";
	MyProcPid = getpid();
	MemoryContextInit();
	emit_log_hook = setup_fatal_hook;
	/* no client: nothing but libFuzzer's own lines may reach stdout/stderr */
	whereToSendOutput = DestNone;
	(void) set_stack_base();
	setlocale(LC_ALL, "C");
	unsetenv("LC_ALL");
	InitStandaloneProcess(PG_BIN);
	InitializeGUCOptions();
	process_postgres_switches(ac, av, PGC_POSTMASTER, &dbname);
	if (!SelectConfigFiles(datadir, progname))
		abort();
	checkDataDir();
	ChangeToDataDir();
	CreateDataDirLockFile(false);
	LocalProcessControlFile(false);
	RegisterBuiltinShmemCallbacks();

	/* the extension, statically linked, instead of shared_preload_libraries */
	process_shared_preload_libraries_in_progress = true;
	_PG_init();
	process_shared_preload_libraries_in_progress = false;
	process_shared_preload_libraries();	/* the (empty) list; marks preload as done */

	InitializeMaxBackends();
	InitPostmasterChildSlots();
	InitializeFastPathLocks();
	process_shmem_requests();
	ShmemCallRequestCallbacks();
	InitializeShmemGUCs();
	InitializeWalConsistencyChecking();
	CreateSharedMemoryAndSemaphores();
	set_max_safe_fds();
	PgStartTime = GetCurrentTimestamp();
	InitProcess();

	InitializeTimeouts();
	BaseInit();
	InitPostgres("postgres", InvalidOid, "mayhem_bootstrap_unused", InvalidOid, 0, NULL);
	SetProcessingMode(NormalProcessing);
	whereToSendOutput = DestNone;

	fuzz_cxt = AllocSetContextCreate(TopMemoryContext, "fuzz", ALLOCSET_DEFAULT_SIZES);

	StartTransactionCommand();
	fuzz_role = get_role_oid("fuzz", false);
	CommitTransactionCommand();

#if FUZZ_MODE == FUZZ_HINT_TABLE
	SetConfigOption("pg_hint_plan.enable_hint_table", "on", PGC_SUSET, PGC_S_OVERRIDE);
	table_query_id = lookup_query_id();
	if (table_query_id == 0)
	{
		fprintf(stderr, "could not determine query_id of the fixed query\n");
		abort();
	}
#endif
	in_setup = false;
	emit_log_hook = NULL;
	umask(saved_umask);
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char	   *in;

	/* SQL text cannot contain NUL bytes */
	if (memchr(data, 0, size) != NULL)
		return -1;
	in = malloc(size + 1);
	memcpy(in, data, size);
	in[size] = '\0';

#if FUZZ_MODE == FUZZ_SQL
	run_sql(in, true, true, NULL, 0, NULL, NULL);
#elif FUZZ_MODE == FUZZ_HINT
	/* input is the body of one hint comment: it cannot contain the comment terminator */
	if (strstr(in, "*/") != NULL)
	{
		free(in);
		return -1;
	}
	for (size_t i = 0; i < lengthof(fixed_queries); i++)
	{
		size_t		n = size + strlen(fixed_queries[i]) + 16;
		char	   *q = malloc(n);

		snprintf(q, n, "/*+ %s */ %s", in, fixed_queries[i]);
		run_sql(q, false, true, NULL, 0, NULL, NULL);
		free(q);
	}
#else
	{
		/*
		 * Insert the row as superuser (the table is not writable by "fuzz"), then plan.  The row
		 * gets a fixed id so the table's identity sequence is never advanced: nextval() is not
		 * rolled back, so it would carry state from input to input and run out after 2^31 inputs.
		 */
		static const char *const setup =
			"INSERT INTO hint_plan.hints(id, query_id, application_name, hints) VALUES (1, $1, '', $2)";
		static const char *const body = "EXPLAIN (COSTS false) " TABLE_QUERY;
		Oid			types[2] = {INT8OID, TEXTOID};
		Datum		vals[2];

		MemoryContextSwitchTo(fuzz_cxt);
		vals[0] = Int64GetDatum(table_query_id);
		vals[1] = PointerGetDatum(cstring_to_text(in));
		run_sql(body, false, false, setup, 2, types, vals);
	}
#endif
	free(in);
	return 0;
}
