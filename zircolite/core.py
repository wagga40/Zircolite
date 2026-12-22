"""
Core processing engine for Zircolite.

This module contains the ZircoliteCore class for:
- Database connection and management
- Event insertion and querying
- Rule execution and result handling
- Output generation (JSON/CSV)
"""

import csv
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import time as _time_module
from collections.abc import Callable, Sequence
from contextlib import closing, suppress
from functools import lru_cache
from operator import itemgetter
from pathlib import Path
from sqlite3 import Error
from typing import TYPE_CHECKING, Any, Optional

import regex as regex_engine
from pyroaring import BitMap64

from ._json import dumps_indented, loads
from .config import ProcessingConfig
from .console import (
    build_detection_table,
    console,
    is_quiet,
    literal,
    sort_key_severity,
)
from .correlations import (
    CORRELATION_COLUMNS,
    alert_rows,
    describe_diagnostics,
    distinct_events,
    is_correlation_plan_rule,
    plan_problem,
)
from .evtx_slices import EvtxSlice
from .formats import json_array_requested
from .fulltext import (
    FIELD,
    clean,
    ensure_provenance,
    require_provenance,
    reset_provenance,
    source_values,
)
from .performance import FileMetrics, timed_stage
from .prefilter import (
    AUTO_MIN_QUERIES,
    AUTO_MIN_ROWS,
    NO_ROWS,
    prepare_rules,
    rule_queries,
    search_form,
    unclocked_length,
)
from .progress import BoardSlot, Reporter, Steps
from .results import RowSpool, write_result_json
from .rule_selection import title_filtered
from .shutdown import is_shutdown_requested
from .spellings import _UNSIGNED, FieldSpellings, drop_spellings
from .sqlscan import (
    _ASCII_LOWER,
    CensusIndex,
    census_bounds,
    census_collations_supported,
    normalize_rule_sql,
    rebalance_sql,
    scan_query,
)
from .streaming import (
    _ROWID_ALIASES,
    ROWID_ALIAS_COLUMNS,
    StreamingEventProcessor,
    StrictParseError,
)
from .utils import (
    rounded_integer_warning,
    sanitize_row_for_csv,
    sanitize_value_for_csv,
    write_csv_header,
)

# SQLite reports one missing column at a time, quoted or bare.
_MISSING_COLUMN_RE = re.compile(r"no such column", re.IGNORECASE)

# Raised while parsing when a rule's value list is deeper than
# SQLITE_MAX_EXPR_DEPTH; see zircolite/sqlscan.py for the repair.
_DEPTH_LIMIT_RE = re.compile(r"expression tree is too large", re.IGNORECASE)

# ---------------------------------------------------------------------------
# LRU-cached regex compilation for the SQLite ``regexp`` UDF.
# SIGMA rules reuse the same patterns across thousands of rows; caching the
# compiled objects avoids redundant compile calls per row.
#
# Rule patterns run on event fields an attacker writes (a command line, a
# script block), so a backtracking pattern must not be able to stall the run.
# The Invoke-Obfuscation VAR+ rules ship ``-f(?:.*\)){1,}.*"``: under ``re`` a
# command line of ~30 ``)`` and no closing quote takes minutes, and each extra
# ``)`` doubles it. The ``regex`` module accepts the same syntax as ``re`` and
# takes a per-call CPU-time budget; matching a real event takes microseconds,
# so the budget only ever stops a runaway, and that one value then counts as a
# non-match rather than failing the rule for every event.
# ---------------------------------------------------------------------------
REGEX_TIMEOUT_SECONDS = 1.0
# How much of a timed-out value the warning quotes
_TIMEOUT_EXCERPT_CHARS = 80


@lru_cache(maxsize=512)
def _compile_regex(pattern: str) -> Any:
    """Return a compiled ``regex`` pattern, cached for repeated use by the SQLite UDF.

    Good for telling whether a value matches, not what matched: the compiled
    form drops repeats that cannot change the answer. The rule's own text is
    compiled first, so an invalid pattern fails under its own error.
    """
    compiled = regex_engine.compile(pattern)
    searched = search_form(pattern)
    return compiled if searched == pattern else regex_engine.compile(searched)


@lru_cache(maxsize=512)
def _rule_search(pattern: str) -> tuple[Callable[..., Any], int]:
    """The search of a rule's pattern, and the longest value it needs no time limit for.

    Reading the CPU clock costs more than most searches of a short value.
    """
    return _compile_regex(pattern).search, unclocked_length(search_form(pattern))


class _RegexTimeouts:
    """Values the regexp UDF gave up on, counted per rule title.

    Kept apart from ZircoliteCore on purpose: the UDF lives as long as the
    connection the core owns, so a UDF closing over the core would make a
    reference cycle, and a dropped core would keep its disk working directory
    until a garbage collection that may never come.
    """

    __slots__ = ("counts", "current_rule", "logger")

    def __init__(self, logger: logging.Logger) -> None:
        self.counts: dict[str, int] = {}
        self.current_rule: str | None = None
        self.logger = logger

    def note(self, pattern: str, value: str) -> None:
        """Count one value; warn the first time a rule hits the limit.

        The warning quotes the start of the value, so the event can be found
        in the logs: it is the one the rule did not get to judge.
        """
        title = self.current_rule or f"regex {pattern[:80]!r}"
        count = self.counts.get(title, 0) + 1
        self.counts[title] = count
        if count == 1:
            excerpt = value[:_TIMEOUT_EXCERPT_CHARS]
            if len(value) > _TIMEOUT_EXCERPT_CHARS:
                excerpt += "..."
            # Titles and patterns carry brackets, and the value is log content
            self.logger.warning(
                f"[yellow]   [!] Rule '{literal(title)}': regex exceeded "
                f"{REGEX_TIMEOUT_SECONDS:g}s on an event, which was treated as not "
                f"matching. The value starts with {literal(repr(excerpt))}[/]"
            )


# What a run reports once for all its databases. A worker's own copy is
# marked, so only the main process's total reaches the user.
SUMMARY: dict[str, Any] = {"extra": {"summary": True}}


def regex_timeout_warning(counts: dict[str, int]) -> str:
    """The one warning a run prints for events its rule regexes gave up on."""
    return (
        f"[yellow]   [!] {sum(counts.values())} event(s) exceeded the {REGEX_TIMEOUT_SECONDS:g}s "
        f"regex limit in {len(counts)} rule(s) and were treated as not matching[/]"
    )


def _uncompilable_regex(query: str) -> str | None:
    """Why ``query``'s REGEXP patterns cannot compile, or None if they all can.

    SIGMA rules are written against PCRE, so a pattern can use a construct
    Python's ``re`` rejects -- ``\\p{L}``, a possessive quantifier, a mistyped
    ``(?<name>)``. Discovering that inside the UDF means discovering it once per
    row, with nowhere to report it; the rule then looks like a clean non-match.

    Uncached on purpose. ``scan_query`` already memoises the pattern list, and
    the overwhelming majority of rules carry no REGEXP at all, so what is left
    here is a loop over an empty tuple.
    """
    for pattern in scan_query(query).regex_patterns:
        # ``re`` stays the gate for what a rule may use, so moving the matcher
        # to ``regex`` does not quietly start accepting PCRE-only syntax.
        try:
            re.compile(pattern)
            _compile_regex(pattern)
        except (re.error, regex_engine.error) as exc:
            return f"invalid regex {pattern!r}: {exc}"
    return None


def _index_name_for(column: str) -> str:
    """Index name Zircolite gives a column, as accepted by --remove-index."""
    return "idx_" + column.replace(".", "_")


def _rule_may_match(rule: dict[str, Any], census: CensusIndex) -> bool:
    """False only when no statement of ``rule`` can match a pair in ``census``.

    The bounds are the ones EventFilter already trusts to drop events before
    ingestion. An unbounded or unreadable statement always runs, and so does a
    correlation rule, whose SQL wraps its base rule in a subquery.
    """
    queries = rule.get("rule")
    if rule.get("correlation") or not isinstance(queries, list):
        return True
    for sql in queries:
        if not isinstance(sql, str):
            return True
        bounds = census_bounds(sql)
        if bounds is None or census.admits(bounds):
            return True
    return False


if TYPE_CHECKING:
    from .event_filter import EventFilter
    from .extractor import EvtxExtractor
    from .prefilter import LiteralPrefilter


class _QueryFailed(Exception):
    """The current query failed; discard any rows it already yielded."""


def runnable_rules(ruleset: list[Any], rule_filters: list[str] | None = None) -> list[dict[str, Any]]:
    """The rules a run executes: empty entries and those -R names by title are left out."""
    rules = [rule for rule in ruleset if rule]
    if rule_filters is not None:
        rules = [rule for rule in rules if not title_filtered(rule, rule_filters)]
    return rules


def _backup(source: sqlite3.Connection, target: sqlite3.Connection, report: "Reporter | None", phase: str) -> None:
    """``source.backup(target)``, in about a hundred steps when someone shows its progress."""
    if report is None:
        source.backup(target)
        return
    pages = source.execute("PRAGMA page_count").fetchone()[0]
    source.backup(target, pages=max(64, pages // 100),
                  progress=lambda _status, remaining, total: report(phase, total - remaining, total))


class ZircoliteCore:
    """Load data into database and apply detection rules."""

    # Use __slots__ for reduced memory footprint per instance
    __slots__ = (
        "_auto_index_applied",
        "_correlation_diagnostics",
        "_csv_fieldnames",
        "_csv_header_written",
        "_cursor",
        "_db_location",
        "_declarations",
        "_disk_working",
        "_escape_cache",
        "_fulltext_revision",
        "_fulltext_validated",
        "_has_correlation_plans",
        "_ingested_shapes",
        "_loaded_ruleset",
        "_logs_columns_lower",
        "_prefilter",
        "_prepared",
        "_profiling_data",
        "_regex_timeouts",
        "_spellings",
        "_spellings_read",
        "_working_directory",
        "add_index",
        "archive_password",
        "auto_index_top_n",
        "batch_size",
        "config",
        "csv_mode",
        "db_connection",
        "delimiter",
        "disable_progress",
        "evtx_threads",
        "failed_files",
        "first_json_output",
        "flatten_backend",
        "full_results",
        "fulltext_capture",
        "limit",
        "logger",
        "metrics",
        "no_output",
        "output_failed",
        "profile_rules",
        "progress",
        "remove_index",
        "rounded_integer_fields",
        # Position in ``ruleset`` of the rule running, for result sinks
        "rule_index",
        "rule_prefilter",
        "rules_in_error",
        "ruleset",
        "sqlite_cache_mib",
        "strict_evtx",
        "time_after",
        "time_before",
        "time_field",
    )
    _cursor: sqlite3.Cursor | None
    db_connection: sqlite3.Connection | None

    def __init__(
        self,
        config: str,
        processing_config: ProcessingConfig | None = None,
        *,
        logger: logging.Logger | None = None
    ):
        """
        Initialize ZircoliteCore.

        Args:
            config: Path to field mappings configuration file
            processing_config: Processing configuration (uses defaults if None)
            logger: Logger instance (creates default if None)
        """
        proc = processing_config or ProcessingConfig()

        self.logger = logger or logging.getLogger(__name__)
        self.metrics = FileMetrics()
        self._prepared = None
        # (source list, its length, filters, filtered list) of the last load
        self._loaded_ruleset: tuple | None = None
        self.db_connection = None
        self._working_directory = None
        self._prefilter: LiteralPrefilter | None = None
        # Rule regexes that gave up on a value (see REGEX_TIMEOUT_SECONDS);
        # the rule itself still ran on every other event
        self._regex_timeouts = _RegexTimeouts(self.logger)
        self._disk_working = proc.working_db == "disk"
        self.sqlite_cache_mib = proc.sqlite_cache_mib
        self.flatten_backend = proc.flatten_backend
        self.fulltext_capture = proc.fulltext_capture
        self._fulltext_revision = 0
        self._fulltext_validated: set[tuple] = set()
        self._ingested_shapes: tuple[tuple[int, ...], dict[frozenset[str], set[tuple]]] | None = None
        self.rule_prefilter = proc.rule_prefilter
        if self.flatten_backend == "cython":
            from .streaming import select_flatten_kernel

            select_flatten_kernel("cython")
        db_location = proc.db_location
        try:
            if self._disk_working and db_location == ":memory:":
                # mkdtemp rather than TemporaryDirectory: the latter removes
                # itself from a weakref finalizer at interpreter exit, which
                # atexit runs *before* the multiprocessing finalizer that closes
                # a process worker's core. Windows refuses to remove a database
                # whose connection is still open, so every run ended in a
                # traceback and left the working database behind. Owning the
                # removal keeps it after the connection is closed.
                self._working_directory = tempfile.mkdtemp(
                    prefix="zircolite-db-", dir=proc.working_db_dir
                )
                db_location = str(Path(self._working_directory) / "events.sqlite")
            self._db_location = db_location
            self.db_connection = self.create_connection(db_location)
        except BaseException:
            self._remove_working_directory()
            raise
        self.full_results: list = []
        self.ruleset: list = []
        self.rule_index = -1
        self._has_correlation_plans = False
        # Per execute_ruleset call: correlation title -> diagnostic counts
        self._correlation_diagnostics: dict[str, dict[str, int]] = {}
        self.output_failed = False
        self.no_output = proc.no_output
        self.time_after = proc.time_after
        self.time_before = proc.time_before
        self.config = config
        self.limit = proc.limit
        self.csv_mode = proc.csv_mode
        self.time_field = proc.time_field
        self.delimiter = proc.delimiter
        self.first_json_output = True  # To manage commas in JSON output
        # Track the CSV header and its fieldnames across execute_ruleset calls:
        # append flows re-enter with a fresh local writer, and rows must stay
        # aligned with the header written on the first call
        self._csv_header_written = False
        self._csv_fieldnames: list[str] | None = None
        self.disable_progress = proc.disable_progress
        self.profile_rules = proc.profile_rules
        self._profiling_data: dict = {}
        self.archive_password = proc.archive_password
        self.batch_size = proc.batch_size
        self.add_index = list(proc.add_index) if proc.add_index else []
        self.remove_index = list(proc.remove_index) if proc.remove_index else []
        self.auto_index_top_n = max(0, int(proc.auto_index_top_n or 0))
        self._auto_index_applied = False
        self.strict_evtx = proc.strict_evtx
        self.evtx_threads = proc.evtx_threads
        # (ruleset list, its length, fields each set of its admitted rules declares)
        self._declarations: tuple[list | None, int, dict[bytes, Any]] = (None, 0, {})
        # Rules whose SQL cannot run at all, by title: reported once, then counted
        # in the summary so a broken rule is never mistaken for a quiet one
        self.rules_in_error: dict[str, str] = {}
        # Inputs read only in part or not at all; their status becomes
        # "partial" in the performance report and parallel mode names them
        self.failed_files: set[str] = set()
        # Fields where an integer past SQLite's range was stored as REAL
        self.rounded_integer_fields: set[str] = set()
        # Lowercased logs columns; rebuilt on demand, dropped on any schema change
        self._logs_columns_lower: set[str] | None = None
        # Field spellings the logs columns do not carry; read once the rows are in
        self._spellings: FieldSpellings | None = None
        self._spellings_read = False
        # Cache for escaped identifiers to avoid repeated string operations
        self._escape_cache: dict = {}
        # Reusable cursor to avoid creating new cursors for each query
        self._cursor = None
        # Where the steps before the rule loop report: the main process's
        # progress line, or a parallel worker's slot. None shows them on a
        # line of their own.
        self.progress: Reporter | None = None

    def close(self) -> None:
        """Close the database connection. Safe to call multiple times."""
        self._cursor = None
        self._logs_columns_lower = None
        self._forget_event_metadata()
        conn = self.db_connection
        if conn is not None:
            conn.close()
            self.db_connection = None
        self._remove_working_directory()

    @property
    def working_directory(self) -> str | None:
        """The directory holding an on-disk working database, while it exists."""
        return self._working_directory

    def _remove_working_directory(self) -> None:
        """Remove the working directory, once the connection using it is closed."""
        directory = getattr(self, "_working_directory", None)
        if directory is None:
            return
        self._working_directory = None
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            # A leftover temporary database wastes space; losing the run over it
            # would waste the analysis.
            self.logger.debug(f"Could not remove the working directory {directory}: {exc}")

    def __del__(self) -> None:
        """Ensure connection is closed when the instance is garbage-collected."""
        with suppress(Exception):
            self.close()

    def _get_cursor(self) -> sqlite3.Cursor:
        """Get a reusable cursor for better performance."""
        if self._cursor is not None:
            return self._cursor
        if self.db_connection is None:
            raise RuntimeError("No database connection")
        self._cursor = self.db_connection.cursor()
        return self._cursor

    def create_connection(self, db: str, page_size: int = 65536) -> sqlite3.Connection:
        """Create a database connection to a SQLite database.

        Raises:
            RuntimeError: If the underlying sqlite3 driver reports an error
                while opening the connection or applying PRAGMAs.
        """
        conn = None
        self.logger.debug(f"CONNECTING TO : {db}")
        try:
            # Connect to database
            conn = self._connect(db)

            # Configure PRAGMA settings based on database type
            # Common PRAGMA settings for both in-memory and on-disk databases.
            # SQLite's auxiliary worker threads (sorting, index scans) scale with cores,
            # but more than 8 rarely helps and adds context-switch overhead.
            sqlite_threads = min(8, os.cpu_count() or 4)
            common_pragmas = [
                ('temp_store', 'FILE' if self._disk_working else 'MEMORY'),
                ('mmap_size', '0' if self._disk_working else '268435456'),
                ('threads', str(sqlite_threads)),
            ]

            # Switching a new file to WAL writes its first page, which fixes the
            # page size, so the size goes first.
            conn.execute(f'PRAGMA page_size = {int(page_size)};').close()
            if db == ':memory:':
                # In-memory database settings
                pragmas = [
                    ('journal_mode', 'MEMORY'),        # Failed batches must roll back
                    ('synchronous', 'OFF'),
                    ('cache_size', '-128000'),         # 128MB cache
                    ('locking_mode', 'EXCLUSIVE'),     # Single-user mode
                    *common_pragmas,
                ]
            else:
                # On-disk database settings
                pragmas = [
                    ('journal_mode', 'WAL'),           # Write-Ahead Logging
                    ('synchronous', 'NORMAL'),         # Balance safety and speed
                    ('cache_size', str(-self.sqlite_cache_mib * 1024)),
                    ('wal_autocheckpoint', '10000'),   # Less frequent checkpoints
                    *common_pragmas,
                ]

            # Apply all PRAGMA settings
            for pragma, value in pragmas:
                conn.execute(f'PRAGMA {pragma} = {value};').close()

            # Raw tuples; we build dicts with None filtered in execute_select_query
            conn.row_factory = None

            timeouts = self._regex_timeouts  # not self: see _RegexTimeouts

            def udf_regex(x, y):
                """User-defined function for regex matching in SQLite.

                Uses LRU-cached compiled patterns to avoid redundant
                re.compile() calls when the same SIGMA rule pattern is
                evaluated against many rows. Patterns that cannot compile are
                caught before the query runs, by ``_uncompilable_regex``.
                """
                if y is None:
                    return 0
                # str(): a column whose first value was an int is typed
                # INTEGER, and search() would raise TypeError on it --
                # which SQLite reports as a failure of the whole rule.
                value = str(y)
                search, unclocked = _rule_search(x)
                if len(value) <= unclocked:
                    return 1 if search(value) else 0
                try:
                    found = search(value, timeout=REGEX_TIMEOUT_SECONDS)
                except TimeoutError:
                    # Raising would fail the whole statement, so one planted
                    # event could silence the rule for every other event.
                    timeouts.note(x, value)
                    return 0
                return 1 if found else 0

            conn.create_function('regexp', 2, udf_regex)  # Allows to use regex in SQLite
            return conn
        except BaseException as exc:
            # Half-opened connections must not leak, whatever went wrong --
            # including KeyboardInterrupt part-way through the PRAGMAs.
            if conn is not None:
                with suppress(Exception):
                    conn.close()
            if isinstance(exc, Error):
                self.logger.error(f"[red]    [-] {literal(exc)}[/]")
                raise RuntimeError(
                    f"Unable to open SQLite database '{db}': {exc}"
                ) from exc
            raise

    @staticmethod
    def _connect(db):
        return sqlite3.connect(db, isolation_level=None, check_same_thread=False)

    def create_db(self, field_stmt: str) -> None:
        """Create the database table with the specified field statement."""
        cleaned_field_stmt = field_stmt.strip().removesuffix(',')
        if self.fulltext_capture:
            if re.search(r'(?i)(?<![A-Za-z0-9_])(?:"_sigma_fulltext"|`_sigma_fulltext`|\[_sigma_fulltext\]|_sigma_fulltext)(?![A-Za-z0-9_])', cleaned_field_stmt):
                raise ValueError(f"Schema uses reserved keyword-search name {FIELD}")
            cleaned_field_stmt = ', '.join(filter(None, (cleaned_field_stmt, '"_sigma_fulltext" TEXT')))
        if cleaned_field_stmt:
            create_table_stmt = f"CREATE TABLE logs ( row_id INTEGER PRIMARY KEY, {cleaned_field_stmt} );"
        else:
            create_table_stmt = "CREATE TABLE logs ( row_id INTEGER PRIMARY KEY );"
        self.logger.debug(f" CREATE : {create_table_stmt}")
        if not self.execute_query(create_table_stmt):
            raise RuntimeError("Unable to create database table")
        self._forget_event_metadata()

    def reset_logs_table(self) -> None:
        """Drop the logs table so the next file starts from an empty schema.

        ``DELETE FROM logs`` empties the rows but keeps the declaration, and a
        column is typed from the first value ever seen for that field. A field
        that one file carried as a number therefore stayed ``INTEGER`` -- and so
        kept ``BINARY`` collation rather than ``TEXT COLLATE NOCASE`` -- for
        every later file, and a rule comparing it case-insensitively silently
        stopped matching. That is correct for ``--unified-db``, which really is
        one table; per-file mode promises the files are processed separately.

        Dropping the table takes its indexes with it, and the next
        ``run_streaming`` recreates both.
        """
        self._cursor = None
        self._logs_columns_lower = None
        self._auto_index_applied = False
        self._fulltext_revision += 1
        self._fulltext_validated.clear()
        conn = self.db_connection
        if conn is None:
            return
        self._forget_event_metadata()
        try:
            # One transaction: a record that outlived its rows would rename the
            # next file's, which numbers its rows from one again.
            if not conn.in_transaction:
                conn.execute("BEGIN")
            if self.fulltext_capture:
                reset_provenance(conn)
            conn.execute("DROP TABLE IF EXISTS logs")
            drop_spellings(conn)
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            self.logger.debug(f"Could not reset the logs table between files: {exc}")
            return
        self._reclaim_working_db(conn)

    def _reclaim_working_db(self, conn: sqlite3.Connection) -> None:
        """Release trapped freelist pages and statement caches after dropping logs."""
        can_recreate = self._db_location == ":memory:" or (
            self._disk_working and self._working_directory is not None
        )
        if can_recreate:
            try:
                has_other_table = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%' LIMIT 1"
                    ).fetchone()
                    is not None
                    or conn.execute(
                        "SELECT 1 FROM sqlite_temp_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%' LIMIT 1"
                    ).fetchone()
                    is not None
                )
            except sqlite3.Error:
                has_other_table = True
            if not has_other_table:
                conn.close()
                self.db_connection = None
                if self._db_location != ":memory:":
                    for suffix in ("", "-wal", "-shm", "-journal"):
                        try:
                            Path(self._db_location + suffix).unlink(missing_ok=True)
                        except OSError as exc:
                            self.logger.debug(
                                f"Could not remove working database file {self._db_location}{suffix}: {exc}"
                            )
                self.db_connection = self.create_connection(self._db_location)
                return
        with suppress(sqlite3.Error):
            conn.execute("PRAGMA shrink_memory").close()

    def _log_source_census(self) -> dict[tuple, int] | None:
        """Event counts per (channel, eventid) pair, folded the way rules compare them.

        A missing column reads as NULL, which is exactly what widening would add
        before the rule ran. Values that SQLite would compare through numeric
        affinity -- a Channel column holding numbers, BLOBs -- are not modelled:
        they return None, which turns pruning off rather than guessing.
        """
        if self.db_connection is None:
            return None
        with closing(self.db_connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='logs'"
        )) as cursor:
            schema = cursor.fetchone()
        if not schema or not schema[0] or not census_collations_supported(schema[0]):
            return None
        columns = {name.lower(): name for name in self._get_table_columns()}
        channel_sql, eventid_sql = (
            f'"{self.escape_identifier(columns[name])}"' if name in columns else "NULL"
            for name in ("channel", "eventid")
        )
        try:
            with closing(self.db_connection.execute(
                f"SELECT {channel_sql}, {eventid_sql}, count(*) FROM logs GROUP BY 1, 2"  # noqa: S608 -- quoted column names
            )) as cursor:
                rows = cursor.fetchall()
        except sqlite3.Error as exc:
            self.logger.debug(f"Rule census unavailable: {exc}")
            return None
        census: dict[tuple, int] = {}
        for channel, eventid, count in rows:
            if channel is not None and not isinstance(channel, str):
                return None
            if isinstance(eventid, str):
                with suppress(ValueError):
                    eventid = int(eventid)
            elif isinstance(eventid, float) and eventid.is_integer():
                eventid = int(eventid)
            elif eventid is not None and not isinstance(eventid, (int, float)):
                return None
            pair = (None if channel is None else channel.lower(), eventid)
            census[pair] = census.get(pair, 0) + count
        return census

    def _get_table_columns(self) -> list[str]:
        """Return the list of column names for the logs table."""
        cursor = self._get_cursor()
        cursor.execute('PRAGMA table_info("logs")')
        return [row[1] for row in cursor.fetchall()]

    def _auto_index_candidates(self, columns: list[str]) -> list[str]:
        """Pick the top-N columns referenced by the loaded ruleset.

        Columns already covered by built-in indices (``eventid``, ``Channel``)
        and those queued via ``add_index`` are excluded so the work isn't
        duplicated. Columns whose index name ``remove_index`` drops are
        excluded too, so auto-indexing cannot silently recreate an index the
        user asked for gone. Names are matched case-insensitively against the
        actual table columns.

        Columns are ranked by how many *rules* filter on them, not by how often
        they appear: one rule listing three thousand hashes says no more about
        which index earns its keep than a rule listing one.
        """
        if not self.auto_index_top_n or not self.ruleset:
            return []

        already_indexed_lower = {"eventid", "channel"}
        already_indexed_lower.update(c.lower() for c in self.add_index)
        dropped_lower = {name.lower() for name in self.remove_index}
        columns_by_lower = {c.lower(): c for c in columns}

        counts: dict[str, int] = {}
        for rule in self.ruleset:
            if is_correlation_plan_rule(rule):
                # A plan scans logs in full into its own indexed TEMP tables.
                continue
            referenced: set[str] = set()
            for sql_query in rule.get("rule", []):
                if isinstance(sql_query, str):
                    referenced |= scan_query(sql_query).columns
            for candidate in referenced:
                if candidate.lower() == FIELD or candidate.lower() in already_indexed_lower:
                    continue
                actual = columns_by_lower.get(candidate.lower())
                if actual is None:
                    continue
                if _index_name_for(actual).lower() in dropped_lower:
                    continue
                counts[actual] = counts.get(actual, 0) + 1

        if not counts:
            return []

        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return [col for col, _ in ranked[: self.auto_index_top_n]]

    @timed_stage("indexes")
    def create_index(self) -> None:
        """Create standard and optional indexes; drop any requested by remove_index."""
        conn = self.db_connection
        if conn is None:
            self.logger.error("[error]    [-] No connection to Db[/]")
            return
        columns = self._get_table_columns()
        cursor = self._get_cursor()

        # Case-folded like every other column lookup: a dataset whose channel
        # arrives as `winlog.channel` produces a lowercase `channel` column,
        # and an exact-case test would leave it unindexed.
        #
        # Presence is checked here rather than left to SQLite, which accepts
        # `CREATE INDEX ... ON logs ("absent")` by reading the name as a string
        # literal and building an index over a constant -- no error, no use.
        by_lower = {c.lower(): c for c in columns}
        eventid_column = by_lower.get("eventid")
        channel_column = by_lower.get("channel")

        def build(name: str, *cols: str) -> None:
            keys = ", ".join(f'"{self.escape_identifier(c)}"' for c in cols)
            try:
                cursor.execute(f'CREATE INDEX "{name}" ON "logs" ({keys});')
                conn.commit()
            except sqlite3.OperationalError as e:
                self.logger.debug("Could not create index %s: %s", name, e)

        # Kept alongside the composite: a (Channel, …) index cannot serve a rule
        # that names only an eventID, and plenty do.
        if eventid_column is not None:
            build("idx_eventid", eventid_column)

        if channel_column is not None:
            if eventid_column is not None:
                # Composite rather than an index on Channel alone. The Sigma
                # shape is `Channel = … AND EventID = …`, and a channel-only
                # index leaves SQLite fetching and re-checking every row of the
                # channel. Its left prefix still serves the channel-only rules a
                # lone idx_channel did, so this replaces it rather than joining.
                build("idx_channel_eventid", channel_column, eventid_column)
            else:
                build("idx_channel", channel_column)

        self._create_column_indexes(self.add_index, columns)

        for idx_name in self.remove_index:
            q_idx = self.escape_identifier(idx_name)
            try:
                cursor.execute(f'DROP INDEX IF EXISTS "{q_idx}";')
                conn.commit()
            except sqlite3.OperationalError as e:
                self.logger.debug("Could not drop index %s: %s", idx_name, e)

    def apply_auto_index(self) -> None:
        """Create indexes for the top-N rule-referenced columns.

        Called from ``execute_ruleset`` (not ``create_index``) because the
        candidates are derived from the loaded ruleset, which is unavailable
        at the end of ingestion in every processing flow.
        """
        if self._auto_index_applied or not self.auto_index_top_n:
            return
        self._auto_index_applied = True
        if self.db_connection is None:
            return

        columns = self._get_table_columns()
        auto_index_cols = self._auto_index_candidates(columns)
        if not auto_index_cols:
            return

        self.logger.info(
            f"[+] Auto-indexing top [yellow]{len(auto_index_cols)}[/] columns "
            f"from ruleset: [cyan]{', '.join(auto_index_cols)}[/]"
        )
        self._create_column_indexes(auto_index_cols, columns)

    def _create_column_indexes(
        self, cols: list[str], columns: list[str]
    ) -> None:
        """Create one ``idx_<column>`` index per entry of *cols* that exists.

        Matched case-insensitively: the flattened column is whatever spelling
        the events used, so ``--add-index commandline`` against a dataset
        carrying ``CommandLine`` created nothing and said so only at DEBUG.
        """
        if self.db_connection is None:
            return
        by_lower = {c.lower(): c for c in columns}
        cursor = self._get_cursor()
        for requested in cols:
            col = by_lower.get(requested.lower())
            if col is None:
                self.logger.warning(
                    f"[yellow]   [!] Cannot index '{requested}': no such column "
                    "in the ingested events[/]"
                )
                continue
            q_idx = self.escape_identifier(_index_name_for(col))
            q_col = self.escape_identifier(col)
            try:
                cursor.execute(f'CREATE INDEX "{q_idx}" ON "logs" ("{q_col}");')
                self.db_connection.commit()
            except sqlite3.OperationalError as e:
                self.logger.debug("Could not create index on %s: %s", col, e)

    def execute_query(self, query: str) -> bool:
        """Perform a SQL query with the provided connection."""
        if self.db_connection is not None:
            self._logs_columns_lower = None  # the query may be DDL
            self.logger.debug(f"EXECUTING : {query}")
            try:
                self._get_cursor().execute(query)
                self.db_connection.commit()
                return True
            except Error as e:
                self.logger.debug(f"    [-] {e}")
                return False
        else:
            self.logger.error("[error]    [-] No connection to Db[/]")
            return False

    def _query_columns(self, query: str) -> frozenset[str]:
        """Column names a rule query compares against, minus SQL keywords.

        ``query`` may be the rebalanced form rather than the one in the ruleset.
        That only re-associates OR, so the columns are the same; it costs one
        extra memo entry and is not worth guarding against.
        """
        return scan_query(query).columns

    def _logs_columns(self) -> set[str]:
        """Column names of the logs table, cached between rules.

        Folded like SQLite folds identifiers, ASCII only: "É" and "é" are two
        columns.
        """
        if self._logs_columns_lower is None:
            self._logs_columns_lower = {c.translate(_ASCII_LOWER) for c in self._get_table_columns()}
        return self._logs_columns_lower

    def _field_spellings(self) -> FieldSpellings | None:
        """The rows whose events spelled a field otherwise than its column."""
        if not self._spellings_read and self.db_connection is not None:
            self._spellings = FieldSpellings.load(self.db_connection, self.time_field)
            self._spellings_read = True
        return self._spellings

    def _forget_event_metadata(self) -> None:
        self._spellings = None
        self._spellings_read = False
        self._ingested_shapes = None

    def _database_revision(self) -> tuple[int, ...]:
        """Detect edits since ingestion, including DDL and writes by another connection."""
        conn = self.db_connection
        if conn is None:
            return ()
        return (conn.total_changes, *(conn.execute(f"PRAGMA {name}").fetchone()[0]
                for name in ("schema_version", "temp.schema_version", "data_version")))

    def _widen_logs_table(self, query: str, required: Sequence[str] = ()) -> bool:
        """Materialise the query's referenced-but-absent columns. True if widened.

        SQLite resolves column names when it prepares a statement, so a rule
        naming one field this dataset never produced fails as a whole -- losing
        the branches that reference fields it *does* have. Adding the absent ones
        as NULL makes the rule evaluate exactly as it would against an event that
        simply lacks those fields.

        Rules whose fields are *all* absent are widened too: ``|exists: false``
        becomes ``IS NULL``, which matches every row once the column is there.

        ``required`` is the converter's own list of the rule's fields. The SQL
        scan cannot see a field read inside a function call, such as the second
        field of a ``|fieldref|contains``, so both sources are used.
        """
        columns = self._logs_columns()
        names: dict[str, str] = {}
        for name in (*sorted(self._query_columns(query)), *required):
            key = name.translate(_ASCII_LOWER)
            # Keyword text cannot be made up after ingestion: as a NULL column
            # it would let a keyword rule run and match nothing.
            if key == FIELD:
                continue
            # Bare, these already name the row ID, and SQLite 3.54 refuses to
            # add a column of that name, which would leave the rule unevaluated.
            if key in _ROWID_ALIASES:
                continue
            # SQL and backend metadata can spell the same absent field with
            # different case. SQLite accepts only one of those columns.
            names.setdefault(key, name)
        missing = [name for key, name in names.items() if key not in columns]
        if not missing:
            return False
        cursor = self._get_cursor()
        for name in missing:
            escaped = self.escape_identifier(name)
            try:
                cursor.execute(
                    f'ALTER TABLE "logs" ADD COLUMN "{escaped}" TEXT COLLATE NOCASE'
                )
            except sqlite3.Error as exc:
                # Typically SQLITE_MAX_COLUMN; the rule stays unevaluated.
                self.logger.debug(f"Could not add column {name}: {exc}")
                self._logs_columns_lower = None
                return False
            columns.add(name.translate(_ASCII_LOWER))
        return True

    def _declared_fields(self, rules: Sequence[dict[str, Any]], key: bytes | None) -> dict[str, str] | bool | None:
        """Fields ``rules`` declare, by folded name, whatever the database holds.

        False when a rule keeps the ordinary repair order, None when the rules
        have to be read against the database (keyword rules). ``key`` names
        these rules among the loaded ones, so a worker reads them once for all
        the databases that admit the same rules.
        """
        loaded, size, known = self._declarations
        if loaded is not self.ruleset or size != len(self.ruleset) or len(known) > 64:
            known = {}
            self._declarations = (self.ruleset, len(self.ruleset), known)
        if key is not None and key in known:
            return known[key]
        declared: dict[str, str] | bool | None = {}
        dynamic = False
        for rule in rules:
            required = rule.get("required_fields")
            if rule.get("correlation_plan") is not None or not isinstance(required, (list, tuple)):
                declared = False
                break
            if rule.get("fulltext"):
                dynamic = True
                continue
            if isinstance(declared, dict):
                for name in required:
                    if isinstance(name, str):
                        declared.setdefault(name.translate(_ASCII_LOWER), name)
        if dynamic and declared is not False:
            declared = None
        if key is not None:
            known[key] = declared
        return declared

    def _preflight_rule_fields(
        self, rules: Sequence[dict[str, Any]], census: dict[tuple, int] | None, admitted: bytes | None = None
    ) -> None:
        """Expose backend-declared missing fields before compiling candidates.

        All-or-nothing: exhausting SQLite's column limit here must not take
        slots away from earlier rules that still need the lazy repair path.
        CSV headers observe the schema at the first match; correlation plans
        manage their own fields through the backend runtime. Both retain the
        ordinary repair order.
        """
        conn = self.db_connection
        if conn is None or self.csv_mode:
            return
        if self.rule_prefilter == "auto":
            # Below the automatic thresholds no candidates are built, so the
            # rules keep the ordinary repair path.
            if len(rule_queries(rules)) < AUTO_MIN_QUERIES:
                return
            if census is not None:
                rows = sum(census.values())
            else:
                with closing(conn.execute("SELECT count(*) FROM logs")) as cursor:
                    rows = cursor.fetchone()[0]
            if rows < AUTO_MIN_ROWS:
                return
        missing: dict[str, str] = {}
        columns = self._logs_columns()
        declared = self._declared_fields(rules, admitted)
        if declared is False:
            # A legacy rule may need the remaining column slots first, and a
            # correlation plan widens the table itself.
            return
        if isinstance(declared, dict):
            for folded, name in declared.items():
                if folded not in columns and folded != FIELD:
                    # Bare, these names already mean SQLite's implicit row ID
                    # or a boolean. A column of the same name would change
                    # what a query that runs today compares.
                    if folded in {"rowid", "oid", "_rowid_", "true", "false"}:
                        return
                    missing[folded] = name
            rules = ()
        for rule in rules:
            if rule.get("correlation_plan") is not None:
                return
            required = rule.get("required_fields")
            if not isinstance(required, (list, tuple)):
                # A legacy rule may need the remaining column slots first.
                # Without complete metadata keep the original repair order.
                return
            if rule.get("fulltext"):
                # The backend checks the searchable text before any other
                # field is added. A rule without it is reported when it runs.
                try:
                    self._validate_fulltext(rule["fulltext"])
                except (ValueError, sqlite3.Error):
                    continue
            for name in required:
                if not isinstance(name, str):
                    continue
                key = name.translate(_ASCII_LOWER)
                if key not in columns and key != FIELD:
                    # Bare, these names already mean SQLite's implicit row ID
                    # or a boolean. A column of the same name would change
                    # what a query that runs today compares.
                    if key in {"rowid", "oid", "_rowid_", "true", "false"}:
                        return
                    missing.setdefault(key, name)
        if not missing:
            return
        try:
            conn.execute("SAVEPOINT zircolite_schema_preflight")
            try:
                if not self._widen_logs_table("", tuple(missing.values())):
                    conn.execute("ROLLBACK TO zircolite_schema_preflight")
            finally:
                conn.execute("RELEASE zircolite_schema_preflight")
        except sqlite3.Error as exc:
            self.logger.debug(f"Schema preflight bypassed: {exc}")
        finally:
            # A failed ALTER may have been rolled back, and the connection is
            # reused for the next file with a different schema.
            self._logs_columns_lower = None

    def _note_broken_rule(
        self, rule_title: str | None, error: Exception | str
    ) -> None:
        """Record a rule whose SQL cannot run at all; reported once, in the summary."""
        title = rule_title or "unknown rule"
        self.metrics.data["rule_errors"][title] = str(error)
        if title in self.rules_in_error:
            return
        self.rules_in_error[title] = str(error)
        self.logger.debug(f"Rule '{title}' could not be evaluated: {error}")

    @property
    def regex_timeouts(self) -> dict[str, int]:
        """Values a rule regex gave up on (see REGEX_TIMEOUT_SECONDS), by rule title."""
        return self._regex_timeouts.counts

    def execute_select_query(self, query: str, rule_title: str | None = None) -> list[dict[str, Any]]:
        """Return materialized rows for library callers; failed queries return []."""
        try:
            return list(self._iter_select_query(query, rule_title))
        except _QueryFailed:
            return []

    def _iter_select_query(
        self, query: str, rule_title: str | None = None, max_rows: int | None = None,
        required_fields: Sequence[str] = (),
    ):
        """Yield rows in bounded chunks; raise _QueryFailed on an SQL failure."""
        if self.db_connection is None:
            self.logger.error("[error]    [-] No connection to Db[/]")
            return []
        bad_regex = _uncompilable_regex(query)
        if bad_regex is not None:
            self._note_broken_rule(rule_title, bad_regex)
            return []
        # Read by the regexp UDF, which SQLite calls while rows are fetched
        self._regex_timeouts.current_rule = rule_title
        normalized = self._prepared.normalized.get(query) if self._prepared is not None else None
        query = normalized if normalized is not None else normalize_rule_sql(query)
        # Syntax-highlighted SQL in debug mode
        if self.logger.isEnabledFor(logging.DEBUG):
            from rich.panel import Panel
            from rich.syntax import Syntax

            console.print(Panel(
                Syntax(query, "sql", theme="monokai", line_numbers=False, word_wrap=True),
                title="[dim]SQL Query[/]",
                border_style="dim",
                padding=(0, 1),
            ))
        # A query can need more than one repair, and the first failure hides the
        # rest: an over-deep rule is rejected while parsing, before SQLite ever
        # looks up its column names. Each repair is attempted at most once.
        attempted: set[str] = set()
        while True:
            cursor = None
            try:
                effective_query = query
                params: tuple[Any, ...] = ()
                if self._prefilter is not None:
                    try:
                        effective_query, params = self._prefilter.rewrite_bound(
                            query,
                            project=not self.csv_mode and (self._db_location == ":memory:" or self._disk_working),
                        )
                    except Exception as exc:
                        self.logger.debug(f"Literal prefilter bypassed: {exc}")
                        self._prefilter.reason = f"runtime failure: {exc}"
                        self._prefilter.close()
                        effective_query = query
                        params = ()
                if effective_query is NO_ROWS:
                    # No event holds what the rule needs. Most rules of a
                    # database end here, so SQLite is not asked to say so.
                    return
                cursor = self.db_connection.cursor()
                try:
                    if params:
                        cursor.execute(effective_query, params)
                    else:
                        cursor.execute(effective_query)
                except sqlite3.Error:
                    if effective_query is query and not params:
                        raise
                    # The rewrite adds expression depth. It must never be what
                    # turns a rule SQLite accepts into one reported as broken.
                    cursor.execute(query)
                col_names = [d[0] for d in cursor.description]
                # The searchable text is private to keyword rules.
                private_indices = {
                    i for i, name in enumerate(col_names) if name.translate(_ASCII_LOWER) == FIELD
                }
                row_id_idx = next(
                    (i for i, name in enumerate(col_names) if name == "row_id"),
                    None,
                )
                base_pairs = tuple(
                    (name, i) for i, name in enumerate(col_names) if i not in private_indices
                )
                spellings = self._field_spellings()
                if spellings is None:
                    default_pairs = tuple(sorted(base_pairs, key=itemgetter(0)))
                    spellings_any = None
                    spellings_groups = None
                    per_group_pairs: dict[int, tuple[tuple[str, int], ...]] | None = None
                else:
                    renamed = spellings._renamed
                    default_pairs = tuple(
                        sorted(
                            (
                                (renamed.get(name.lower(), name) if renamed else name, idx)
                                for name, idx in base_pairs
                            ),
                            key=itemgetter(0),
                        )
                    )
                    spellings_any = spellings._any
                    spellings_groups = spellings._spellings
                    per_group_pairs = {} if row_id_idx is not None else None
                remaining = max_rows
                while rows := cursor.fetchmany(256 if remaining is None else min(256, remaining)):
                    if per_group_pairs is None or spellings_any is None or spellings_groups is None or row_id_idx is None:
                        for row in rows:
                            yield {k: v for k, i in default_pairs if (v := row[i]) is not None}
                    else:
                        for row in rows:
                            row_id = row[row_id_idx]
                            pairs = default_pairs
                            if isinstance(row_id, int):
                                identity = row_id & _UNSIGNED
                                if identity in spellings_any:
                                    for group_id, (group_rows, group_names) in enumerate(spellings_groups):
                                        if identity in group_rows:
                                            cached_pairs = per_group_pairs.get(group_id)
                                            if cached_pairs is None:
                                                cached_pairs = tuple(
                                                    sorted(
                                                        (
                                                            (group_names.get(name.lower(), name), idx)
                                                            for name, idx in base_pairs
                                                        ),
                                                        key=itemgetter(0),
                                                    )
                                                )
                                                per_group_pairs[group_id] = cached_pairs
                                            pairs = cached_pairs
                                            break
                            yield {k: v for k, i in pairs if (v := row[i]) is not None}
                    if remaining is not None:
                        remaining -= len(rows)
                        if remaining <= 0:
                            return
                return
            except sqlite3.Error as e:
                message = str(e)
                if _DEPTH_LIMIT_RE.search(message) and "rebalance" not in attempted:
                    attempted.add("rebalance")
                    rebalanced = rebalance_sql(query)
                    if rebalanced != query:
                        query = rebalanced
                        continue
                    self._note_broken_rule(rule_title, e)
                    raise _QueryFailed from e
                if _MISSING_COLUMN_RE.search(message) is None:
                    # Syntax errors, parser-depth limits, UDF failures: the rule
                    # can never match, and staying quiet about it hides a blind spot.
                    self._note_broken_rule(rule_title, e)
                    raise _QueryFailed from e
                if "widen" in attempted:
                    # Widening ran and the column is still missing, so the name
                    # was never reported to it. That is a blind spot, not a
                    # dataset that simply lacks the field.
                    self._note_broken_rule(rule_title, e)
                    raise _QueryFailed from e
                if not self._widen_logs_table(query, required_fields):
                    self._note_broken_rule(rule_title, e)
                    raise _QueryFailed from e
                attempted.add("widen")

            finally:
                if cursor is not None:
                    cursor.close()

    @timed_stage("ingestion")
    def load_db_in_memory(self, db: str) -> None:
        """In db-only mode, restore an on-disk database to avoid EVTX extraction and flattening."""
        # sqlite3.connect() would silently create a 0-byte file for a missing path
        if not Path(db).is_file():
            raise RuntimeError(f"Database file does not exist: {db}")
        try:
            db_file_connection = self._connect(db)
            db_file_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Error as e:
            raise RuntimeError(f"Could not connect to database: {db} ({e})") from e
        try:
            if self.db_connection is None:
                raise RuntimeError("No main database connection")
            page_size = db_file_connection.execute("PRAGMA page_size").fetchone()[0]
            if page_size != self.db_connection.execute("PRAGMA page_size").fetchone()[0]:
                self._recreate_working_db(page_size)
            _backup(db_file_connection, self.db_connection, self.progress, "loading")
        finally:
            db_file_connection.close()
        # backup() replaced the whole in-memory DB, indexes and schema included:
        # the next execute_ruleset must re-read both
        self._auto_index_applied = False
        self._logs_columns_lower = None
        self._forget_event_metadata()
        self._fulltext_revision += 1
        self._fulltext_validated.clear()

    def _recreate_working_db(self, page_size: int) -> None:
        """Replace the working database with an empty one of another page size.

        A backup cannot change the page size of an in-memory database that
        already holds pages, nor of a WAL file, so a saved database of another
        size needs a destination made for it.
        """
        location = self._db_location
        if location != ":memory:" and self._working_directory is None:
            # A file the caller named: emptying it is not this method's call.
            raise RuntimeError(
                f"its page size ({page_size}) differs from the working database's, which cannot be recreated"
            )
        self._cursor = None
        if self.db_connection is not None:
            self.db_connection.close()
            self.db_connection = None
        if location != ":memory:":
            try:
                for suffix in ("", "-wal", "-shm"):
                    Path(location + suffix).unlink(missing_ok=True)
            except OSError as exc:
                raise RuntimeError(f"Could not replace the working database: {exc}") from exc
        self.db_connection = self.create_connection(location, page_size)

    def escape_identifier(self, identifier: str) -> str:
        """Escape SQL identifiers like table or column names with caching."""
        # Check cache first for frequently used identifiers
        escaped = self._escape_cache.get(identifier)
        if escaped is None:
            escaped = identifier.replace("\"", "\"\"")
            self._escape_cache[identifier] = escaped
        return escaped

    def insert_data_to_db(self, data: dict[str, Any] | list[dict[str, Any]]) -> bool:
        """Build a parameterized INSERT INTO query and insert data into the database.
        Supports both single dictionaries and lists of dictionaries (batch insertion).
        """
        if not data:
            return True

        # Convert single dictionary to list for uniform batch processing
        if isinstance(data, dict):
            batch = [data]
        elif isinstance(data, list):
            batch = data
        else:
            self.logger.debug("    [-] Data must be a dictionary or a list of dictionaries")
            return False

        # To optimize, we group by the exact set of columns.
        # In most cases, a batch has homogeneous keys.
        # If keys vary, we process them in sub-batches.

        conn = self.db_connection
        if conn is None:
            return False

        if self.fulltext_capture:
            batch = [dict(row, **{FIELD: source_values(row)}) for row in batch]
            try:
                ensure_provenance(conn)
            except sqlite3.Error as exc:
                self.logger.debug(f"    [-] {exc}")
                return False

        transaction_started = False
        try:
            conn.execute('BEGIN TRANSACTION')
            transaction_started = True

            # Group rows by their column signatures
            batches_by_columns: dict[tuple[str, ...], list[dict[str, Any]]] = {}
            for row in batch:
                cols = tuple(row.keys())
                if cols not in batches_by_columns:
                    batches_by_columns[cols] = []
                batches_by_columns[cols].append(row)

            for cols, rows in batches_by_columns.items():
                # Identifiers must be quoted: event keys can be SQL keywords
                # ('Group') or contain spaces
                columns_escaped = ', '.join([f'"{self.escape_identifier(col)}"' for col in cols])
                placeholders = ', '.join(['?'] * len(cols))
                # Column names go through escape_identifier; the values are
                # bound parameters and are never interpolated.
                insert_stmt = (
                    f'INSERT INTO logs ({columns_escaped}) VALUES ({placeholders})'  # noqa: S608
                )

                values_list = []
                for row in rows:
                    values = []
                    for col in cols:
                        value = row[col]
                        # Past SQLite's INTEGER range; stored as REAL, as ingestion does
                        if isinstance(value, int) and not -(1 << 63) <= value < (1 << 63):
                            value = float(value)
                        values.append(value)
                    values_list.append(tuple(values))

                conn.executemany(insert_stmt, values_list)

            conn.execute('COMMIT')
            self._fulltext_revision += 1
            self._fulltext_validated.clear()
            return True
        except Exception as e:
            if transaction_started:
                conn.execute('ROLLBACK')
            self.logger.debug(f"    [-] {e}")
            return False

    @timed_stage("finalization")
    def save_db_to_disk(self, db_filename: str) -> None:
        """Save the working database to disk as a SQLite DB file."""
        self.logger.info("[+] Saving working data to disk as a SQLite DB")
        if self.db_connection is None:
            raise RuntimeError("No database connection")
        if Path(db_filename).exists():
            raise FileExistsError(
                f"Database file '{db_filename}' already exists. "
                f"Remove it first or choose a different path."
            )
        on_disk_db = self._connect(db_filename)
        try:
            _backup(self.db_connection, on_disk_db, self.progress, "saving")
            on_disk_db.execute("PRAGMA journal_mode = DELETE")
        finally:
            on_disk_db.close()

    def _validate_fulltext(self, requirements: Any) -> None:
        if self.db_connection is None:
            raise ValueError("Keyword search has no database; re-ingest events")
        from sigma.backends.sqlite import runtime

        # The backend owns requirement shape and TEXT coverage validation.
        # The revision cache avoids scanning all rows for every keyword rule.
        key = (self._fulltext_revision, repr(requirements))
        if key in self._fulltext_validated:
            return
        runtime.validate_fulltext(self.db_connection, requirements)
        require_provenance(self.db_connection, requirements)
        self._fulltext_validated.add(key)

    def _has_no_candidate(self, rule: dict[str, Any]) -> bool:
        """Whether the prefilter alone settles that ``rule`` matches nothing.

        False sends the rule down the ordinary path, which reports what is
        wrong with a rule that cannot run.
        """
        queries = rule.get("rule")
        if (self._prefilter is None or not queries or not isinstance(queries, list)
                or rule.get("schema_version") == 3 or is_correlation_plan_rule(rule)):
            return False
        try:
            if self._prefilter.settles(queries):
                return True
            # A regex that cannot compile is reported whatever the events hold.
            if any(not isinstance(query, str) or _uncompilable_regex(query) is not None for query in queries):
                return False
            return self._prefilter.excludes(queries)
        except Exception:
            # The rule's own lookup fails the same way, and turns the filter off.
            return False

    def execute_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        return self._execute_rule(rule)

    def _execute_rule(self, rule: dict[str, Any], *, stream_rows=False) -> dict[str, Any]:
        """Execute a single Sigma rule against the database and return the results."""
        if is_correlation_plan_rule(rule):
            return self._execute_correlation(rule, stream_rows=stream_rows)
        # Fast path: check for required key first
        sigma_queries = rule.get("rule")
        if sigma_queries is None:
            self.logger.debug("RULE FORMAT ERROR: 'rule' key missing")
            return {}
        if not isinstance(sigma_queries, list):
            # A string would be iterated character by character below
            self.logger.debug("RULE FORMAT ERROR: 'rule' value must be a list of SQL queries")
            return {}

        filtered_rows: RowSpool | list[dict[str, Any]] = RowSpool() if stream_rows else []
        # A condition list is an OR of event queries. Track identity rather than
        # payload so equal events remain distinct and overlaps do not trip --limit.
        seen_ids = BitMap64() if len(sigma_queries) > 1 else None
        rule_title = rule.get("title", "Unnamed Rule")
        required = [field for field in rule.get("required_fields") or () if isinstance(field, str)]
        if rule.get("schema_version") == 3:
            try:
                self._validate_fulltext(rule.get("fulltext"))
            except (ValueError, sqlite3.Error) as exc:
                self._note_broken_rule(rule_title, exc)
                return {}
        try:
            for sql_query in sigma_queries:
                checkpoint = filtered_rows.checkpoint() if isinstance(filtered_rows, RowSpool) else len(filtered_rows)
                query_ids = BitMap64() if seen_ids is not None else None
                try:
                    remaining = None if self.limit == -1 or seen_ids is not None else self.limit + 1 - len(filtered_rows)
                    with closing(self._iter_select_query(sql_query, rule_title, remaining, required)) as rows:
                        for row in rows:
                            row_id = row.get("row_id")
                            if seen_ids is not None and query_ids is not None and isinstance(row_id, int):
                                # Saved databases may contain negative SQLite row IDs.
                                identity = row_id & ((1 << 64) - 1)
                                if identity in seen_ids:
                                    continue
                                seen_ids.add(identity)
                                query_ids.add(identity)
                            filtered_rows.append(row)
                            if self.limit != -1 and len(filtered_rows) > self.limit:
                                if isinstance(filtered_rows, RowSpool):
                                    filtered_rows.close()
                                return {}
                except _QueryFailed:
                    if seen_ids is not None and query_ids is not None:
                        seen_ids.difference_update(query_ids)
                    if isinstance(filtered_rows, RowSpool):
                        filtered_rows.rollback(checkpoint)
                    else:
                        del filtered_rows[checkpoint:]
            if not filtered_rows:
                if isinstance(filtered_rows, RowSpool):
                    filtered_rows.close()
                return {}
        except BaseException:
            if isinstance(filtered_rows, RowSpool):
                filtered_rows.close()
            raise
        results = self._rule_result(rule, count=len(filtered_rows))
        results["matches"] = filtered_rows
        self.logger.debug(f'DETECTED: {rule_title} - Matches: {len(filtered_rows)} events')
        return results

    def _rule_result(self, rule: dict[str, Any], **counts: Any) -> dict[str, Any]:
        """A rule's result metadata; the caller adds its matches last."""
        return {
            "title": rule.get("title", "Unnamed Rule"),
            "id": rule.get("id", ""),
            "description": rule.get("description", ""),
            "sigmafile": rule.get("filename", ""),
            "sigma": rule.get("rule"),
            "rule_level": rule.get("level", "unknown"),
            "tags": rule.get("tags", []),
            **counts,
        }

    def _execute_correlation(self, rule: dict[str, Any], *, stream_rows: bool = False) -> dict[str, Any]:
        """Run a correlation plan; each match is an alert summary with its evidence.

        The plan materialises every stage as an indexed TEMP table, reading the
        whole logs table: the latest timestamp in the input, matched or not, is
        the horizon absence windows wait for. Its diagnostics count what the
        plan had to set aside, and are the only trace of a timestamp column
        that does not hold what the plan expects.
        """
        title = rule.get("title", "Unnamed Rule")
        plan = rule["correlation_plan"]
        problem = plan_problem(plan)
        if problem is not None:
            self._note_broken_rule(title, problem)
            return {}
        conn = self.db_connection
        if conn is None or is_shutdown_requested():
            return {}
        # pySigma is only needed once a plan runs; process workers start without it.
        from sigma.backends.sqlite.runtime import execute_plan

        # A dense window can keep one statement busy for minutes; the handler
        # lets Ctrl+C stop it instead of waiting for the next rule.
        conn.set_progress_handler(is_shutdown_requested, 10_000)
        try:
            preflight = {"fulltext_preflight": self._validate_fulltext} if plan.get("version") == 3 else {}
            rows, diagnostics = execute_plan(
                conn, plan, limit=None if self.limit == -1 else self.limit,
                include_events=True, **preflight,
            )
        except sqlite3.Error as exc:
            if not is_shutdown_requested():
                self._note_broken_rule(title, exc)
            return {}
        except (ValueError, RuntimeError, KeyError, TypeError) as exc:
            self._note_broken_rule(title, exc)
            return {}
        finally:
            conn.set_progress_handler(None, 0)
            # An interrupted run can leave the stage it was building behind.
            for name in plan.get("cleanup") or ():
                if isinstance(name, str) and re.fullmatch(r"sigma_\w+", name):
                    with suppress(sqlite3.Error):
                        conn.execute(f'DROP TABLE IF EXISTS temp."{name}"').close()
            # The plan adds the fields it needs to logs as NULL columns.
            self._logs_columns_lower = None
        self._note_correlation_diagnostics(title, diagnostics)
        if not rows or (self.limit != -1 and len(rows) > self.limit):
            return {}
        spellings = self._field_spellings()
        if spellings is not None:
            for row in rows:
                for evidence in row.get("evidence") or ():
                    evidence["event"] = spellings.restore(evidence["event"])
        alerts = alert_rows(rows, self.time_field or "SystemTime")
        matches: RowSpool | list[dict[str, Any]] = RowSpool() if stream_rows else []
        try:
            for alert in alerts:
                matches.append(clean(alert))
        except BaseException:
            if isinstance(matches, RowSpool):
                matches.close()
            raise
        results = self._rule_result(
            rule,
            result_type="correlation",
            count=len(alerts),
            alert_count=len(alerts),
            event_count=distinct_events(rows),
            diagnostics=diagnostics,
        )
        results["matches"] = matches
        self.logger.debug(f"DETECTED: {title} - Matches: {len(alerts)} alerts")
        return results

    def _note_correlation_diagnostics(self, title: str, diagnostics: dict[str, int]) -> None:
        counts = {reason: count for reason, count in diagnostics.items() if count}
        if not counts:
            return
        for store in (self._correlation_diagnostics, self.metrics.data["correlation_diagnostics"]):
            totals = store.setdefault(title, {})
            for reason, count in counts.items():
                totals[reason] = totals.get(reason, 0) + count

    @timed_stage("setup")
    def load_ruleset_from_var(
        self, ruleset: list[dict[str, Any]], rule_filters: list[str] | None = None
    ) -> None:
        """Load a ruleset from a variable.

        Workers load the same list before every file. Filtering it again gives
        the same rules, so a repeat load of an unchanged list keeps them.
        """
        filters = None if rule_filters is None else tuple(rule_filters)
        loaded = self._loaded_ruleset
        if (loaded is not None and loaded[0] is ruleset and loaded[1] == len(ruleset)
                and loaded[2] == filters and loaded[3] is self.ruleset):
            return
        self.ruleset = ruleset
        self.apply_ruleset_filters(rule_filters)
        self._loaded_ruleset = (ruleset, len(ruleset), filters, self.ruleset)

    def apply_ruleset_filters(
        self, rule_filters: list[str] | None = None
    ) -> None:
        """Remove empty rules and filtered rules from the ruleset."""
        self.ruleset = runnable_rules(self.ruleset, rule_filters)
        self._prepared = prepare_rules(rule_queries(self.ruleset))
        self._has_correlation_plans = any(is_correlation_plan_rule(rule) for rule in self.ruleset)
        if any(rule.get("fulltext") for rule in self.ruleset):
            self.fulltext_capture = True

    @timed_stage("output")
    def _write_result_to_output(
        self,
        rule_results: dict[str, Any],
        file_handle: Any,
        csv_writer: Any | None,
        needs_comma_prefix: bool,
    ) -> tuple[Any | None, bool]:
        """Write rule results to output file. Returns (csv_writer, needs_comma_prefix).

        In CSV mode the header comes from the events table schema plus the rule
        metadata columns, not from the first match row -- see _csv_event_columns
        for why. Rows carry only their non-NULL fields, so a header taken from
        whichever detection happened to be written first silently dropped the
        rest. See docs/Usage.md (section CSV detection output).
        """
        if self.csv_mode:
            # Initialize CSV writer if not already done
            if csv_writer is None:
                # Fieldnames persist across calls: in append mode (per-file /
                # multi-DB flows) each call re-enters with a fresh local writer,
                # and rows must stay aligned with the single header.
                if self._csv_fieldnames is None:
                    fieldnames = ["rule_title", "rule_description", "rule_level", "rule_count", *self._csv_event_columns(rule_results)]
                    if self._has_correlation_plans:
                        # Alert summaries are not logs rows, so the schema names none of their columns.
                        fieldnames += [*CORRELATION_COLUMNS, self.time_field or "SystemTime"]
                    self._csv_fieldnames = list(dict.fromkeys(fieldnames))
                csv_writer = csv.DictWriter(
                    file_handle,
                    delimiter=self.delimiter,
                    fieldnames=self._csv_fieldnames,
                    extrasaction="ignore",
                )
                if not self._csv_header_written:
                    write_csv_header(csv_writer)
                    self._csv_header_written = True
            # Write matches to CSV - pre-compute common values
            title = rule_results["title"]
            # Newlines become spaces, as in every other CSV cell (docs/Usage.md)
            description = sanitize_value_for_csv(rule_results["description"])
            level = rule_results["rule_level"]
            count = rule_results["count"]
            # Rewritten here and not in the results: result sinks, such as the
            # package, must see the values the events hold.
            for data in rule_results["matches"]:
                dict_csv = {
                    "rule_title": title,
                    "rule_description": description,
                    "rule_level": level,
                    "rule_count": count,
                    **sanitize_row_for_csv(data)
                }
                csv_writer.writerow(dict_csv)
        elif isinstance(rule_results.get("matches"), RowSpool):
            if needs_comma_prefix or not self.first_json_output:
                file_handle.write(',\n')
            self.first_json_output = False
            write_result_json(lambda data: file_handle.write(data.decode('utf-8')), rule_results)
            needs_comma_prefix = False
        else:
            # Write results as JSON using msgspec
            try:
                # Serialize first: on failure the comma bookkeeping must stay untouched
                json_bytes = dumps_indented(rule_results)
            except Exception as e:
                self.output_failed = True
                self.logger.error(f"[error]    [-] Error serializing some results: {literal(e)}[/]")
                return csv_writer, needs_comma_prefix
            try:
                # Handle commas between JSON objects
                if needs_comma_prefix and self.first_json_output:
                    file_handle.write(',\n')
                    self.first_json_output = False
                    needs_comma_prefix = False
                elif not self.first_json_output:
                    file_handle.write(',\n')
                else:
                    self.first_json_output = False
                file_handle.write(json_bytes.decode('utf-8'))
            except Exception as e:
                self.output_failed = True
                self.logger.error(f"[error]    [-] Error saving some results: {literal(e)}[/]")
        return csv_writer, needs_comma_prefix

    def _csv_event_columns(self, rule_results: dict[str, Any]) -> list[str]:
        """Event columns for the CSV header.

        The table schema, not the first matching row: rows carry only their
        non-NULL fields, so a header taken from the first match silently dropped
        User, ParentImage, hashes and the rest from every later row -- and which
        columns survived depended on which detection happened to be written
        first. Falls back to the first row if the schema is unavailable.
        """
        try:
            columns = self._get_table_columns()
        except sqlite3.Error as exc:
            self.logger.debug(f"Could not read the logs schema for the CSV header: {exc}")
            columns = []
        columns = [c for c in columns if c != "row_id" and c.translate(_ASCII_LOWER) != FIELD]
        spellings = self._field_spellings()
        unprinted = self._unprinted_rowid_aliases(columns, spellings)
        if columns and spellings is not None:
            # Rows keep their own spelling, so each spelling needs its own column.
            columns = [name for column in columns for name in spellings.names_for(column)]
        columns = [name for name in columns if name not in unprinted]
        if columns:
            return columns
        return list(rule_results["matches"][0].keys())

    def _unprinted_rowid_aliases(self, columns: list[str], spellings: FieldSpellings | None) -> set[str]:
        """The row ID alias columns no row prints a value under.

        Every logs table declares them, so unlike other columns they may hold
        nothing, or carry a spelling no event used (``oid`` for ``OID``).
        """
        unprinted = set()
        cursor = self._get_cursor()
        for name in columns:
            if name.translate(_ASCII_LOWER) not in ROWID_ALIAS_COLUMNS:
                continue
            cursor.execute(f'SELECT row_id FROM logs WHERE "{self.escape_identifier(name)}" IS NOT NULL')  # noqa: S608 -- quoted column name
            row_ids = (row_id for (row_id,) in cursor)
            if spellings is None:
                printed = next(row_ids, None) is not None
            else:
                printed = spellings.prints_column_name(name, row_ids)
            if not printed:
                unprinted.add(name)
        return unprinted

    @timed_stage("detection")
    def execute_ruleset(
        self,
        out_file: str,
        write_mode: str = "w",
        keep_results: bool = False,
        last_ruleset: bool = False,
        source_label: str | None = None,
        show_table: bool = True,
        disable_progress: bool | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
        result_sink: Callable[[dict[str, Any]], None] | None = None,
        stream_results: bool = False,
    ) -> None:
        """Execute all rules in the ruleset and handle output."""
        _disable = disable_progress if disable_progress is not None else self.disable_progress
        report = self.progress
        if report is None and not _disable and progress_callback is None:
            report = Steps(source=source_label)
        try:
            self._execute_ruleset(out_file, write_mode, keep_results, last_ruleset, source_label, show_table,
                                  _disable, progress_callback, result_sink, stream_results, report)
        finally:
            if report is not None:
                report.clear()

    def _execute_ruleset(
        self,
        out_file: str,
        write_mode: str,
        keep_results: bool,
        last_ruleset: bool,
        source_label: str | None,
        show_table: bool,
        _disable: bool,
        progress_callback: Callable[[int, int], None] | None,
        result_sink: Callable[[dict[str, Any]], None] | None,
        stream_results: bool,
        report: Reporter | None,
    ) -> None:
        csv_writer = None
        is_json_mode = not self.csv_mode
        # Ingestion discovered the schema through its own connection
        self._logs_columns_lower = None
        self._correlation_diagnostics = {}

        # Check before our own indexes, ANALYZE and schema preflight change the database.
        sources_by_shape = None
        if self._ingested_shapes is not None:
            revision, shapes = self._ingested_shapes
            if type(report) in (type(None), Steps, BoardSlot) and revision == self._database_revision():
                sources_by_shape = shapes
            self._ingested_shapes = None

        # Apply auto-index now that the ruleset is loaded (create_index runs at
        # the end of ingestion, before the ruleset is available in every flow),
        # then analyse, so the indexes it just created are covered too. Rules
        # widen the table with an all-NULL column per absent field, and with no
        # statistics SQLite prices a row by its column count alone -- the wider
        # the table, the more queries leave their selective index. PRAGMA
        # optimize cannot stand in: it samples at an implicit analysis_limit, so
        # both indexes report the same capped figure once the corpus is large
        # enough, and it then treats the table as analysed. Once is enough;
        # ADD COLUMN leaves sqlite_stat1 intact.
        with self.metrics.stage("indexes"):
            if report is not None:
                report("indexing")
            self.apply_auto_index()
            if self.db_connection is not None:
                try:
                    self.db_connection.execute("ANALYZE logs")
                except sqlite3.Error as exc:
                    self.logger.debug(f"ANALYZE failed (non-fatal): {exc}")

        # A rule whose Channel/EventID bounds miss every pair in this database
        # cannot match, so it is neither prepared nor handed to the prefilter.
        census = self._log_source_census()
        if census is None:
            may_run = [True] * len(self.ruleset)
        else:
            census_index = CensusIndex(census)
            may_run = [_rule_may_match(rule, census_index) for rule in self.ruleset]
        pruned = may_run.count(False)
        self.metrics.data["pruned_rules"] += pruned
        if pruned:
            self.logger.debug(f"Rule census: {pruned} of {len(may_run)} rules cannot match these log sources")

        # Prepare output file handle if needed
        file_handle = None
        needs_comma_prefix = False
        if not self.no_output:
            json_fresh_output = False
            if is_json_mode and write_mode == 'a':
                out_path = Path(out_file)
                file_size = out_path.stat().st_size if out_path.exists() else 0
                if file_size == 0:
                    # Nothing to append to: behave like a fresh write
                    json_fresh_output = True
                else:
                    # The closing bracket can only sit in the file tail, so
                    # reading it is enough to prepare the array for appending
                    with open(out_file, 'rb+') as f:
                        tail_start = max(0, file_size - 65536)
                        f.seek(tail_start)
                        tail = f.read(file_size - tail_start)
                        stripped = tail.rstrip()
                        if not stripped:
                            json_fresh_output = True
                        else:
                            if stripped.endswith(b']'):
                                # Remove the closing bracket; it is re-added when
                                # the last ruleset closes the array
                                f.seek(tail_start + len(stripped) - 1)
                                f.truncate()
                                stripped = stripped[:-1].rstrip()
                                if not stripped:
                                    json_fresh_output = True
                            if not json_fresh_output:
                                # Prefix a comma only when the file already holds
                                # a complete element
                                needs_comma_prefix = not stripped.endswith((b'[', b','))

            # Open file in text mode since we will write decoded strings
            # Results stream out rule by rule, so the handle has to outlive
            # this scope; the enclosing try/finally closes it.
            file_handle = open(  # noqa: SIM115
                out_file, write_mode, encoding='utf-8', newline=''
            )
            if is_json_mode and (write_mode != 'a' or json_fresh_output):
                file_handle.write('[')  # Start JSON array
            if self.csv_mode and write_mode != 'a':
                self._csv_header_written = False
                self._csv_fieldnames = None

        try:
            # Cache frequently accessed attributes and methods
            if self.rule_prefilter != "off" and self.db_connection is not None:
                from .prefilter import LiteralPrefilter
                from .streaming import select_flatten_kernel

                with self.metrics.stage("prefilter"):
                    if report is not None:
                        report("prefilter")
                    admitted_rules = [rule for rule, run in zip(self.ruleset, may_run, strict=True) if run]
                    self._preflight_rule_fields(admitted_rules, census, bytes(may_run))
                    self._prefilter = LiteralPrefilter(
                        self.db_connection, admitted_rules,
                        automatic=self.rule_prefilter == "auto", prepared=self._prepared, census=census,
                        sources_by_shape=sources_by_shape,
                        progress=None if report is None else lambda done, total: report("prefilter", done, total),
                        kernel=select_flatten_kernel(self.flatten_backend),
                    )
                    if sources_by_shape is not None:
                        # Index creation and schema preflight can change the schema cookie,
                        # but neither edits events. A write while fetching separate groups
                        # invalidates the entire set of candidates.
                        writes, _, _, data_version = revision
                        if (self.db_connection.total_changes != writes or data_version !=
                                self.db_connection.execute("PRAGMA data_version").fetchone()[0]):
                            self._prefilter.close()
                            self._prefilter.reason = "events changed during prefilter construction"
                self.logger.debug(
                    f"Literal prefilter: {len(self._prefilter.plans)} eligible queries; "
                    f"{self._prefilter.reason or 'index ready'}"
                )
            execute_rule = (lambda rule: self._execute_rule(rule, stream_rows=True)) if stream_results and not keep_results else self.execute_rule
            limit = self.limit
            no_output = self.no_output
            full_results_append = self.full_results.append

            # Collect all results for sorting by level
            all_rule_results = []

            # Per-call timings: in per-file mode the caller merges this dict
            # after every file, so keeping the running total across files would
            # count each file's rules once more than the last
            self._profiling_data = {}

            # Cache profiling flag locally for the inner loop
            _profile = self.profile_rules
            _profiling_data = self._profiling_data
            _perf_counter = _time_module.perf_counter
            total_rules = len(self.ruleset)
            # A timing report lists every rule, and debug mode shows its SQL.
            every_rule = _profile or self.logger.isEnabledFor(logging.DEBUG)

            def run_rule(rule) -> dict | None:
                """Execute one rule, timing it and recording the summary row."""
                _t0 = _perf_counter() if _profile else 0.0
                rule_results = execute_rule(rule)
                if _profile:
                    _title = rule.get('title', 'unknown')
                    _profiling_data[_title] = _profiling_data.get(_title, 0.0) + (
                        _perf_counter() - _t0
                    ) * 1000
                if not rule_results:
                    return None
                if limit != -1 and rule_results["count"] > limit:
                    return None
                summary = {
                    "title": rule_results.get("title", "Unknown"),
                    "rule_level": rule_results.get("rule_level", "unknown"),
                    "count": rule_results.get("count", 0),
                    "tags": rule_results.get("tags", [])
                }
                if rule_results.get("result_type") == "correlation":
                    summary["result_type"] = "correlation"
                    summary["event_count"] = rule_results.get("event_count", 0)
                all_rule_results.append(summary)
                if keep_results:
                    full_results_append(rule_results)
                return rule_results

            if progress_callback is not None:
                progress_callback(0, total_rules)
            elif report is not None and not _disable:
                report("rules", 0, total_rules, item=source_label)
            for i, rule in enumerate(self.ruleset):
                rule_results = None
                if may_run[i]:
                    if is_shutdown_requested():
                        break
                    self.rule_index = i
                    if every_rule or not self._has_no_candidate(rule):
                        rule_results = run_rule(rule)

                try:
                    if progress_callback is not None:
                        progress_callback(i + 1, total_rules)
                    elif (report is not None and not _disable
                          and (rule_results is not None or not (i + 1) % 32 or i + 1 == total_rules)):
                        # A report redraws the progress line: one per rule
                        # would be much of what a small database costs.
                        report("rules", i + 1, total_rules, item=source_label)

                    if rule_results is not None:
                        if not no_output:
                            with self.metrics.stage("output"):
                                csv_writer, needs_comma_prefix = self._write_result_to_output(
                                    rule_results, file_handle, csv_writer, needs_comma_prefix
                                )
                        if result_sink is not None:
                            with self.metrics.stage("output"):
                                result_sink(rule_results)
                finally:
                    if rule_results is not None and isinstance(rule_results.get("matches"), RowSpool):
                        rule_results["matches"].close()

            if report is not None:
                report.clear()

            # Sort results by level priority, then by count (descending)
            all_rule_results.sort(key=sort_key_severity)

            # Display sorted results as a table (suppressed in quiet mode or when show_table=False)
            if show_table and not is_quiet() and all_rule_results:
                console.print()
                console.print(build_detection_table(all_rule_results, title=source_label))
                console.print()

            if self._correlation_diagnostics:
                items = list(self._correlation_diagnostics.items())
                shown = "; ".join(f"{literal(title)}: {describe_diagnostics(counts)}" for title, counts in items[:3])
                self.logger.warning(
                    f"[yellow]   [!] Correlation input set aside by {len(items)} rule(s): {shown}"
                    f"{' ...' if len(items) > 3 else ''} (check --timefield and --timestamp-format "
                    f"if timestamps are invalid)[/]"
                )
            if self.rules_in_error:
                names = list(self.rules_in_error)
                shown = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
                self.logger.warning(
                    f"[yellow]   [!] {len(names)} rule(s) could not be evaluated and "
                    f"matched nothing: {shown} (use --debug for the SQL error)[/]", **SUMMARY,
                )
            if self.regex_timeouts:
                self.logger.warning(regex_timeout_warning(self.regex_timeouts), **SUMMARY)
        finally:
            # Close output file handle if needed (always run, including on exception)
            if self._prefilter is not None:
                self.metrics.data["prefilter"].append({"requested": self.rule_prefilter, **self._prefilter.stats()})
                try:
                    self.logger.debug(f"Literal prefilter accelerated {self._prefilter.accelerated} queries")
                    self._prefilter.close()
                except sqlite3.Error as exc:
                    self.logger.debug(f"Literal prefilter cleanup failed: {exc}")
                finally:
                    self._prefilter = None
            elif self.rule_prefilter == "off":
                self.metrics.data["prefilter"].append({"requested": "off", "reason": "disabled"})
            failed_sources = self.failed_files.intersection(self.metrics.data["sources"])
            self.metrics.data["status"] = "interrupted" if is_shutdown_requested() else "partial" if self.metrics.data["rule_errors"] or failed_sources else "complete"
            if file_handle is not None:
                if is_json_mode and last_ruleset:
                    file_handle.write(']')  # Close JSON array
                file_handle.close()

    @staticmethod
    def _as_ingested(event: dict[str, Any]) -> dict[str, Any]:
        """Normalise a test event the way ingestion normalises a real one.

        Only booleans differ: ingestion writes them as ``'true'``/``'false'``
        (streaming.py), so a rule matching ``IsExecutable='true'`` fires in a
        real run. Handing sqlite3 a Python ``True`` instead stores ``'1'``, and
        --test-rules would report a false negative against a working rule.
        """
        return {
            key: ("true" if value else "false") if isinstance(value, bool) else value
            for key, value in event.items()
        }

    @staticmethod
    def _infer_field_statement(events: list[dict[str, Any]]) -> str:
        """Build a field statement with column types inferred from event values.

        The production pipeline stores ints in INTEGER columns; an all-TEXT test
        schema would make numeric predicates compare lexicographically and
        diverge from production behavior.

        Booleans are the exception: ingestion writes them as the strings
        ``'true'``/``'false'`` (streaming.py), so typing them INTEGER here would
        report a rule matching ``IsExecutable='true'`` as a failure while it
        fires perfectly well in a real run.
        """
        types: dict[str, str] = {}
        for ev in events:
            for key, value in ev.items():
                if key in types or value is None or isinstance(value, bool):
                    continue
                if isinstance(value, int):
                    types[key] = "INTEGER"
                elif isinstance(value, float):
                    types[key] = "REAL"
        keys = sorted({k for ev in events for k in ev})
        # Declared as in every logs table, so a rule reads these as fields, not the row ID.
        named = {k.translate(_ASCII_LOWER) for k in keys}
        keys += [name for name in ROWID_ALIAS_COLUMNS if name not in named]
        return ", ".join(
            '"{}" {}'.format(k.replace('"', '""'), types.get(k, "TEXT COLLATE NOCASE"))
            for k in keys
        )

    def run_rule_tests(self, test_file: str) -> list:
        """Validate rules against known-positive and known-negative events.

        The test file is a JSON array where each element contains:
        - ``title`` or ``id``: matched against the loaded ruleset
        - ``true_positive``: list of event dicts that MUST trigger the rule
        - ``true_negative``: list of event dicts that MUST NOT trigger the rule

        Returns a list of result dicts with keys:
        ``title``, ``id``, ``tp_pass``, ``tn_pass``, ``tp_count``, ``tn_count``, ``error``

        Raises:
            ValueError: the test file cannot be read or is not a JSON array.
                Returning "no results" instead would let a typo in a CI job
                report success, which is exactly what rule testing is for.
        """
        try:
            with open(test_file, encoding='utf-8') as f:
                test_cases = loads(f.read())
        except Exception as e:
            raise ValueError(f"Cannot load rule test file: {e}") from e

        if not isinstance(test_cases, list):
            raise ValueError("Rule test file must be a JSON array")

        invalid_entries = sum(1 for tc in test_cases if not isinstance(tc, dict))
        if invalid_entries:
            self.logger.warning(
                f"[yellow]    [!] Ignoring {invalid_entries} non-object "
                f"entries in the rule test file[/]"
            )
            test_cases = [tc for tc in test_cases if isinstance(tc, dict)]

        # Index test cases by title and id for fast lookup
        by_title = {tc.get('title', ''): tc for tc in test_cases if tc.get('title')}
        by_id = {tc.get('id', ''): tc for tc in test_cases if tc.get('id')}
        if len(by_title) != sum(1 for tc in test_cases if tc.get('title')):
            self.logger.warning(
                "[yellow]    [!] Duplicate rule titles in test file; "
                "only the last test case for each title is used[/]"
            )
        if len(by_id) != sum(1 for tc in test_cases if tc.get('id')):
            self.logger.warning(
                "[yellow]    [!] Duplicate rule ids in test file; "
                "only the last test case for each id is used[/]"
            )

        matched_case_ids: set = set()
        results = []
        for rule in self.ruleset:
            title = rule.get('title', '')
            rule_id = rule.get('id', '')
            tc = by_title.get(title) or by_id.get(rule_id)
            if tc is None:
                results.append({
                    'title': title, 'id': rule_id,
                    'tp_pass': None, 'tn_pass': None,
                    'tp_count': 0, 'tn_count': 0,
                    'error': 'no test case',
                })
                continue
            matched_case_ids.add(id(tc))

            tp_events = [self._as_ingested(e) for e in tc.get('true_positive', [])]
            tn_events = [self._as_ingested(e) for e in tc.get('true_negative', [])]
            # None means "not tested": with no events on that side there is
            # nothing to conclude, and defaulting to True reported an untested
            # half as a pass.
            tp_pass: bool | None = None
            tn_pass: bool | None = None
            tp_count = 0
            tn_count = 0
            error = ''

            try:
                # Run true-positive check
                if tp_events:
                    tp_core = ZircoliteCore(
                        self.config,
                        processing_config=None,  # defaults
                        logger=self.logger,
                    )
                    try:
                        tp_core.create_db(self._infer_field_statement(tp_events))
                        if not tp_core.insert_data_to_db(tp_events):
                            raise RuntimeError("could not insert true-positive test events")
                        tp_res = tp_core.execute_rule(rule)
                        tp_count = tp_res.get('count', 0) if tp_res else 0
                        tp_pass = tp_count > 0
                        # A rule that could not run returns no matches, which is
                        # indistinguishable from one that ran and matched
                        # nothing unless its recorded error is read back.
                        if tp_core.rules_in_error:
                            error = next(iter(tp_core.rules_in_error.values()))
                            tp_pass = False
                    finally:
                        tp_core.close()

                # Run true-negative check
                if tn_events:
                    tn_core = ZircoliteCore(
                        self.config,
                        processing_config=None,
                        logger=self.logger,
                    )
                    try:
                        tn_core.create_db(self._infer_field_statement(tn_events))
                        if not tn_core.insert_data_to_db(tn_events):
                            raise RuntimeError("could not insert true-negative test events")
                        tn_res = tn_core.execute_rule(rule)
                        tn_count = tn_res.get('count', 0) if tn_res else 0
                        tn_pass = tn_count == 0
                        # A broken rule matches nothing, so the true-negative
                        # side would otherwise always pass.
                        if tn_core.rules_in_error:
                            error = next(iter(tn_core.rules_in_error.values()))
                            tn_pass = False
                    finally:
                        tn_core.close()

            except Exception as exc:
                error = str(exc)
                tp_pass = False
                tn_pass = False

            results.append({
                'title': title, 'id': rule_id,
                'tp_pass': tp_pass, 'tn_pass': tn_pass,
                'tp_count': tp_count, 'tn_count': tn_count,
                'error': error,
            })

        # Surface test cases that matched no rule in the loaded ruleset
        for tc in test_cases:
            if id(tc) not in matched_case_ids:
                results.append({
                    'title': tc.get('title', ''), 'id': tc.get('id', ''),
                    'tp_pass': None, 'tn_pass': None,
                    'tp_count': 0, 'tn_count': 0,
                    'error': 'no matching rule in ruleset',
                })

        return results

    def get_profiling_report(self) -> list:
        """Return rule timing data sorted by elapsed time (descending).

        Each entry is a dict with keys: ``title``, ``elapsed_ms``.
        Only populated when ``profile_rules=True`` was set at construction.
        """
        return sorted(
            [{"title": t, "elapsed_ms": ms} for t, ms in self._profiling_data.items()],
            key=lambda r: r["elapsed_ms"],
            reverse=True,
        )

    def merge_profiling_data(self, other: "ZircoliteCore") -> None:
        """Merge another core's rule timing data into this core (additive by rule title)."""
        for title, ms in other._profiling_data.items():
            self._profiling_data[title] = self._profiling_data.get(title, 0.0) + ms

    @timed_stage("ingestion")
    def run_streaming(self, log_files: list, input_type: str = 'evtx',
                      args_config=None, extractor: Optional['EvtxExtractor'] = None,
                      disable_progress: bool = False,
                      event_filter: 'EventFilter | None' = None,
                      return_filtered_count: bool = False,
                      keepflat_file=None,
                      _raw_config: dict | None = None,
                      source_end: Callable[[str, int], None] | None = None) -> 'int | tuple[int, int, int]':
        """
        Process log files using streaming mode - single-pass extraction, flattening, and DB insertion.

        Features:
        - Eliminates intermediate JSON file I/O
        - Avoids double JSON parsing
        - Processes events in a streaming fashion
        - Uses dynamic schema discovery
        - Supports early event filtering based on channel/eventID
        - Optional keepflat: writes flattened events to a caller-managed file handle

        Args:
            log_files: List of log files to process
            input_type: Type of input ('evtx', 'json', 'json_array', 'xml', 'sysmon_linux', 'auditd')
            args_config: Argument configuration namespace
            extractor: EvtxExtractor instance (required for xml, sysmon_linux, auditd)
            disable_progress: Whether to disable progress bars
            event_filter: Optional EventFilter for early event filtering based on channel/eventID
            return_filtered_count: If True, return (total_events, filtered_count,
                          time_filtered_count) tuple
            keepflat_file: Open binary file handle to write flattened JSONL events to (caller
                          is responsible for opening and closing the file)
            _raw_config: Pre-parsed field-mappings dict passed through to
                        StreamingEventProcessor to skip redundant config reads.
            source_end: Record the last inserted row ID after each input in a
                        shared database, for exports that need per-row provenance.

        Returns:
            Total number of events processed, or (total_events, filtered_count,
            time_filtered_count) if return_filtered_count=True
        """
        self.logger.info("[+] Processing events (streaming mode)")
        self._forget_event_metadata()

        json_array = json_array_requested(args_config) if args_config else False

        # Create streaming processor with ProcessingConfig
        proc_config = ProcessingConfig(
            time_after=self.time_after,
            time_before=self.time_before,
            time_field=self.time_field,
            disable_progress=disable_progress or self.disable_progress,
            archive_password=self.archive_password,
            strict_evtx=self.strict_evtx,
            batch_size=self.batch_size,
            evtx_threads=self.evtx_threads,
            flatten_backend=self.flatten_backend,
            fulltext_capture=self.fulltext_capture,
        )
        processor = StreamingEventProcessor(
            config_file=self.config,
            args_config=args_config,
            processing_config=proc_config,
            logger=self.logger,
            event_filter=event_filter,
            _raw_config=_raw_config,
        )
        self.metrics.data["sources"] = [str(path) for path in log_files]
        self.metrics.data["flattening"] = processor.flattening_info
        self.logger.info(
            f"[+] Flattening: {self.flatten_backend} → {processor.flattening_info['selected']}"
            + (f" ({processor.flattening_info['reason']})" if processor.flattening_info.get("reason") else "")
        )

        # A failed or interrupted stream may have committed earlier batches.
        # Invalidate before ingestion so even that partial content is rechecked.
        self._fulltext_revision += 1
        self._fulltext_validated.clear()
        # Create initial table structure
        self.logger.info("[+] Creating dynamic model")
        # An application-supplied callback can edit the database during ingestion.
        # Collect shapes only for our own progress reporting on a fresh table.
        ingest_version = None
        if (input_type == "evtx" and self.rule_prefilter != "off" and self.db_connection is not None
                and source_end is None and keepflat_file is None and type(self.progress) in (type(None), Steps, BoardSlot)
                and not self.db_connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='logs' COLLATE NOCASE UNION ALL "
                    "SELECT 1 FROM sqlite_temp_master WHERE name='logs' COLLATE NOCASE"
                ).fetchone()):
            ingest_version = self.db_connection.execute("PRAGMA data_version").fetchone()[0]
            processor.sources_by_shape = {}
        processor.create_initial_table(self.db_connection)

        # Process each file
        total_events = 0

        def process_single_file(log_file, progress_cb=None):
            """Process a single log file and return event count."""
            try:
                file_size = os.path.getsize(log_file)
                if file_size == 0:
                    return 0

                event_count = processor.process_file_streaming(
                    self.db_connection,
                    log_file if isinstance(log_file, EvtxSlice) else str(log_file),
                    input_type=input_type,
                    extractor=extractor,
                    json_array=json_array,
                    keepflat_file=keepflat_file,
                    progress_callback=progress_cb,
                )
                if processor.ingest_degraded:
                    self.failed_files.add(str(log_file))
                return event_count

            except StrictParseError:
                # --strict asked us to stop on parse errors, so this one must
                # not be swallowed into a "0 events" result like the rest.
                raise
            except Exception as e:
                self.logger.error(f"[error]    [-] Error processing {literal(log_file)}: {literal(e)}[/]")
                self.failed_files.add(str(log_file))
                return 0

        own_steps = None
        report = self.progress
        if report is None:
            report = own_steps = Steps(disable=True if disable_progress else None)
        try:
            for position, log_file in enumerate(log_files, 1):
                name = Path(str(log_file)).name
                item = f"{position}/{len(log_files)} {name}" if len(log_files) > 1 else name
                report("reading", events=total_events, item=item)

                def _read(event_count: int, item: str = item, before: int = total_events) -> None:
                    done, size = processor.read_progress()
                    report("reading", done, size, events=before + event_count, item=item)

                total_events += process_single_file(
                    log_file, progress_cb=None if own_steps is not None and own_steps.disable else _read)
                if source_end is not None:
                    last = self._get_cursor().execute("SELECT max(row_id) FROM logs").fetchone()[0]
                    if last is not None:
                        source_end(os.fspath(log_file), last)
            new_rounded = processor.rounded_integer_fields - self.rounded_integer_fields
            if new_rounded:
                self.rounded_integer_fields |= new_rounded
                self.logger.warning(rounded_integer_warning(new_rounded), **SUMMARY)

            # Create index after all data is inserted
            self.logger.info("[+] Creating indexes")
            report("indexing")
            self.create_index()
            if processor.sources_by_shape:
                revision = self._database_revision()
                if revision[-1] == ingest_version:
                    self._ingested_shapes = revision, processor.sources_by_shape
        finally:
            if own_steps is not None:
                own_steps.clear()

        # Log filtered events statistics. Report whenever a filter was active,
        # not only when it dropped something: "ran and dropped nothing" and
        # "never ran" are different answers to "is the filter working?".
        filtered_count = processor.events_filtered_count
        time_filtered_count = processor.events_time_filtered_count
        dropped = []
        if event_filter is not None and event_filter.is_enabled:
            dropped.append(f"{filtered_count:,} filtered out by log source")
        if processor.has_time_filter:
            dropped.append(f"{time_filtered_count:,} outside the time range")
        if dropped:
            self.logger.info(
                f"[+] Total events processed: [magenta]{total_events:,}[/] "
                f"([dim]{', '.join(dropped)}[/])"
            )
        else:
            self.logger.info(f"[+] Total events processed: [magenta]{total_events:,}[/]")

        self.metrics.data.update(events=total_events, filtered_events=filtered_count,
                                 time_filtered_events=processor.events_time_filtered_count)
        incomplete = self.failed_files.intersection(self.metrics.data["sources"])
        if incomplete:
            self.metrics.data["incomplete_sources"] = sorted(incomplete)
        if return_filtered_count:
            return total_events, filtered_count, time_filtered_count
        return total_events
