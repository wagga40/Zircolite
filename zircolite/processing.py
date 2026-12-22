"""
Processing modes for Zircolite.

This module centralises every file-processing path so that the CLI entry
point (``zircolite/cli.py``) stays focused on argument parsing, validation,
and orchestration.

Contents
--------
- ``ProcessingContext`` – dataclass holding all runtime configuration
- Factory helpers: ``create_zircolite_core``, ``create_worker_core``,
  ``create_extractor``
- Processing modes:
    - ``process_unified_streaming`` / ``process_perfile_streaming``
    - ``process_parallel_streaming`` (threads or processes, per file)
    - ``process_db_input``
- Package spooling: ``_start_package_part`` / ``_finish_package_part`` copy each
  working database's events and hits for ``--package`` (``zircolite.package_spool``)
- Result-sink parts: ``_execute_with_parts`` adds each working database's timeline
  and row-export parts to the rules' result sinks
"""

import argparse
import csv
import logging
import multiprocessing
import os
import pickle
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import time
from bisect import bisect_left
from collections.abc import Callable, Collection
from contextlib import closing, contextmanager, nullcontext, suppress
from copy import copy as shallow_copy
from dataclasses import dataclass, field, fields
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from ._json import JSONEncodeError, dumps, dumps_indented, loads
from .config import ExtractorConfig, ProcessingConfig
from .config_loader import DEFAULT_AFTER, DEFAULT_BEFORE
from .console import (
    build_detection_table,
    build_file_tree,
    console,
    is_quiet,
    literal,
    make_file_link,
    print_section,
    sort_key_severity,
)
from .core import ZircoliteCore, regex_timeout_warning, runnable_rules
from .evtx_slices import (
    CHUNKS_PER_MIB,
    SLICE_CHUNKS,
    SLICE_RECORDS,
    EvtxSlice,
    plan_files,
    slot_counts,
)
from .exports import ExportError, ExportPart, ExportPartRecord, ExportSpool
from .extractor import EvtxExtractor
from .formats import format_by_name
from .fulltext import needs_fulltext as _needs_fulltext
from .package_spool import PackageError, PackageSpool, PartRecord, PartWriter
from .parallel import MemoryAwareParallelProcessor, ParallelConfig
from .performance import FileMetrics
from .progress import BoardSlot, Reporter, Steps, WorkerBoard
from .results import RowSpool, merge_result_spools, result_summary, write_result_json
from .shutdown import SharedFlag, is_shutdown_requested, set_worker_shutdown_event
from .sqlscan import is_per_row
from .timeline import TimelineError, TimelinePart, TimelinePartRecord, TimelineSpool
from .utils import (
    MemoryTracker,
    avoid_files,
    create_silent_logger,
    load_field_mappings,
    quit_on_error,
    random_suffix,
    rounded_integer_warning,
    sanitize_row_for_csv,
    select_files,
    usable_cpus,
    write_csv_header,
)

if TYPE_CHECKING:
    from .event_filter import EventFilter
    from .timeline_events import AllEventsPart


# ============================================================================
# PROCESSING CONTEXT
# ============================================================================

@dataclass
class ProcessingContext:
    """Holds all configuration needed for processing.

    The ``time_after_str`` and ``time_before_str`` attributes are computed
    once in ``__post_init__`` so that factory functions never repeat the
    ``time.strftime`` conversion.
    """

    config: str
    logger: logging.Logger
    no_output: bool
    events_after: time.struct_time
    events_before: time.struct_time
    limit: int
    csv_mode: bool
    time_field: str
    db_location: str
    delimiter: str
    rulesets: list
    outfile: str
    ready_for_templating: bool
    package: bool
    dbfile: str | None
    keepflat: bool
    memory_tracker: MemoryTracker
    event_filter: Optional["EventFilter"] = None
    total_filtered_events: int = 0
    total_time_filtered_events: int = 0
    total_events: int = 0
    workers_used: int = 1
    # EVTX files the run cut into slices
    sliced_files: int = 0
    profile_rules: bool = False
    full_file_list: bool = False
    # Where --keepflat writes; None for a generated name in the working directory.
    keepflat_output: str | None = None
    archive_password: str | None = None
    add_index: list = field(default_factory=list)
    remove_index: list = field(default_factory=list)
    auto_index_top_n: int = 0
    strict_evtx: bool = False
    # Library callers retain the historical full-match return value. The CLI
    # needs only summaries unless a template requests the matches.
    retain_results: bool = True
    # Snapshot summary-only templates so edits during ingestion cannot make
    # them ask for matches that this run has already discarded.
    template_sources: dict[str, str] = field(default_factory=dict)
    evtx_threads: int | None = None
    working_db: str = "memory"
    working_db_dir: str | None = None
    sqlite_cache_mib: int = 64
    flatten_backend: str = "auto"
    rule_prefilter: str = "auto"
    # How many chunks an EVTX slice may span (see evtx_slices).
    slice_chunks: int = SLICE_CHUNKS
    # --package: where each working database's events and hits are spooled.
    # Plain data, so it reaches process workers with the rest of the payload.
    package_spool: PackageSpool | None = None
    package_parts: list = field(default_factory=list, init=False)
    package_errors: list = field(default_factory=list, init=False)
    # --timeline: where each working database's rows are spooled, plain data
    # for the same reason as package_spool.
    timeline_spool: TimelineSpool | None = None
    timeline_parts: list = field(default_factory=list, init=False)
    timeline_errors: list = field(default_factory=list, init=False)
    # Shipped row-export templates, rendered by each working database's result
    # sink so that no match list is kept for them; plain data like the others.
    export_spool: ExportSpool | None = None
    export_parts: list = field(default_factory=list, init=False)
    export_errors: list = field(default_factory=list, init=False)
    detections_written: bool = field(default=False, init=False)
    detections_failed: bool = field(default=False, init=False)
    written_reports: list[tuple[str, str]] = field(default_factory=list, init=False)
    performance_files: list = field(default_factory=list)
    parent_metrics: FileMetrics = field(default_factory=FileMetrics, repr=False)
    # Cached field mappings config (avoid re-parsing config.yaml across phases).
    # Excluded from the process-worker payload, which passes raw_config separately.
    raw_config: dict[str, Any] | None = field(default=None, repr=False)
    # Cached formatted time strings (computed in __post_init__)
    time_after_str: str = field(init=False, repr=False)
    time_before_str: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.time_after_str = time.strftime("%Y-%m-%dT%H:%M:%S", self.events_after)
        self.time_before_str = time.strftime("%Y-%m-%dT%H:%M:%S", self.events_before)


# ============================================================================
# FACTORY HELPERS
# ============================================================================

def create_zircolite_core(
    ctx: ProcessingContext,
    db_location: str | None = None,
    disable_progress: bool = False,
    *,
    no_output: bool | None = None,
) -> ZircoliteCore:
    """Create a ``ZircoliteCore`` instance with standard configuration.

    ``no_output`` overrides ``ctx.no_output`` for callers that write the output
    file themselves rather than letting ``execute_ruleset`` stream it.
    """
    proc_config = ProcessingConfig(
        time_after=ctx.time_after_str,
        time_before=ctx.time_before_str,
        time_field=ctx.time_field,
        disable_progress=disable_progress,
        db_location=db_location or ctx.db_location,
        no_output=ctx.no_output if no_output is None else no_output,
        csv_mode=ctx.csv_mode,
        delimiter=ctx.delimiter,
        limit=ctx.limit,
        profile_rules=ctx.profile_rules,
        archive_password=ctx.archive_password,
        add_index=ctx.add_index,
        remove_index=ctx.remove_index,
        auto_index_top_n=ctx.auto_index_top_n,
        strict_evtx=ctx.strict_evtx,
        evtx_threads=ctx.evtx_threads,
        working_db=ctx.working_db,
        working_db_dir=ctx.working_db_dir,
        sqlite_cache_mib=ctx.sqlite_cache_mib,
        flatten_backend=ctx.flatten_backend,
        fulltext_capture=_needs_fulltext(ctx.rulesets),
        rule_prefilter=ctx.rule_prefilter,
    )
    return ZircoliteCore(ctx.config, proc_config, logger=ctx.logger)


class _WorkerWarnings(logging.Handler):
    """What a worker would have told the user, kept for the main process to print.

    Workers share one terminal, so their loggers write nowhere. A warning
    still says that a rule or a field did not do what was asked of it, and
    travels back with the database's result. A summary the main process draws
    up for the whole run (``core.SUMMARY``) is left to it.
    """

    LIMIT = 20

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno != logging.WARNING or getattr(record, "summary", False):
            return
        message = record.getMessage()
        if message not in self.messages and len(self.messages) < self.LIMIT:
            self.messages.append(message)


def _worker_warnings(core: ZircoliteCore) -> _WorkerWarnings | None:
    return next((handler for handler in core.logger.handlers if isinstance(handler, _WorkerWarnings)), None)


def create_worker_core(ctx: ProcessingContext, worker_id: int) -> ZircoliteCore:
    """Create a ``ZircoliteCore`` for a parallel worker: its logger prints nothing and keeps its warnings."""
    silent_logger = create_silent_logger(f"zircolite_worker_{worker_id}")
    silent_logger.setLevel(logging.WARNING)
    silent_logger.addHandler(_WorkerWarnings())
    proc_config = ProcessingConfig(
        time_after=ctx.time_after_str,
        time_before=ctx.time_before_str,
        time_field=ctx.time_field,
        disable_progress=True,
        db_location=":memory:",
        no_output=True,
        csv_mode=ctx.csv_mode,
        delimiter=ctx.delimiter,
        limit=ctx.limit,
        archive_password=ctx.archive_password,
        add_index=ctx.add_index,
        remove_index=ctx.remove_index,
        auto_index_top_n=ctx.auto_index_top_n,
        strict_evtx=ctx.strict_evtx,
        evtx_threads=ctx.evtx_threads,
        working_db=ctx.working_db,
        working_db_dir=ctx.working_db_dir,
        sqlite_cache_mib=ctx.sqlite_cache_mib,
        flatten_backend=ctx.flatten_backend,
        fulltext_capture=_needs_fulltext(ctx.rulesets),
        rule_prefilter=ctx.rule_prefilter,
    )
    return ZircoliteCore(ctx.config, proc_config, logger=silent_logger)


def create_extractor(
    args: argparse.Namespace, logger: logging.Logger, input_type: str
) -> EvtxExtractor | None:
    """Create extractor for formats that need conversion."""
    spec = format_by_name(input_type)
    if spec is None or spec.extractor_flag is None:
        return None
    # ExtractorConfig derives its default encoding from the format flags in
    # __post_init__, so the flag has to go through the constructor rather than
    # being set afterwards.
    flags: dict[str, Any] = {spec.extractor_flag: True}
    extractor_config = ExtractorConfig(encoding=args.logs_encoding, **flags)
    return EvtxExtractor(extractor_config, logger=logger)


# ============================================================================
# HELPERS
# ============================================================================

class OutputPathConflict(ValueError):
    """An output would replace an input selected for analysis."""


def check_output_paths(outputs: list[str], files: list[Path], label: str) -> None:
    """Refuse an output that names one of *files*, directly or through a link."""
    if not outputs:
        return
    resolved_outputs: dict[Path, Path] = {}
    inode_outputs: dict[tuple[int, int], Path] = {}
    existing_outputs: list[Path] = []
    zero_ino_outputs: list[Path] = []
    for name in outputs:
        output = Path(name)
        resolved_outputs.setdefault(output.resolve(), output)
        with suppress(OSError):
            st = output.stat()
            existing_outputs.append(output)
            if st.st_ino:
                inode_outputs.setdefault((st.st_dev, st.st_ino), output)
            else:
                zero_ino_outputs.append(output)
    for raw_source in files:
        source = Path(raw_source)
        conflict: Path | None = resolved_outputs.get(source.resolve())
        if conflict is None and existing_outputs:
            with suppress(OSError):
                st = source.stat()
                if st.st_ino:
                    conflict = inode_outputs.get((st.st_dev, st.st_ino))
                    if conflict is None and zero_ino_outputs:
                        for candidate in zero_ino_outputs:
                            with suppress(FileNotFoundError):
                                if candidate.samefile(source):
                                    conflict = candidate
                                    break
                else:
                    for candidate in existing_outputs:
                        with suppress(FileNotFoundError):
                            if candidate.samefile(source):
                                conflict = candidate
                                break
        if conflict is not None:
            raise OutputPathConflict(
                f"{label} '{conflict}' refers to input '{source}'. "
                "Choose a separate output path."
            )


def _validate_output_path(ctx: ProcessingContext, files: list[Path]) -> None:
    if not ctx.no_output:
        check_output_paths([ctx.outfile], files, "Detections output")


def _unpack_streaming_result(
    result: int | tuple[int, ...]
) -> tuple[int, int, int]:
    """Safely unpack (total_events, filtered_count, time_filtered_count)."""
    if not isinstance(result, tuple):
        return (result, 0, 0)
    return ((*result, 0, 0))[:3]  # type: ignore[return-value]


def _fan_out(*sinks: Callable[[dict[str, Any]], None] | None) -> Callable[[dict[str, Any]], None] | None:
    """One result sink that hands each result to every sink given."""
    live = [sink for sink in sinks if sink is not None]
    if not live:
        return None
    if len(live) == 1:
        return live[0]

    def deliver(result: dict[str, Any]) -> None:
        for sink in live:
            sink(result)
    return deliver


def _start_package_part(spool: PackageSpool | None, part: int, sources: list[str],
                        connection: sqlite3.Connection | None,
                        failed_files: Collection[str] = (), metrics: Any = None,
                        report: Reporter | None = None) -> tuple[PartWriter | None, str | None]:
    """Spool one working database's events; the writer then records its hits.

    Called after ingestion and before the rules run: the rules add all-NULL
    columns and indexes the package must not carry. ``failed_files`` is the
    core's record of inputs read only in part; a core reused across files
    keeps every earlier file's entries, so only this part's sources count.
    The spooling counts as output, so the performance report's stages still
    add up to the run.
    """
    if spool is None:
        return None, None
    writer = spool.open_part(part, sources, unreadable=[source for source in sources if source in failed_files])
    try:
        if connection is None:
            raise PackageError("the working database is not open")
        with metrics.stage("output") if metrics is not None else nullcontext():
            if report is not None:
                report("package")
            writer.export_events(connection, None if report is None else
                                 lambda done, total: report("package", done, total))
    except (PackageError, OSError, sqlite3.Error) as exc:
        writer.discard()
        return None, f"{', '.join(sources)}: {exc}"
    return writer, None


def _finish_package_part(writer: PartWriter | None) -> tuple[PartRecord | None, str | None]:
    if writer is None:
        return None, None
    try:
        return writer.finish(), None
    except (PackageError, OSError) as exc:
        writer.discard()
        return None, f"{', '.join(writer.record.sources)}: {exc}"


def _collect_package_part(ctx: "ProcessingContext", record: PartRecord | None, error: str | None) -> None:
    if error is not None:
        ctx.package_errors.append(error)
    elif record is not None:
        ctx.package_parts.append(record)


def _package_spool_for(ctx: "ProcessingContext") -> PackageSpool | None:
    """The spool, unless an earlier part already failed and the package is lost."""
    return None if ctx.package_errors else ctx.package_spool


class _SourceRanges:
    """Map contiguous row IDs in a unified database back to each input file."""

    def __init__(self) -> None:
        self.ends: list[int] = []
        self.paths: list[str] = []

    def add(self, path: str, last: int) -> None:
        if not self.ends or last > self.ends[-1]:
            self.ends.append(last)
            self.paths.append(path)

    def locate(self, row_id: int) -> tuple[str, int]:
        index = bisect_left(self.ends, row_id)
        return self.paths[index], row_id - (self.ends[index - 1] if index else 0)


def _start_timeline_part(spool: TimelineSpool | None, core: ZircoliteCore, sources: list[str],
                         ranges: _SourceRanges | None = None) -> "tuple[TimelinePart | AllEventsPart | None, str | None]":
    if spool is None:
        return None, None
    if spool.scope != "all":
        return spool.open_part(), None
    from .timeline_events import AllEventsPart

    try:
        if core.db_connection is None:
            raise TimelineError("the working database is not open")
        return AllEventsPart(spool, core.db_connection, sources, locate=ranges.locate if ranges else None,
                             current_rule=lambda: core.rule_index), None
    except (OSError, sqlite3.Error, TimelineError) as exc:
        return None, f"{', '.join(sources)}: {exc}"


def _finish_timeline_part(part: "TimelinePart | AllEventsPart | None", sources: list[str],
                          metrics: FileMetrics, *,
                          report: Reporter | None = None) -> tuple[TimelinePartRecord | None, str | None]:
    if part is None:
        return None, None
    try:
        with metrics.stage("output"):
            if isinstance(part, TimelinePart):
                return part.finish(), None
            return part.finish(report=report), None
    except TimelineError as exc:
        return None, f"{', '.join(sources)}: {exc}"


def _collect_timeline_part(ctx: "ProcessingContext", record: TimelinePartRecord | None, error: str | None) -> None:
    if error is not None:
        ctx.timeline_errors.append(error)
    elif record is not None:
        ctx.timeline_parts.append(record)


def _timeline_spool_for(ctx: "ProcessingContext") -> TimelineSpool | None:
    """The spool, unless an earlier part already failed and the timeline is lost."""
    return None if ctx.timeline_errors else ctx.timeline_spool


def _finish_export_part(part: ExportPart | None, sources: list[str]) -> tuple[ExportPartRecord | None, str | None]:
    if part is None:
        return None, None
    try:
        return part.finish(), None
    except ExportError as exc:
        return None, f"{', '.join(sources)}: {exc}"


def _collect_export_part(ctx: "ProcessingContext", record: ExportPartRecord | None, error: str | None) -> None:
    if error is not None:
        ctx.export_errors.append(error)
    elif record is not None:
        ctx.export_parts.append(record)


def _export_spool_for(ctx: "ProcessingContext") -> ExportSpool | None:
    """The spool, unless an earlier part already failed and the exports are lost."""
    return None if ctx.export_errors else ctx.export_spool


def _execute_with_parts(ctx: "ProcessingContext", core: ZircoliteCore, sources: list[str],
                        sinks: tuple[Callable[[dict[str, Any]], None] | None, ...],
                        *, ranges: _SourceRanges | None = None,
                        report: Reporter | None = None, **options: Any) -> None:
    """``core.execute_ruleset`` with the run's timeline and row-export parts, if any, as more sinks."""
    timeline_spool = _timeline_spool_for(ctx)
    timeline_part, error = _start_timeline_part(timeline_spool, core, sources, ranges)
    _collect_timeline_part(ctx, None, error)
    export_spool = _export_spool_for(ctx)
    export_part = export_spool.open_part(presorted=True) if export_spool is not None else None
    try:
        core.execute_ruleset(result_sink=_fan_out(*sinks, timeline_part.sink if timeline_part else None,
                                                  export_part.sink if export_part else None), **options)
    except BaseException:
        for part in (timeline_part, export_part):
            if part is not None:
                part.discard()
        raise
    if core.output_failed:
        ctx.detections_failed = True
    _collect_timeline_part(ctx, *_finish_timeline_part(timeline_part, sources, core.metrics, report=report))
    _collect_export_part(ctx, *_finish_export_part(export_part, sources))


class _ThreadSafeWriter:
    """Wraps a binary file handle with a lock for concurrent writes.

    Each ``write`` call is atomic so that JSONL lines from parallel
    workers don't interleave.
    """

    __slots__ = ('_fh', '_lock')

    def __init__(self, fh: Any) -> None:
        self._fh = fh
        self._lock = threading.Lock()

    def write(self, data: bytes) -> None:
        with self._lock:
            self._fh.write(data)


@contextmanager
def _keepflat_context(ctx: 'ProcessingContext', *, thread_safe: bool = False):
    """Open a single keepflat JSONL file if requested, else yield ``None``.

    The caller never needs to manage the file lifecycle — this context
    manager handles creation, logging, and closing.

    Args:
        ctx: Processing context (checks ``ctx.keepflat``).
        thread_safe: If True, yield a ``_ThreadSafeWriter`` wrapper
                     instead of the raw file handle (for parallel mode).
    """
    if not ctx.keepflat:
        yield None
        return
    filename = ctx.keepflat_output or f"flattened_events_{random_suffix(4)}.json"
    ctx.logger.info(f"[+] Saving flattened events to: {make_file_link(filename)}")
    # This *is* the context manager; the finally below closes the handle.
    fh = open(filename, 'wb', buffering=1048576)  # noqa: SIM115
    try:
        yield _ThreadSafeWriter(fh) if thread_safe else fh
    finally:
        fh.close()
    ctx.written_reports.append(("Flattened events", filename))


# ============================================================================
# UNIFIED STREAMING
# ============================================================================

_CSV_PROGRESS_ROWS = 4096
_STREAM_BUFFER_BYTES = 1 << 20


def _csv_metadata(result):
    return sanitize_row_for_csv({
        "rule_title": result.get("title", ""),
        "rule_description": result.get("description") or "",
        "rule_level": result.get("rule_level", ""),
        "rule_count": result.get("count", 0),
    })


class _CsvResultSpool:
    def __init__(self, ctx):
        self.ctx = ctx
        self.rows = RowSpool()
        self.columns = set()
        self._adopted: list[tuple[str, int]] = []

    def add(self, result):
        metadata = _csv_metadata(result)
        for row in result.get("matches", ()):
            self.columns.update(row)
            self.rows.append({**metadata, **sanitize_row_for_csv(row)})

    def adopt_file(self, path: str, rows: int) -> None:
        """Take ownership of a worker's JSONL spool file without copying it."""
        self._adopted.append((path, rows))

    def finish(self):
        with self.ctx.parent_metrics.stage("output"):
            self._finish()
            self.ctx.detections_written = True

    def _finish(self):
        try:
            columns = sorted(self.columns - {"row_id", "rule_title", "rule_description", "rule_level", "rule_count"})
            total = len(self.rows) + sum(rows for _, rows in self._adopted)
            done = 0
            with (
                open(self.ctx.outfile, "w", encoding="utf-8", newline="", buffering=_STREAM_BUFFER_BYTES) as fh,
                Steps() as steps,
            ):
                writer = csv.DictWriter(fh, delimiter=self.ctx.delimiter, extrasaction="ignore",
                    fieldnames=["rule_title", "rule_description", "rule_level", "rule_count", *columns])
                write_csv_header(writer)
                for row in self.rows:
                    writer.writerow(row)
                    done += 1
                    if not done % _CSV_PROGRESS_ROWS:
                        steps("Writing the detections", done, total)
                for path, _ in self._adopted:
                    with open(path, "rb", buffering=_STREAM_BUFFER_BYTES) as source:
                        for line in source:
                            writer.writerow(loads(line))
                            done += 1
                            if not done % _CSV_PROGRESS_ROWS:
                                steps("Writing the detections", done, total)
        finally:
            self.close()

    def close(self):
        self.rows.close()
        for path, _ in self._adopted:
            with suppress(OSError):
                Path(path).unlink(missing_ok=True)
        self._adopted.clear()


def _summary_sink(results, csv_spool=None):
    def add(result):
        results.append(result_summary(result))
        if csv_spool is not None:
            csv_spool.add(result)
    return add


def process_unified_streaming(
    ctx: ProcessingContext,
    file_list: list[Path],
    input_type: str,
    extractor: EvtxExtractor | None,
    args: argparse.Namespace,
) -> tuple[Any, ...]:
    """Process all files into a single database using streaming mode."""
    _validate_output_path(ctx, file_list)
    ctx.logger.info(
        f"[+] Loading all [yellow]{len(file_list)}[/] file(s) into a single unified database"
    )

    disable_nested = len(file_list) > 1 or is_quiet()
    zircolite_core = create_zircolite_core(ctx, disable_progress=disable_nested)
    ctx.performance_files.append(zircolite_core.metrics.data)

    ranges = None
    if len(file_list) > 1 and ctx.timeline_spool is not None and ctx.timeline_spool.scope == "all":
        ranges = _SourceRanges()
    with Steps(source=file_list[0].name if len(file_list) == 1 else None) as steps:
        zircolite_core.progress = steps
        with _keepflat_context(ctx) as kf:
            result = zircolite_core.run_streaming(
                file_list,
                input_type=input_type,
                args_config=args,
                extractor=extractor,
                disable_progress=disable_nested,
                event_filter=ctx.event_filter,
                return_filtered_count=True,
                keepflat_file=kf,
                source_end=ranges.add if ranges else None,
                _raw_config=ctx.raw_config,
            )
        total_events, filtered_count, time_filtered_count = _unpack_streaming_result(result)
        ctx.total_filtered_events += filtered_count
        ctx.total_time_filtered_events += time_filtered_count
        ctx.total_events += total_events
        ctx.memory_tracker.sample()

        if is_shutdown_requested():
            zircolite_core.metrics.data["status"] = "interrupted"
            return zircolite_core, []

        if ctx.dbfile:
            zircolite_core.save_db_to_disk(ctx.dbfile)
            ctx.written_reports.append(("Database", ctx.dbfile))
            ctx.logger.info(f"[+] Saved unified database to: {make_file_link(ctx.dbfile)}")
            ctx.memory_tracker.sample()

        package_part, error = _start_package_part(
            _package_spool_for(ctx), 0, [str(f) for f in file_list], zircolite_core.db_connection,
            zircolite_core.failed_files, metrics=zircolite_core.metrics, report=steps)
        _collect_package_part(ctx, None, error)

        zircolite_core.load_ruleset_from_var(ctx.rulesets)

        if ctx.limit > 0:
            ctx.logger.info(
                f"[+] Limited mode: detections with more than [yellow]{ctx.limit}[/] events (alerts for correlations) will be discarded"
            )

        ctx.logger.info(
            f"[+] Executing ruleset against unified database "
            f"([magenta]{total_events:,}[/] events) - "
            f"[yellow]{len(zircolite_core.ruleset)}[/] rules"
        )
        summaries: list[dict[str, Any]] = []
        _execute_with_parts(
            ctx, zircolite_core, [str(f) for f in file_list],
            (_summary_sink(summaries) if not ctx.retain_results else None,
             package_part.sink if package_part else None),
            ranges=ranges,
            report=steps,
            out_file=ctx.outfile,
            write_mode="w",
            keep_results=ctx.retain_results,
            stream_results=not ctx.retain_results,
            last_ruleset=True,
            disable_progress=is_quiet(),
        )
        ctx.detections_written = not ctx.no_output
        _collect_package_part(ctx, *_finish_package_part(package_part))
        ctx.memory_tracker.sample()

    results = list(zircolite_core.full_results) if ctx.retain_results else summaries
    return zircolite_core, results


# ============================================================================
# PER-FILE STREAMING
# ============================================================================

def perfile_db_paths(dbfile: str, file_list: list[Path]) -> list[Path]:
    """The database path each input gets in per-file mode.

    Per-file mode never writes the literal ``--dbfile`` path -- it derives one
    name per input -- so that is what an "already exists" check has to test.
    Two inputs can share a basename (``one/events.json`` and
    ``two/events.json``), and those are disambiguated by position so the names
    stay the same from run to run: a re-run has to collide predictably rather
    than quietly choose a different name. Names are compared case-insensitively:
    on macOS and Windows ``Log.json`` and ``log.json`` are the same file.
    """
    base = Path(dbfile)
    parent = base.parent
    paths: list[Path] = []
    claimed: set[str] = set()
    for index, log_file in enumerate(file_list):
        candidate = parent / f"{base.stem}_{Path(log_file).name}{base.suffix}"
        suffix = index + 1
        while candidate.name.casefold() in claimed:
            candidate = (
                parent / f"{base.stem}_{suffix}_{Path(log_file).name}{base.suffix}"
            )
            suffix += 1
        claimed.add(candidate.name.casefold())
        paths.append(candidate)
    return paths


def process_perfile_streaming(
    ctx: ProcessingContext,
    file_list: list[Path],
    input_type: str,
    extractor: EvtxExtractor | None,
    args: argparse.Namespace,
) -> tuple[Any, ...]:
    """Process each file separately using streaming mode."""
    _validate_output_path(ctx, file_list)
    ctx.logger.info(
        f"[+] Streaming [cyan]{len(file_list):,}[/] input {'file' if len(file_list) == 1 else 'files'}"
    )

    disable_nested = len(file_list) > 1 or is_quiet()
    all_results = []
    first_file = True
    file_stats = []

    # Resolve every database path before anything is processed, and refuse the
    # run if one is already there. Discovering it half-way through left some
    # databases written and the rest not, and used to surface as an uncaught
    # FileExistsError with a traceback.
    db_paths: list[Path] = []
    if ctx.dbfile:
        db_paths = perfile_db_paths(ctx.dbfile, file_list)
        existing = [str(p) for p in db_paths if p.exists()]
        if existing:
            quit_on_error(
                "[red]    [-] These database files already exist: "
                f"{', '.join(existing[:5])}"
                f"{' ...' if len(existing) > 5 else ''}. Remove them or choose "
                "another path with [cyan]--dbfile[/][/]",
                ctx.logger,
            )
        parent = Path(ctx.dbfile).parent
        if parent != Path("."):
            parent.mkdir(parents=True, exist_ok=True)
    profiling_core = create_zircolite_core(ctx, disable_progress=disable_nested) if ctx.profile_rules else None

    # Retain metadata for the ATT&CK Coverage panel. Matches are retained only
    # when a downstream consumer (templates/packaging/library API) needs them.

    # A CSV header is written before the rows it describes, but the field set is
    # only complete once every file has been read: one input can carry columns an
    # earlier one never produced. Streaming the header from the first detection
    # dropped those columns from every later row without saying so. CSV writes
    # once at the end from the union, spooling rows when retention is disabled.
    defer_csv = ctx.csv_mode and not ctx.no_output

    zircolite_core = create_zircolite_core(
        ctx,
        db_location=":memory:",
        disable_progress=disable_nested,
        no_output=True if defer_csv else None,
    )
    raw_config = ctx.raw_config if ctx.raw_config is not None else load_field_mappings(ctx.config)
    csv_spool = _CsvResultSpool(ctx) if defer_csv and not ctx.retain_results else None
    zircolite_core.progress = steps = Steps()
    try:
        with _keepflat_context(ctx) as kf:
            for file_idx, log_file in enumerate(file_list):
                if is_shutdown_requested():
                    break
                file_name = Path(log_file).name
                steps.source = file_name
                file_link = make_file_link(str(log_file), file_name)
                if len(file_list) > 1:
                    ctx.logger.info(
                        f"[+] Processing file [cyan]{file_idx + 1}[/]/[cyan]{len(file_list)}[/]: {file_link}"
                    )
                else:
                    ctx.logger.info(f"[+] Processing file: {file_link}")

                if file_idx > 0:
                    # Rebuild rather than empty: emptying keeps the column
                    # declarations, so one file's types and collations decided
                    # what every later file could match.
                    zircolite_core.reset_logs_table()

                zircolite_core.metrics = FileMetrics()
                ctx.performance_files.append(zircolite_core.metrics.data)
                result = zircolite_core.run_streaming(
                    [log_file],
                    input_type=input_type,
                    args_config=args,
                    extractor=extractor,
                    disable_progress=disable_nested,
                    event_filter=ctx.event_filter,
                    return_filtered_count=True,
                    keepflat_file=kf,
                    _raw_config=raw_config,
                )
                event_count, filtered_count, time_filtered_count = _unpack_streaming_result(result)
                ctx.total_filtered_events += filtered_count
                ctx.total_time_filtered_events += time_filtered_count
                ctx.total_events += event_count
                ctx.memory_tracker.sample()

                if is_shutdown_requested():
                    zircolite_core.metrics.data["status"] = "interrupted"
                    break

                if ctx.dbfile:
                    file_db_name = str(db_paths[file_idx])
                    zircolite_core.save_db_to_disk(file_db_name)
                    ctx.written_reports.append(("Database", file_db_name))
                    ctx.logger.info(
                        f"[+] Saved database for {file_link} to: {make_file_link(file_db_name)}"
                    )
                    ctx.memory_tracker.sample()

                package_part, error = _start_package_part(
                    _package_spool_for(ctx), file_idx, [str(log_file)], zircolite_core.db_connection,
                    zircolite_core.failed_files, metrics=zircolite_core.metrics, report=steps)
                _collect_package_part(ctx, None, error)

                zircolite_core.load_ruleset_from_var(ctx.rulesets)
                zircolite_core.full_results = []

                if ctx.limit > 0 and first_file:
                    ctx.logger.info(
                        f"[+] Limited mode: detections with more than [yellow]{ctx.limit}[/] events (alerts for correlations) will be discarded"
                    )

                write_mode = "w" if first_file else "a"

                rule_count = len(zircolite_core.ruleset)
                ctx.logger.info(
                    f"[+] Running [cyan]{rule_count:,}[/] {'rule' if rule_count == 1 else 'rules'} on {file_link}"
                )
                file_results: list[dict[str, Any]] = []
                _execute_with_parts(
                    ctx, zircolite_core, [str(log_file)],
                    (_summary_sink(file_results, csv_spool) if not ctx.retain_results else None,
                     package_part.sink if package_part else None),
                    out_file=ctx.outfile,
                    write_mode=write_mode,
                    keep_results=ctx.retain_results,
                    stream_results=not ctx.retain_results,
                    last_ruleset=False,
                    source_label=file_name,
                    report=steps,
                    disable_progress=is_quiet(),
                )
                _collect_package_part(ctx, *_finish_package_part(package_part))
                ctx.memory_tracker.sample()

                if ctx.retain_results:
                    file_results = zircolite_core.full_results
                file_detection_count = len(file_results)
                file_stats.append(
                    {
                        "name": file_name,
                        "path": str(log_file),
                        "events": event_count,
                        "detections": file_detection_count,
                        "filtered": filtered_count,
                    }
                )

                all_results.extend(file_results)

                if profiling_core is not None:
                    profiling_core.merge_profiling_data(zircolite_core)
                first_file = False
    finally:
        steps.clear()
        try:
            # Written here rather than per file so an interrupted run still gets the
            # detections it did find, with a header covering all of them.
            if csv_spool is not None:
                csv_spool.finish()
            elif defer_csv:
                _write_csv_results(ctx, all_results)
            # Close the JSON array even when the loop was interrupted (Ctrl+C):
            # every execute_ruleset call above used last_ruleset=False
            if file_stats and not ctx.csv_mode and not zircolite_core.no_output:
                try:
                    with open(ctx.outfile, 'a', encoding='utf-8', newline='') as fh:
                        fh.write(']')
                except OSError as exc:
                    ctx.detections_failed = True
                    ctx.logger.error(f"Could not finalize JSON output: {literal(exc)}")
                else:
                    ctx.detections_written = True
        finally:
            with ctx.parent_metrics.stage("finalization"):
                zircolite_core.close()
                if profiling_core is not None:
                    profiling_core.close()

    if len(file_list) > 1 and file_stats and not is_quiet():
        console.print()
        tree = build_file_tree(f"Processed {len(file_stats)} files", file_stats, full=ctx.full_file_list)
        console.print(tree)
        console.print()

    return profiling_core, all_results


# ============================================================================
# DATABASE INPUT
# ============================================================================

_DB_EXTENSIONS = ("db", "sqlite", "sqlite3")


def expand_db_path(
    path: Path, args: argparse.Namespace, logger: logging.Logger
) -> list[Path]:
    """Resolve a -D argument to a list of database files.

    A database is normally named explicitly, but pointing -D at a directory
    used to fail with "Database file does not exist: <dir>" while the
    auto-detected route handled the same input.
    """
    if not path.is_dir():
        return [path]

    # --file-pattern wins over the extension, the same precedence discover_files
    # applies. Without it here, the flag worked on the auto-detected SQLite
    # route (which discovers first) and was silently dropped on the -D one.
    if getattr(args, "file_pattern", None):
        patterns = [args.file_pattern]
    elif getattr(args, "fileext", None):
        patterns = [f"*.{args.fileext.lstrip('.')}"]
    else:
        patterns = [f"*.{ext}" for ext in _DB_EXTENSIONS]
    walk = path.glob if getattr(args, "no_recursion", False) else path.rglob
    found = sorted({p for pattern in patterns for p in walk(pattern) if p.is_file()})
    # Same filename filters the auto-detected route applies, so -s/-a behave the
    # same whether the databases were named with -D or discovered
    found = [
        Path(p)
        for p in avoid_files(
            select_files(found, getattr(args, "select", None)),
            getattr(args, "avoid", None),
        )
    ]
    if not found:
        # Fatal, like a single missing database: a run that analysed nothing
        # must not exit 0 while the summary advertises an output file
        quit_on_error(
            f"[red]    [-] No database file found in {path} "
            f"(looked for {', '.join(patterns)}); use [cyan]--fileext[/] to "
            "name a different extension[/]",
            logger,
        )
    return found


def process_db_input(
    ctx: ProcessingContext,
    args: argparse.Namespace,
    file_list: list[Path] | None = None,
) -> tuple[Any, ...]:
    """Process from existing database file(s).

    When *file_list* is provided (directory of DB files), each file is
    loaded, rules are executed, and results are aggregated — similar to
    per-file streaming mode.  When *file_list* is ``None`` (the ``-D`` path),
    ``args.evtx`` is used, and a directory there is expanded the same way the
    auto-detected path expands it.
    """
    if file_list:
        db_files = [Path(f) for f in file_list]
    else:
        db_files = expand_db_path(Path(args.evtx), args, ctx.logger)
    _validate_output_path(ctx, db_files)
    all_results: list = []
    first_file = True
    processed_any = False
    file_stats: list = []
    defer_csv = ctx.csv_mode and not ctx.no_output
    csv_spool = _CsvResultSpool(ctx) if defer_csv and not ctx.retain_results else None
    zircolite_core = create_zircolite_core(ctx, disable_progress=is_quiet(), no_output=True if defer_csv else None)
    zircolite_core.progress = steps = Steps()

    try:
        for file_idx, db_path in enumerate(db_files):
            if is_shutdown_requested():
                break
            file_name = db_path.name
            steps.source = file_name
            file_link = make_file_link(str(db_path), file_name)
            if len(db_files) > 1:
                ctx.logger.info(
                    f"[+] Loading database [cyan]{file_idx + 1}[/]/"
                    f"[cyan]{len(db_files)}[/]: {file_link}"
                )
            else:
                ctx.logger.info(f"[+] Creating model from disk: {file_link}")

            try:
                zircolite_core.metrics = FileMetrics()
                zircolite_core.metrics.data["sources"] = [str(db_path)]
                ctx.performance_files.append(zircolite_core.metrics.data)
                zircolite_core.load_db_in_memory(str(db_path))
            except (RuntimeError, sqlite3.Error) as e:
                zircolite_core.metrics.data["status"] = "failed"
                if file_list is None:
                    quit_on_error(f"[red]    [-] {literal(e)}[/]", ctx.logger)
                ctx.logger.warning(
                    f"[yellow]    [!] Could not load database '{literal(file_name)}': {literal(e)}. Skipping.[/]"
                )
                continue
            ctx.memory_tracker.sample()

            # Warn and skip if the DB cannot be used (no connection, no 'logs' table)
            if zircolite_core.db_connection is None:
                zircolite_core.metrics.data["status"] = "failed"
                ctx.logger.warning(
                    f"[yellow]    [!] Could not open database '{literal(file_name)}'. Skipping.[/]"
                )
                continue
            try:
                _cur = zircolite_core.db_connection.cursor()
                _cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='logs'")
                _has_logs_table = _cur.fetchone() is not None
                _cur.close()
            except Exception as e:
                zircolite_core.metrics.data["status"] = "failed"
                ctx.logger.warning(
                    f"[yellow]    [!] Cannot inspect database '{literal(file_name)}': {literal(e)}. Skipping.[/]"
                )
                continue
            if not _has_logs_table:
                zircolite_core.metrics.data["status"] = "failed"
                ctx.logger.warning(
                    f"[yellow]    [!] Database '{literal(file_name)}' has no 'logs' table. "
                    f"The file may be damaged (e.g. missing WAL journal). Skipping.[/]"
                )
                continue

            # The summary reports events too when analysing saved databases
            event_count = 0
            try:
                _cur = zircolite_core.db_connection.cursor()
                _cur.execute("SELECT COUNT(*) FROM logs")
                event_count = _cur.fetchone()[0]
                ctx.total_events += event_count
                zircolite_core.metrics.data["events"] = event_count
                _cur.close()
            except sqlite3.Error as e:
                ctx.logger.debug(f"Could not count events in '{file_name}': {e}")

            package_part, error = _start_package_part(
                _package_spool_for(ctx), file_idx, [str(db_path)], zircolite_core.db_connection,
                zircolite_core.failed_files, metrics=zircolite_core.metrics, report=steps)
            _collect_package_part(ctx, None, error)

            zircolite_core.load_ruleset_from_var(ctx.rulesets)
            zircolite_core.full_results = []

            if ctx.limit > 0 and first_file:
                ctx.logger.info(
                    f"[+] Limited mode: detections with more than "
                    f"[yellow]{ctx.limit}[/] events (alerts for correlations) will be discarded"
                )

            write_mode = "w" if first_file else "a"

            ctx.logger.info(
                f"[+] Executing ruleset - [yellow]{len(zircolite_core.ruleset)}[/] rules"
            )
            file_results: list[dict[str, Any]] = []
            _execute_with_parts(
                ctx, zircolite_core, [str(db_path)],
                (_summary_sink(file_results, csv_spool) if not ctx.retain_results else None,
                 package_part.sink if package_part else None),
                out_file=ctx.outfile,
                write_mode=write_mode,
                keep_results=ctx.retain_results,
                stream_results=not ctx.retain_results,
                last_ruleset=False,
                source_label=file_name if len(db_files) > 1 else None,
                report=steps,
                disable_progress=is_quiet(),
            )
            _collect_package_part(ctx, *_finish_package_part(package_part))
            ctx.memory_tracker.sample()

            if ctx.retain_results:
                file_results = zircolite_core.full_results
            file_detection_count = len(file_results)
            file_stats.append({
                "name": file_name,
                "path": str(db_path),
                "events": event_count,
                "detections": file_detection_count,
                "filtered": 0,
            })

            all_results.extend(file_results)

            first_file = False
            processed_any = True
    finally:
        steps.clear()
        if csv_spool is not None:
            csv_spool.finish()
        elif defer_csv:
            _write_csv_results(ctx, all_results)
        # The closing ']' is written here (not via last_ruleset) so skipped DB
        # files or a failure on a later file cannot leave the JSON output
        # unterminated.
        if processed_any and not ctx.csv_mode and not zircolite_core.no_output:
            try:
                with open(ctx.outfile, 'a', encoding='utf-8', newline='') as fh:
                    fh.write(']')
            except OSError as exc:
                # Never let this replace the exception that unwound the loop
                ctx.detections_failed = True
                ctx.logger.error(f"[red]    [-] Could not finalize output: {literal(exc)}[/]")
            else:
                ctx.detections_written = True

    if not processed_any and not is_shutdown_requested():
        # Every database was unreadable or skipped: nothing was analysed, so the
        # run must not exit 0 while the summary advertises an output file
        quit_on_error(
            "[red]    [-] No database could be analysed[/]", ctx.logger
        )

    if len(db_files) > 1 and file_stats and not is_quiet():
        console.print()
        db_noun = "database file" if len(file_stats) == 1 else "database files"
        tree = build_file_tree(f"Processed {len(file_stats)} {db_noun}", file_stats,
                               full=ctx.full_file_list)
        console.print(tree)
        console.print()

    return zircolite_core, all_results


# ============================================================================
# PARALLEL PROCESSING – worker function (extracted from closure)
# ============================================================================

def _input_slice_metrics(source: EvtxSlice) -> dict[str, Any]:
    return {"source": source.path, "index": source.index, "count": source.count}


def process_single_file_worker(
    log_file: Path | EvtxSlice,
    ctx: ProcessingContext,
    input_type: str,
    extractor: EvtxExtractor | None,
    args: argparse.Namespace,
    *,
    counter_lock: threading.Lock,
    worker_counter: list[int],
    total_filtered_count: list[int],
    thread_local: Any,
    raw_config: dict | None = None,
    keepflat_file: Any | None = None,
    spool_dir: str | None = None,
    progress_board: WorkerBoard | None = None,
    progress_files: dict[str, int] | None = None,
    progress_slot: int | None = None,
    created_cores: list[ZircoliteCore] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Process a single file inside a thread or process worker.

    Returns ``(event_count, file_data_dict)``.  This is a top-level function
    (not a closure) to improve readability and testability. With a
    ``progress_board``, the worker reports each step of the file in its slot:
    ``progress_slot`` for a process worker, its thread's number otherwise.
    """
    sliced = isinstance(log_file, EvtxSlice)
    file_name = log_file.name if sliced else Path(log_file).name
    metrics = FileMetrics()
    metrics.data["sources"] = [str(log_file)]
    if isinstance(log_file, EvtxSlice):
        metrics.data["input_slice"] = _input_slice_metrics(log_file)
    package_part: PartWriter | None = None
    timeline_part: TimelinePart | AllEventsPart | None = None
    export_part: ExportPart | None = None
    slot: BoardSlot | None = None
    core: ZircoliteCore | None = None
    try:
        # Get or create thread-local ZircoliteCore
        if not hasattr(thread_local, "core"):
            with counter_lock:
                worker_id = worker_counter[0]
                worker_counter[0] += 1
            thread_local.worker_id = worker_id
            new_core = create_worker_core(ctx, worker_id)
            if created_cores is not None:
                with counter_lock:
                    created_cores.append(new_core)
            thread_local.core = new_core
        else:
            # Workers reset in finally; guard in case a caller hands in a populated DB.
            existing_core = thread_local.core
            if (
                existing_core.db_connection is not None
                and existing_core.db_connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' LIMIT 1"
                ).fetchone()
                is not None
            ):
                existing_core.reset_logs_table()

        core = thread_local.core
        core.metrics = metrics
        warnings = _worker_warnings(core)
        if warnings is not None:
            warnings.messages.clear()
        # A worker's core counts for every database it has read.
        timeouts_before = dict(core.regex_timeouts)
        if progress_board is not None and progress_files is not None:
            worker = progress_slot if progress_slot is not None else thread_local.worker_id
            slot = progress_board.slot(worker, progress_files.get(str(log_file), -1))
        core.progress = slot

        _streaming_result = core.run_streaming(
            [log_file],
            input_type=input_type,
            args_config=args,
            extractor=extractor,
            disable_progress=True,
            event_filter=ctx.event_filter,
            return_filtered_count=True,
            keepflat_file=keepflat_file,
            _raw_config=raw_config,
        )
        event_count, filtered_count, time_filtered_count = _unpack_streaming_result(_streaming_result)

        with counter_lock:
            total_filtered_count[0] += filtered_count
            total_filtered_count[1] += time_filtered_count

        if is_shutdown_requested():
            metrics.data["status"] = "interrupted"
            return (event_count, {
                "performance": metrics.data,
                "name": file_name,
                "path": str(log_file),
                "results": [],
                "events": event_count,
                "filtered": filtered_count,
                "time_filtered": time_filtered_count,
            })

        package_error = None
        if ctx.package_spool is not None:
            part = ctx.package_spool.part_of.get(str(log_file))
            if part is None:
                package_error = f"{log_file}: no package part was assigned to this file"
            else:
                package_part, package_error = _start_package_part(
                    ctx.package_spool, part, [str(log_file)], core.db_connection, core.failed_files,
                    metrics=core.metrics, report=slot)

        # The worker's logger is silent, so a file Zircolite could only read in
        # part is indistinguishable from a clean one unless it is reported here
        degraded = str(log_file) in core.failed_files
        core.failed_files.discard(str(log_file))

        # An empty but readable input still runs the rules, as it does outside
        # parallel mode: an aggregate such as COUNT(*) = 0 can match nothing.
        if event_count == 0 and degraded:
            metrics.data["status"] = "partial"
            metrics.data["prefilter"].append({"requested": ctx.rule_prefilter, "reason": "no events"})
            package_record, finish_error = _finish_package_part(package_part)
            return (0, {
                "performance": metrics.data,
                "name": file_name,
                "path": str(log_file),
                "results": [],
                "events": 0,
                "filtered": filtered_count,
                "time_filtered": time_filtered_count,
                "error": "no event could be read (see the log for details)",
                "package_part": package_record,
                "package_error": package_error or finish_error,
            })

        core.load_ruleset_from_var(ctx.rulesets)
        core.full_results = []

        # One write to the board per rule would be much of what a small database costs.
        progress_callback = None if slot is None else (
            lambda done, total: slot("rules", done, total) if not done % 32 or done == total else None)
        spool_output = spool_dir is not None
        compact_results = spool_output and not ctx.retain_results
        file_results: list[Any] = []
        result_path = None
        csv_columns = set()
        csv_rows = 0
        csv_spooled = spool_output and ctx.csv_mode and not ctx.retain_results
        if spool_output and (not ctx.no_output or ctx.retain_results):
            fd, result_path = tempfile.mkstemp(dir=spool_dir, suffix=".jsonl" if csv_spooled else ".json")
            output = os.fdopen(fd, "wb", buffering=_STREAM_BUFFER_BYTES)
        else:
            output = None
        first = True
        # Per result of a slice: (rule position, summary or compact info, matches offset, length)
        # in the spool, which is how the main process merges a file's slices.
        result_index: list[tuple[int, Any, int, int]] = []

        def receive(result):
            nonlocal first, csv_rows
            if compact_results:
                info: Any = (
                    result["count"]
                    if result.get("result_type") != "correlation"
                    else {
                        "count": result["count"],
                        "result_type": "correlation",
                        "alert_count": result.get("alert_count", result["count"]),
                        "event_count": result.get("event_count", 0),
                        "diagnostics": result.get("diagnostics", {}),
                    }
                )
                if not sliced:
                    file_results.append((core.rule_index, info))
            else:
                summary = result_summary(result)
                info = summary
                file_results.append(summary)
            if output is None:
                if sliced:
                    result_index.append((core.rule_index, info, 0, 0))
                return
            if csv_spooled:
                metadata = _csv_metadata(result)
                for row in result["matches"]:
                    csv_columns.update(row)
                    output.write(dumps({**metadata, **sanitize_row_for_csv(row)}) + b"\n")
                    csv_rows += 1
            else:
                if not first:
                    output.write(b",\n")
                start = output.tell()
                head, body = write_result_json(output.write, result)
                if sliced:
                    result_index.append((core.rule_index, info, start + head, body))
                first = False

        timeline_spool = _timeline_spool_for(ctx)
        timeline_part, timeline_error = _start_timeline_part(timeline_spool, core, [os.fspath(log_file)])
        export_spool = _export_spool_for(ctx)
        export_part = export_spool.open_part(presorted=True) if export_spool is not None else None
        try:
            if output is not None and not csv_spooled:
                output.write(b"[")
            core.execute_ruleset(
                ctx.outfile, write_mode="w", keep_results=not spool_output,
                stream_results=spool_output,
                result_sink=_fan_out(receive if spool_output else None,
                                     package_part.sink if package_part else None,
                                     timeline_part.sink if timeline_part else None,
                                     export_part.sink if export_part else None),
                last_ruleset=True, show_table=False, progress_callback=progress_callback,
            )
        finally:
            if output is not None:
                if not csv_spooled:
                    output.write(b"]")
                output.close()
        if not spool_output:
            file_results = list(core.full_results)
        package_record, finish_error = _finish_package_part(package_part)
        # The timeline counts duplicates per source file, so a slice reports its file.
        timeline_record, timeline_finish_error = _finish_timeline_part(
            timeline_part, [os.fspath(log_file)], metrics, report=slot)
        timeline_part = None
        export_record, export_finish_error = _finish_export_part(export_part, [os.fspath(log_file)])
        export_part = None
        summary = {
            "name": file_name,
            "path": str(log_file),
            "results": file_results,
            "events": event_count,
            "filtered": filtered_count,
            "time_filtered": time_filtered_count,
            "result_path": result_path,
            "csv_spooled": csv_spooled,
            "csv_columns": sorted(csv_columns),
            "csv_rows": csv_rows,
            # Workers log to a silent logger, so the warning the core emits at
            # the end of its run is discarded; carry it out for aggregation.
            "rules_in_error": dict(core.rules_in_error),
            "rounded_integer_fields": sorted(core.rounded_integer_fields),
            "regex_timeouts": {title: count - timeouts_before.get(title, 0)
                               for title, count in core.regex_timeouts.items()
                               if count > timeouts_before.get(title, 0)},
            "warnings": list(warnings.messages) if warnings is not None else [],
            "performance": core.metrics.data,
            "package_part": package_record,
            "package_error": package_error or finish_error,
            "timeline_part": timeline_record,
            "timeline_error": timeline_error or timeline_finish_error,
            "export_part": export_record,
            "export_error": export_finish_error,
        }
        if isinstance(log_file, EvtxSlice):
            summary["slice"] = (log_file.path, log_file.index, log_file.count)
            summary["result_index"] = result_index
        if degraded:
            metrics.data["status"] = "partial"
            summary["error"] = (
                f"only part of the file could be read; {event_count:,} event(s) kept"
            )
        return (event_count, summary)

    except Exception as e:
        metrics.data["status"] = "failed"
        if package_part is not None:
            package_part.discard()
        if timeline_part is not None:
            timeline_part.discard()
        if export_part is not None:
            export_part.discard()
        return (
            0,
            {
                "name": file_name,
                "path": str(log_file),
                "results": [],
                "events": 0,
                "filtered": 0,
                "error": str(e),
                "performance": metrics.data,
            },
        )
    finally:
        if core is not None:
            # Release worker DB pages once parts have finished reading or been discarded.
            try:
                core.reset_logs_table()
            except Exception as reset_exc:
                core.logger.debug(f"Could not reset worker database: {reset_exc}")
        if slot is not None:
            slot.release()


# ============================================================================
# PARALLEL STREAMING
# ============================================================================

_PROCESS_STATE = None


_WORKER_PAYLOAD = "worker-payload.pickle"
_ANALYSIS_SNAPSHOT = "analysis-snapshot.pickle"
_SNAPSHOT_ERRORS: tuple[type[Exception], ...] = (OSError, KeyError, ValueError, *JSONEncodeError)


def _rule_metadata(rulesets: list[Any]) -> dict[int, dict[str, Any]]:
    """Immutable per-rule metadata in the parent, matching ``load_ruleset_from_var`` indices."""
    return {
        index: {
            "title": rule.get("title", "Unnamed Rule"),
            "id": rule.get("id", ""),
            "description": rule.get("description", ""),
            "sigmafile": rule.get("filename", ""),
            "sigma": rule.get("rule"),
            "rule_level": rule.get("level", "unknown"),
            "tags": list(rule.get("tags", [])),
        }
        for index, rule in enumerate(runnable_rules(rulesets))
    }


def _hydrate_summary(
    rule_meta: dict[int, dict[str, Any]],
    position: int,
    info: Any,
) -> dict[str, Any]:
    if isinstance(info, dict):
        if "title" in info:
            return info
        return {**rule_meta.get(position, {}), **info}
    return {**rule_meta.get(position, {}), "count": info}


def _write_analysis_snapshot(spool_dir: str, rulesets: list[Any] | None, logger: logging.Logger) -> None:
    """Share parent SQL analysis with process workers when no disk cache file exists."""
    if not rulesets:
        return
    try:
        from . import analysis_cache, prefilter, sqlscan
        from .prefilter import rule_queries

        queries = rule_queries(rulesets)
        if not queries:
            return
        cache_dir = os.environ.get(analysis_cache.ENV_DIRECTORY)
        if cache_dir:
            cache_path = Path(cache_dir) / f"analysis-{analysis_cache.cache_key(queries)[:40]}.json"
            if cache_path.is_file():
                return
        missing = tuple(
            query
            for query in dict.fromkeys(queries)
            if query not in sqlscan._NORMALIZED
            or query not in sqlscan._SCANS
            or sqlscan._NORMALIZED[query] not in sqlscan._SCANS
            or (
                sqlscan._NORMALIZED[query] not in prefilter._PLANS
                and sqlscan._NORMALIZED[query] not in prefilter._PENDING_PLANS
            )
        )
        if missing:
            analysis_cache._analyse(missing)
        normalized: dict[str, str] = {}
        scans: dict[str, Any] = {}
        plans_raw: dict[str, bytes | None] = {}
        pending_raw: dict[str, bytes] = {}
        for query in dict.fromkeys(queries):
            text = sqlscan._NORMALIZED[query]
            normalized[query] = text
            scans[query] = sqlscan._SCANS[query]
            scans[text] = sqlscan._SCANS[text]
            if text in prefilter._PLANS:
                plan = prefilter._PLANS[text]
                if plan is None:
                    plans_raw[text] = None
                else:
                    plans_raw[text] = dumps(prefilter.plan_to_json(plan, text))
                    if plan.sql not in (query, text):
                        if plan.sql not in sqlscan._SCANS:
                            sqlscan.scan_query(plan.sql)
                        scans[plan.sql] = sqlscan._SCANS[plan.sql]
            elif text in prefilter._PENDING_PLANS:
                raw = prefilter._PENDING_PLANS[text]
                pending_raw[text] = raw
                if raw != b"null" and not raw.startswith(b"[null,"):
                    decoded = loads(raw)
                    plan_sql = decoded[0] if isinstance(decoded, list) and decoded else None
                    if isinstance(plan_sql, str) and plan_sql not in (query, text):
                        if plan_sql not in sqlscan._SCANS:
                            sqlscan.scan_query(plan_sql)
                        scans[plan_sql] = sqlscan._SCANS[plan_sql]
        path = os.path.join(spool_dir, _ANALYSIS_SNAPSHOT)
        with open(path, "wb") as handle:
            pickle.dump((normalized, scans, plans_raw, pending_raw), handle, protocol=pickle.HIGHEST_PROTOCOL)
    except _SNAPSHOT_ERRORS as exc:
        logger.debug(f"Could not snapshot SQL analysis for workers: {exc}")


def _load_analysis_snapshot(spool_dir: str) -> bool:
    """Load the parent's uncached SQL analysis snapshot into this worker, if present."""
    path = os.path.join(spool_dir, _ANALYSIS_SNAPSHOT)
    if not os.path.isfile(path):
        return False
    from . import prefilter, sqlscan

    with open(path, "rb") as handle:
        normalized, scans, plans_raw, pending_raw = pickle.load(handle)  # noqa: S301 -- parent spool file
    sqlscan._NORMALIZED.update(normalized)
    sqlscan._SCANS.update(scans)
    for text, raw in plans_raw.items():
        if text in prefilter._PLANS:
            continue
        if raw is None:
            prefilter._PLANS[text] = None
        else:
            prefilter._PENDING_PLANS[text] = raw
    for text, raw in pending_raw.items():
        if text not in prefilter._PLANS:
            prefilter._PENDING_PLANS.setdefault(text, raw)
    return True


def _worker_rules(rules):
    """Keep the original catalog in the parent for selection and exports.

    The event filter has already been built. For known SQL schemas workers
    need the execution fields and result metadata. Keep unversioned rules and
    correlations intact. Pickle shares objects by identity, so pool repeated
    strings within this payload without aliasing lists.
    """
    catalog = {"author", "channel", "eventid", "falsepositives", "license",
               "logsource", "source", "source_table", "status"}
    strings: dict[str, str] = {}
    compact = []
    for rule in rules:
        if (not rule or rule.get("schema_version") not in (2, 3) or not rule.get("rule")
                or rule.get("correlation_plan") is not None or rule.get("correlation")):
            compact.append(rule)
            continue
        record = {key: value for key, value in rule.items() if key not in catalog}
        for key in ("id", "filename", "description", "level", "result_type"):
            value = record.get(key)
            if isinstance(value, str):
                record[key] = strings.setdefault(value, value)
        for key in ("tags", "required_fields"):
            values = record.get(key)
            if isinstance(values, list):
                record[key] = [strings.setdefault(v, v) if isinstance(v, str) else v for v in values]
        compact.append(record)
    return compact


def _write_worker_payload(spool_dir: str, payload: tuple) -> str:
    """Pickle what every process worker starts from, once, into the run's spool directory.

    Passed as initargs instead, each worker's copy (the ruleset, every input
    path) goes down the spawn pipe while the parent waits for the child to
    import its main module, so the workers started one after another, about a
    fifth of a second apart. Read from a file, they start together.
    """
    path = os.path.join(spool_dir, _WORKER_PAYLOAD)
    with open(path, "wb") as handle:
        pickle.dump(payload, handle, protocol=pickle.HIGHEST_PROTOCOL)
    return path


def _initialize_process_worker(payload_path, spool_dir, cancel_event, shared=None):
    """Set up a process worker from the file ``_write_worker_payload`` wrote.

    ``shared`` holds what only inheritance can pass: the progress board and
    the counter that hands out its slots.
    """
    global _PROCESS_STATE
    from multiprocessing.util import Finalize

    # Written by this run's parent in its own temporary directory, which
    # nothing else writes to: the same data spawn would otherwise pickle.
    with open(payload_path, "rb") as handle:
        payload, args, input_type, raw_config, progress_files = pickle.load(handle)  # noqa: S301

    from .console import set_quiet_mode
    set_quiet_mode(True)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if sys.platform != "win32":
        # Spawned with SIGINT held (parallel.py); ignoring it discarded any
        # Ctrl+C from start-up, so the mask can go back to normal.
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
    set_worker_shutdown_event(cancel_event)
    logger = create_silent_logger("zircolite_process")
    ctx = ProcessingContext(**payload, logger=logger, memory_tracker=MemoryTracker(logger=logger))
    if not _load_analysis_snapshot(spool_dir):
        from . import analysis_cache
        analysis_cache.warm(ctx.rulesets)
    local = threading.local()
    state = dict(ctx=ctx, args=args, input_type=input_type,
        extractor=create_extractor(args, logger, input_type), raw_config=raw_config,
        spool_dir=spool_dir, thread_local=local, counter_lock=threading.Lock(),
        worker_counter=[0], total_filtered_count=[0, 0])
    if shared is not None:
        # Every process numbers its own threads from 0, so the slot on the
        # board is claimed here, once per process.
        board, claimed = shared
        with claimed.get_lock():
            state.update(progress_board=board, progress_files=progress_files, progress_slot=claimed.value)
            claimed.value += 1
    _PROCESS_STATE = state

    def close_core():
        if hasattr(local, "core"):
            local.core.close()
    Finalize(None, close_core, exitpriority=10)


def _process_file_job(log_file):
    if _PROCESS_STATE is None:
        raise RuntimeError("Process worker was not initialized")
    state = dict(_PROCESS_STATE)
    keepflat_path = None
    keepflat = None
    if state["ctx"].keepflat:
        fd, keepflat_path = tempfile.mkstemp(dir=state["spool_dir"], suffix=".flat.jsonl")
        keepflat = os.fdopen(fd, "wb", buffering=_STREAM_BUFFER_BYTES)
    try:
        count, result = process_single_file_worker(log_file, **state, keepflat_file=keepflat)
        if keepflat_path is not None:
            result["keepflat_path"] = keepflat_path
        return count, result
    finally:
        if keepflat is not None:
            keepflat.close()


class _IncrementalResultWriter:
    """Incremental writer for parallel JSON detection results.

    Writes each detection result to disk as it arrives rather than buffering
    everything in memory and flushing at the end. JSON only: CSV needs the
    full field set up front, so it goes through ``_write_csv_results``.

    Not thread-safe by design -- ``on_result`` is invoked from the main
    scheduling loop as futures complete, never from a worker.
    """

    _fh: Any

    def __init__(self, ctx: ProcessingContext):
        self._ctx = ctx
        self._fh = None
        self._first_json = True

    def __enter__(self):
        if self._ctx.no_output:
            return self
        self._fh = open(self._ctx.outfile, "wb", buffering=_STREAM_BUFFER_BYTES)
        self._fh.write(b"[")
        return self

    def write_file_results(self, file_data) -> None:
        """Write all detection results from a single file's output dict."""
        if self._fh is None or not isinstance(file_data, dict):
            return
        result_path = file_data.get("result_path")
        if result_path:
            size = os.path.getsize(result_path)
            if size <= 2:
                return
            if not self._first_json:
                self._fh.write(b",\n")
            self._first_json = False
            with open(result_path, "rb", buffering=_STREAM_BUFFER_BYTES) as source:
                source.read(1)
                remaining = size - 2
                while remaining:
                    chunk = source.read(min(remaining, _STREAM_BUFFER_BYTES))
                    if not chunk:
                        raise OSError("Incomplete worker result spool")
                    self._fh.write(chunk)
                    remaining -= len(chunk)
            return
        for result in file_data.get("results", []):
            self._write_json(result)

    def _write_json(self, result: dict) -> None:
        if self._fh is None:
            return
        if not self._first_json:
            self._fh.write(b",\n")
        self._first_json = False
        self._fh.write(dumps_indented(result))

    def __exit__(self, *args):
        if self._fh is not None:
            try:
                self._fh.write(b"]")
            finally:
                self._fh.close()
                self._fh = None
            self._ctx.detections_written = True


def _write_csv_results(
    ctx: ProcessingContext, all_results: list[dict[str, Any]]
) -> None:
    """Write buffered results as CSV, from the union of every matched field.

    A CSV header has to be written before the rows it describes, but the field
    set is only known once every file has been read: one input can carry columns
    an earlier one never produced. Writing the header from the first detection
    and dropping whatever later rows do not fit loses evidence silently -- the
    detection is still reported, the field is simply gone from it.

    So every multi-file mode buffers and writes here. JSON has no such
    constraint and streams out per file, through
    :class:`_IncrementalResultWriter` in parallel mode.
    """
    if ctx.no_output:
        return

    all_keys: set = set()
    for result in all_results:
        for row in result.get("matches", []):
            all_keys.update(row.keys())
    # ``SELECT *`` hands back the table's primary key with everything else, and
    # it identifies a row in a database the run does not keep. The streaming
    # header drops it (see ZircoliteCore._csv_event_columns); this one must too,
    # or the same corpus gains a column purely from the mode it was run in.
    all_keys.discard("row_id")
    fieldnames = ["rule_title", "rule_description", "rule_level", "rule_count", *sorted(all_keys)]
    total = sum(len(result.get("matches", ())) for result in all_results)
    done = 0
    with open(ctx.outfile, "w", encoding="utf-8", newline="", buffering=_STREAM_BUFFER_BYTES) as f, Steps() as steps:
        writer = csv.DictWriter(
            f, delimiter=ctx.delimiter, fieldnames=fieldnames, extrasaction="ignore"
        )
        write_csv_header(writer)
        for result in all_results:
            metadata = _csv_metadata(result)
            for row in result.get("matches", []):
                clean_row = sanitize_row_for_csv(row)
                writer.writerow({**metadata, **clean_row})
                done += 1
                if not done % _CSV_PROGRESS_ROWS:
                    steps("Writing the detections", done, total)
    ctx.detections_written = True


def _slicing_allowed(ctx: ProcessingContext, input_type: str) -> bool:
    """Whether big EVTX inputs may be split into slices (see ``evtx_slices``).

    A slice is a working database of its own. Whatever is defined per database
    (``--limit``, ``--dbfile``, a rule that aggregates rows or correlates
    events), or lists rows in file order before the main process could merge
    them (CSV, ``--keepflat``, retained matches), keeps each file whole.

    So does an all-events timeline with a time range. A slice numbers its
    rows after the records the chunk headers count, and each record the range
    drops would shift the EventRef of every later slice of the file.
    """
    return _slicing_possible(ctx, input_type) and _rules_per_row(ctx)


def _slicing_possible(ctx: ProcessingContext, input_type: str) -> bool:
    """``_slicing_allowed`` without the per-row reading of every query, which takes a while."""
    if (input_type != "evtx" or ctx.csv_mode or ctx.retain_results
            or ctx.limit != -1 or ctx.dbfile or ctx.keepflat):
        return False
    spool = ctx.timeline_spool
    if (spool is not None and spool.scope == "all"
            and (ctx.time_after_str != DEFAULT_AFTER or ctx.time_before_str != DEFAULT_BEFORE)):
        return False
    for rule in ctx.rulesets or ():
        if rule.get("correlation") or rule.get("correlation_plan") or not isinstance(rule.get("rule"), list):
            return False
    return True


def _rules_per_row(ctx: ProcessingContext) -> bool:
    return all(isinstance(sql, str) and is_per_row(sql) for rule in ctx.rulesets or () for sql in rule.get("rule") or ())


def _planning_progress(report: Reporter, files: int, done: int, total: int, finished: int) -> None:
    report("slicing", done, total, item=f"{finished:,}/{files:,} files")


def _work_items(ctx: ProcessingContext, input_type: str, file_list: list[Path],
                report: Reporter | None = None) -> list[Any]:
    """``file_list``, each EVTX file of at least two slices' worth replaced by its slices.

    The checks run cheapest first, and a run that slices nothing shows no
    planning step. Planning reads the header of every chunk of every EVTX
    file, which takes seconds on a large corpus that is not cached, so
    ``report`` shows the bytes scanned so far.
    """
    records, chunks = SLICE_RECORDS, ctx.slice_chunks
    if not _slicing_possible(ctx, input_type):
        return list(file_list)
    slots = slot_counts(file_list, records, chunks)
    if not any(slots) or not _rules_per_row(ctx):
        return list(file_list)
    if report is not None:
        report("slicing")
    progress = None if report is None else partial(_planning_progress, report, len(file_list))
    items: list[Any] = []
    plans = plan_files(file_list, records=records, progress=progress, slots=slots, chunks=chunks)
    for path, slices in zip(file_list, plans, strict=True):
        items.extend(slices or [path])
    return items


def plan_work_items(ctx: ProcessingContext, input_type: str, file_list: list[Path]) -> list[Any]:
    """What a parallel run hands its workers for ``file_list``, showing the planning step if it reads headers."""
    with Steps() as steps:
        return _work_items(ctx, input_type, file_list, steps)


def _merge_slices(
    group: list[dict | None],
    spool_dir: str | None,
    *,
    rule_meta: dict[int, dict[str, Any]] | None = None,
    stream: Any = None,
    first_item: bool = True,
) -> dict[str, Any]:
    """One file's result from its slices' results, as if it had been one database."""
    present = [item for item in group if isinstance(item, dict)]
    path = present[0]["slice"][0]
    destination = None
    if stream is None and spool_dir is not None and any(item.get("result_path") for item in present):
        fd, destination = tempfile.mkstemp(dir=spool_dir, suffix=".json")
        os.close(fd)
    parts = []
    for item in present:
        raw_index = item.get("result_index") or ()
        if rule_meta is not None:
            hydrated_index = [
                (pos, _hydrate_summary(rule_meta, pos, info), offset, length)
                for pos, info, offset, length in raw_index
            ]
        else:
            hydrated_index = list(raw_index)
        parts.append((item.get("result_path"), hydrated_index))
    summaries = merge_result_spools(parts, destination, stream=stream, first_item=first_item)
    return {
        "name": Path(path).name,
        "path": path,
        "results": summaries,
        "events": sum(item.get("events", 0) for item in present),
        "filtered": sum(item.get("filtered", 0) for item in present),
        "time_filtered": sum(item.get("time_filtered", 0) for item in present),
        "result_path": destination,
    }


def process_parallel_streaming(
    ctx: ProcessingContext,
    file_list: list[Path],
    input_type: str,
    extractor: EvtxExtractor | None,
    args: argparse.Namespace,
    recommended_workers: int | None = None,
    work_list: list[Any] | None = None,
) -> tuple[Any, ...]:
    """Process files in parallel using memory-aware parallel processor.

    ``work_list`` is what ``plan_work_items`` gave for these files, when the
    caller already asked in order to count its workers.
    """
    _validate_output_path(ctx, file_list)

    executor_kind = getattr(args, "executor", None) or "thread"
    parallel_config = ParallelConfig(
        # Processes re-measure free memory when the pool starts, since each
        # one holds a whole interpreter, unless the user set a count.
        max_workers=getattr(args, "parallel_workers", None) or (
            recommended_workers if executor_kind == "thread" else None
        ),
        min_workers=getattr(args, "parallel_min_workers", 1),
        memory_limit_percent=getattr(args, "parallel_memory_limit", 85.0),
        sort_by_size=True,
        adaptive_memory=getattr(args, "parallel_adaptive", True),
        executor=executor_kind,
    )

    # What the workers process: files, and slices of the biggest EVTX files.
    if work_list is None:
        work_list = plan_work_items(ctx, input_type, file_list)
    if len(work_list) < 2:
        return process_perfile_streaming(ctx, file_list, input_type, extractor, args)

    if ctx.package_spool is not None:
        # Set before the payload is captured below: process workers get a copy.
        ctx.package_spool.part_of = {str(item): index for index, item in enumerate(work_list)}
        if len(ctx.package_spool.part_of) != len(work_list):
            quit_on_error("[red]    [-] Two inputs resolve to the same path; a package needs one part per file[/]",
                          ctx.logger)

    # Pre-parse field mappings once and share read-only across workers:
    # StreamingEventProcessor._resolve_file_transforms shallow-copies only
    # the transform dicts/lists it modifies, avoiding per-file deepcopy.
    raw_config = ctx.raw_config if ctx.raw_config is not None else load_field_mappings(ctx.config)

    # Shared mutable state for workers
    thread_local = threading.local()
    thread_cores: list[ZircoliteCore] = []
    worker_counter = [0]
    counter_lock = threading.Lock()
    # [log-source drops, time-range drops]
    total_filtered_count = [0, 0]
    errors: list = []

    processor = MemoryAwareParallelProcessor(
        config=parallel_config, logger=ctx.logger
    )

    # Give each file worker a share of the native parser CPU budget.
    worker_count = processor.calculate_optimal_workers(work_list)
    # The mode banner counted whole files before the ruleset allowed slices,
    # and process workers re-measure free memory, so say what actually runs.
    slices = [item for item in work_list if isinstance(item, EvtxSlice)]
    ctx.sliced_files = len({item.path for item in slices})
    if slices or worker_count != recommended_workers:
        sliced = (f" ({ctx.sliced_files} EVTX file(s) cut into {len(slices)} slices"
                  f" of up to {ctx.slice_chunks / CHUNKS_PER_MIB:g} MiB)" if slices else "")
        ctx.logger.info(f"[+] [cyan]Workers:[/] [yellow]{worker_count}[/]{sliced}")
    if ctx.package_spool is not None:
        ctx.package_spool.concurrent_writers = worker_count
    ctx.evtx_threads = max(1, usable_cpus() // worker_count)
    process_mode = parallel_config.executor == "process"
    spool_results = process_mode or not ctx.retain_results
    rule_meta = _rule_metadata(ctx.rulesets) if spool_results and not ctx.retain_results else None
    csv_spool = _CsvResultSpool(ctx) if ctx.csv_mode and not ctx.no_output and not ctx.retain_results else None
    all_results: list = []
    file_stats: list = []
    rules_in_error: dict = {}
    rounded_fields: set[str] = set()
    regex_timeouts: dict[str, int] = {}
    # What workers warned about, with the number of databases that did.
    worker_warnings: dict[str, int] = {}

    def _discard_file_spools(file_data):
        if not isinstance(file_data, dict):
            return
        for key in ("result_path", "keepflat_path"):
            if file_data.get(key):
                try:
                    Path(file_data[key]).unlink(missing_ok=True)
                except OSError as exc:
                    # The owning TemporaryDirectory retries cleanup on exit.
                    ctx.logger.debug(f"Could not remove completed worker spool: {exc}")

    def _collect_database(file_data) -> None:
        """What each working database contributes, a slice's included."""
        if not isinstance(file_data, dict):
            return
        if file_data.get("performance"):
            ctx.performance_files.append(file_data["performance"])
        if file_data.get("error"):
            errors.append((file_data.get("name", "unknown"), file_data["error"]))
        rules_in_error.update(file_data.get("rules_in_error") or {})
        rounded_fields.update(file_data.get("rounded_integer_fields") or ())
        for title, count in (file_data.get("regex_timeouts") or {}).items():
            regex_timeouts[title] = regex_timeouts.get(title, 0) + count
        for message in file_data.get("warnings") or ():
            worker_warnings[message] = worker_warnings.get(message, 0) + 1
        _collect_package_part(ctx, file_data.get("package_part"), file_data.get("package_error"))
        _collect_timeline_part(ctx, file_data.get("timeline_part"), file_data.get("timeline_error"))
        _collect_export_part(ctx, file_data.get("export_part"), file_data.get("export_error"))
        if process_mode:
            total_filtered_count[0] += file_data.get("filtered", 0)
            total_filtered_count[1] += file_data.get("time_filtered", 0)

    def _on_file_complete(file_data) -> None:
        _collect_database(file_data)
        _collect_file(file_data)

    def _collect_file(file_data) -> None:
        """What a whole input file contributes; for a sliced file, its merged result."""
        if not isinstance(file_data, dict):
            return
        result_path = file_data.get("result_path")
        if result_path and ctx.retain_results:
            with open(result_path, "rb", buffering=_STREAM_BUFFER_BYTES) as source:
                # Retention is explicitly unbounded (templates/library API).
                # A result may contain far more than one event's parser limit.
                file_data["results"] = loads(source.read())
        elif result_path and csv_spool is not None:
            csv_spool.columns.update(file_data.get("csv_columns", []))
            rows = file_data.get("csv_rows", 0)
            if rows > 0:
                csv_spool.adopt_file(result_path, rows)
                file_data["result_path"] = None
        if file_data.get("keepflat_path") and kf is not None:
            with open(file_data["keepflat_path"], "rb", buffering=_STREAM_BUFFER_BYTES) as source:
                shutil.copyfileobj(source, kf, length=_STREAM_BUFFER_BYTES)
        raw_results = file_data.get("results", [])
        if raw_results and rule_meta is not None:
            file_results = [
                _hydrate_summary(rule_meta, entry[0], entry[1])
                if isinstance(entry, tuple) else entry
                for entry in raw_results
            ]
        else:
            file_results = raw_results
        if file_results:
            all_results.extend(file_results)
        file_stats.append({
            "name": file_data.get("name", "unknown"),
            "path": file_data.get("path", ""),
            "events": file_data.get("events", 0),
            "detections": len(file_results),
            "filtered": file_data.get("filtered", 0),
        })

    # Incremental writing streams JSON results to disk as files complete.
    # CSV mode is excluded: the CSV DictWriter header is fixed at creation
    # time, so columns from later files would be silently dropped.  CSV
    # falls back to _write_csv_results which collects all columns first.
    use_incremental = not ctx.csv_mode
    board = None
    progress_files = {str(item): index for index, item in enumerate(work_list)}
    if not is_quiet():
        # More slots than workers costs a few integers, and the pool may
        # start more workers than counted above once memory is measured again,
        # up to twice the CPUs.
        slots = max(worker_count, 2 * usable_cpus())
        board = (WorkerBoard.shared(slots, multiprocessing.get_context("spawn"))
                 if process_mode else WorkerBoard(slots))

    try:
        with (
            closing(csv_spool) if csv_spool is not None else nullcontext(),
            tempfile.TemporaryDirectory(prefix="zircolite-results-") as spool_dir,
            _keepflat_context(ctx, thread_safe=not process_mode) as kf,
        ):

            def _process_file(log_file: Path) -> tuple:
                """Thin wrapper adapting the top-level worker to the parallel API."""
                return process_single_file_worker(
                    log_file,
                    ctx,
                    input_type,
                    extractor,
                    args,
                    counter_lock=counter_lock,
                    worker_counter=worker_counter,
                    total_filtered_count=total_filtered_count,
                    thread_local=thread_local,
                    raw_config=raw_config,
                    keepflat_file=kf,
                    spool_dir=spool_dir if spool_results else None,
                    progress_board=board,
                    progress_files=progress_files,
                    created_cores=None if process_mode else thread_cores,
                )

            # The pool runs the count the threads and spool writers were sized for.
            process_options: dict[str, Any] = {"workers": worker_count}
            worker = _process_file
            if process_mode:
                spawn = multiprocessing.get_context("spawn")
                cancel_event = SharedFlag(spawn)
                payload = {f.name: getattr(ctx, f.name) for f in fields(ctx)
                           if f.init and f.name not in (
                               "logger", "memory_tracker", "parent_metrics",
                               "performance_files", "template_sources", "raw_config",
                           )}
                if ctx.rulesets:
                    payload["rulesets"] = _worker_rules(ctx.rulesets)
                worker_args = shallow_copy(args)
                for attr in ("_early_detection", "_early_detection_files"):
                    if hasattr(worker_args, attr):
                        delattr(worker_args, attr)
                _write_analysis_snapshot(spool_dir, ctx.rulesets, ctx.logger)
                worker = _process_file_job
                payload_path = _write_worker_payload(
                    spool_dir, (payload, worker_args, input_type, raw_config, progress_files if board is not None else None))
                del payload
                shared = (board, spawn.Value("i", 0)) if board is not None else None
                process_options.update(initializer=_initialize_process_worker,
                    initargs=(payload_path, spool_dir, cancel_event, shared),
                    cancel_event=cancel_event)

            # Workers are separate processes, invisible to the phase-boundary samples.
            with ctx.memory_tracker.sampling() if process_mode else nullcontext():
                if use_incremental:
                    with _IncrementalResultWriter(ctx) as writer:
                        # Slices of a file wait here until the last one arrives.
                        pending_slices: dict[str, list[dict | None]] = {}

                        def _write_file(file_data) -> None:
                            try:
                                with ctx.parent_metrics.stage("output"):
                                    _collect_file(file_data)
                                    writer.write_file_results(file_data)
                            finally:
                                _discard_file_spools(file_data)

                        def _write_merged(group: list[dict | None]) -> None:
                            try:
                                with ctx.parent_metrics.stage("output"):
                                    if writer._fh is not None and not ctx.retain_results:
                                        merged = _merge_slices(
                                            group,
                                            None,
                                            rule_meta=rule_meta,
                                            stream=writer._fh,
                                            first_item=writer._first_json,
                                        )
                                        if merged["results"]:
                                            writer._first_json = False
                                        _collect_file(merged)
                                    else:
                                        merged = _merge_slices(
                                            group,
                                            spool_dir if spool_results else None,
                                            rule_meta=rule_meta,
                                        )
                                        _collect_file(merged)
                                        writer.write_file_results(merged)
                            finally:
                                for item in group:
                                    _discard_file_spools(item)

                        def _on_result(file_data) -> None:
                            sliced = file_data.get("slice") if isinstance(file_data, dict) else None
                            if sliced is None:
                                with ctx.parent_metrics.stage("output"):
                                    _collect_database(file_data)
                                _write_file(file_data)
                                return
                            path, index, count = sliced
                            group = pending_slices.setdefault(path, [None] * count)
                            group[index] = file_data
                            with ctx.parent_metrics.stage("output"):
                                _collect_database(file_data)
                            if all(item is not None for item in group):
                                del pending_slices[path]
                                _write_merged(group)

                        _, stats = processor.process_files_parallel(
                            work_list,
                            worker,
                            desc="Processing",
                            disable_progress=is_quiet(),
                            on_result=_on_result,
                            board=board,
                            collect_results=False,
                            **process_options,
                        )
                        # A slice whose worker died never reports: its file still
                        # gets what the other slices found.
                        for path in list(pending_slices):
                            _write_merged(pending_slices.pop(path))
                else:
                    def _on_csv_result(file_data):
                        try:
                            with ctx.parent_metrics.stage("output"):
                                _on_file_complete(file_data)
                        finally:
                            _discard_file_spools(file_data)

                    _, stats = processor.process_files_parallel(
                        work_list,
                        worker,
                        desc="Processing",
                        disable_progress=is_quiet(),
                        on_result=_on_csv_result,
                        board=board,
                        collect_results=False,
                        **process_options,
                    )
                    if csv_spool is not None:
                        csv_spool.finish()
                    else:
                        _write_csv_results(ctx, all_results)
    finally:
        if not process_mode:
            with counter_lock:
                cores_to_close = list(thread_cores)
                thread_cores.clear()
            for core in cores_to_close:
                with suppress(Exception):
                    core.close()

    ctx.parent_metrics.data["seconds"]["finalization"] += stats.shutdown_seconds

    # A worker that dies before returning its summary still gets a record.
    slices_by_label = {str(item): item for item in slices} if stats.failed_files else {}
    for path, error in stats.failed_files:
        errors.append((Path(path).name, error))
        missing_metrics = FileMetrics().data
        missing_metrics.update(sources=[str(path)], status="failed", error=str(error),
                               flattening={"requested": ctx.flatten_backend, "selected": "unknown",
                                           "reason": "worker failed before returning metrics"})
        if (input_slice := slices_by_label.get(path)) is not None:
            missing_metrics["input_slice"] = _input_slice_metrics(input_slice)
        ctx.performance_files.append(missing_metrics)

    if errors:
        ctx.logger.error(f"[!] {len(errors)} file(s) failed to process:")
        for fname, err in errors[:5]:
            ctx.logger.error(f"    \u2192 {literal(fname)}: {literal(err)}")
        if len(errors) > 5:
            ctx.logger.error(f"    \u2192 ... and {len(errors) - 5} more")

    for message, count in worker_warnings.items():
        ctx.logger.warning(message if count == 1 else f"{message} [dim]({count} databases)[/]")
    if regex_timeouts:
        ctx.logger.warning(regex_timeout_warning(regex_timeouts))
    if rounded_fields:
        ctx.logger.warning(rounded_integer_warning(rounded_fields))
    if rules_in_error:
        names = list(rules_in_error)
        shown = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
        ctx.logger.warning(
            f"[yellow]   [!] {len(names)} rule(s) could not be evaluated and "
            f"matched nothing: {shown} (use --debug for the SQL error)[/]"
        )

    ctx.memory_tracker.sample()
    ctx.workers_used = stats.workers_used

    # Display detection table
    print_section("Detection Results")
    if all_results:
        rule_summary: dict = {}
        for result in all_results:
            title = result.get("title", "Unknown Rule")
            level = result.get("rule_level", "unknown")
            count = result.get("count", 0)
            tags = result.get("tags", [])
            if title in rule_summary:
                rule_summary[title]["count"] += count
            else:
                rule_summary[title] = {"level": level, "count": count, "tags": tags,
                                       "result_type": result.get("result_type")}

        aggregated_results = [
            {
                "title": title,
                "rule_level": info["level"],
                "count": info["count"],
                "tags": info.get("tags", []),
                "result_type": info["result_type"],
            }
            for title, info in sorted(
                rule_summary.items(), key=lambda item: sort_key_severity(
                    {"rule_level": item[1]["level"], "count": item[1]["count"]}
                )
            )
        ]

        if not is_quiet() and aggregated_results:
            console.print()
            console.print(build_detection_table(aggregated_results))
            console.print()

    # File tree
    if len(file_list) > 1 and file_stats and not is_quiet():
        tree = build_file_tree(f"Processed {len(file_stats)} files", file_stats, full=ctx.full_file_list)
        console.print(tree)
        console.print()

    # Propagate stats
    filtered_count, time_filtered_count = total_filtered_count
    ctx.total_filtered_events += filtered_count
    ctx.total_time_filtered_events += time_filtered_count
    total_events = stats.total_events
    ctx.total_events += total_events
    dropped = []
    if ctx.event_filter is not None and ctx.event_filter.is_enabled:
        dropped.append(f"{filtered_count:,} filtered out by log source")
    if time_filtered_count > 0:
        dropped.append(f"{time_filtered_count:,} outside the time range")
    if dropped:
        ctx.logger.info(
            f"[+] Total events processed: [magenta]{total_events:,}[/] "
            f"([dim]{', '.join(dropped)}[/])"
        )

    return None, all_results
