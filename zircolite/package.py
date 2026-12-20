"""Stage two of a ``--package`` run: the spooled parts become a viewer package.

The main process turns every part's spool into Parquet with duckdb, then
writes a zip of the viewer, its query engine and the data. The engine and the
data travel as JavaScript: a page opened from ``file://`` may run the scripts
beside it but may not fetch files, so ``<script src>`` is the one way in that
every browser allows.
"""

import base64
import contextlib
import hashlib
import logging
import os
import sys
import threading
import time
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

import duckdb
import orjson
import psutil

from .assets import bundled_asset
from .attack import TACTIC_ORDER, extract_attack_tactics, extract_attack_techniques
from .config import RULE_LEVELS
from .config_loader import DEFAULT_AFTER, DEFAULT_BEFORE, DEFAULT_LIMIT
from .correlations import is_correlation_plan_rule
from .package_cache import prepare_archive
from .package_spool import (
    UID_PART_SHIFT,
    PackageError,
    PackageSpool,
    PartRecord,
    ascii_lower,
    rule_key,
)
from .progress import Reporter
from .shutdown import is_shutdown_requested
from .utils import cgroup_memory, random_suffix, usable_cpus

PACKAGE_FORMAT = 1
DATA_TABLES = ("events", "rules", "hits", "alerts", "alert_events")
REQUIRED_EXTENSIONS = ("json", "parquet")
# Wide schemas need smaller row groups to bound per-thread writer buffers.
ROW_GROUP_SIZE = 20_000
DUCKDB_SETTINGS: dict[str, Any] = {
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
    "memory_limit": "2GB",
    "threads": 1,
    "preserve_insertion_order": True,
}
# The viewer holds the events file in WebAssembly memory, which stops at 4 GB.
EVENTS_PARQUET_LIMIT = 1 << 30
# Below about 128 MiB DuckDB cannot pin the buffers a Parquet COPY needs.
DUCKDB_MIN_MEMORY = 128 << 20
# Per file, like the events: the viewer reads the index into WASM memory too.
TEXT_PARQUET_LIMIT = 1 << 30
EXPLORE_PARQUET_LIMIT = 1 << 30
UID_FACTOR = 1 << UID_PART_SHIFT
CHUNK_BYTES = 3 * 1024 * 1024  # a multiple of 3: base64 pads only the last chunk
# Parquet is compressed already, so deflate only wins back base64's overhead;
# level 1 does that about as well as 6, in three quarters of the time.
DATA_ZIP_LEVEL = 1
README_TEXT = """Zircolite package
=================

Extract this archive, then open index.html in a web browser to start the
Zircolite Viewer. Opening it from inside the archive does not work: the page
loads the files beside it.

Everything runs on this computer, and the page makes no network requests. The
package holds every event of the run, so share it as you would the logs.
"""

EVENT_SPOOL_COLUMNS = {"_zl_part": "INTEGER", "_zl_rid": "BIGINT", "_zl_time": "BIGINT", "_zl_spelling": "VARCHAR"}
EVENT_COLUMNS = {"_zl_uid": "BIGINT", "_zl_part": "INTEGER", "_zl_time": "TIMESTAMP", "_zl_spelling": "VARCHAR"}
RULE_COLUMNS = {
    "rule_idx": "INTEGER", "key": "VARCHAR", "id": "VARCHAR", "title": "VARCHAR", "level": "VARCHAR",
    "level_rank": "TINYINT", "description": "VARCHAR", "falsepositives": "VARCHAR[]", "tags": "VARCHAR[]",
    "tactics": "VARCHAR[]", "techniques": "VARCHAR[]", "sigmafile": "VARCHAR", "result_type": "VARCHAR",
    "count": "BIGINT", "linked": "BIGINT", "unlinked": "BIGINT", "alert_count": "BIGINT", "event_count": "BIGINT",
}
HIT_SPOOL_COLUMNS = {"rule_idx": "INTEGER", "part": "INTEGER", "rid": "BIGINT"}
HIT_COLUMNS = {"rule_idx": "INTEGER", "_zl_uid": "BIGINT"}
ALERT_SPOOL_COLUMNS = {
    "rule_idx": "INTEGER", "part": "INTEGER", "seq": "BIGINT", "alert_id": "VARCHAR", "group_keys": "VARCHAR",
    "occurrence_us": "BIGINT", "window_start_us": "BIGINT", "window_end_us": "BIGINT", "metric_name": "VARCHAR",
    "metric_value": "DOUBLE", "event_count": "BIGINT", "child_alert_ids": "VARCHAR", "rids": "BIGINT[]",
}
ALERT_COLUMNS = {
    "alert_idx": "INTEGER", "rule_idx": "INTEGER", "_zl_part": "INTEGER", "alert_id": "VARCHAR",
    "group_keys": "VARCHAR", "occurrence_time": "TIMESTAMP", "window_start": "TIMESTAMP",
    "window_end": "TIMESTAMP", "metric_name": "VARCHAR", "metric_value": "DOUBLE", "event_count": "BIGINT",
    "child_alert_ids": "VARCHAR",
}
ALERT_EVENT_COLUMNS = {"alert_idx": "INTEGER", "_zl_uid": "BIGINT", "ord": "INTEGER"}


def sql_string(text: str) -> str:
    """A SQL string literal. DuckDB reads backslashes literally, so only quotes double."""
    return "'" + text.replace("'", "''") + "'"


def sql_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def check_duckdb() -> None:
    """Refuse a duckdb build that would have to download what a package needs.

    Packages are built where logs are analysed, often without a network, and
    an extension downloaded on one machine but not another would make the
    same run succeed or fail by where it ran.

    With autoloading off, a fresh connection has loaded only what is compiled
    in, even if another client installed a copy of an extension on disk.
    """
    connection = duckdb.connect(":memory:", config={
        "autoinstall_known_extensions": False, "autoload_known_extensions": False})
    try:
        loaded = {name for (name,) in connection.execute(
            "SELECT extension_name FROM duckdb_extensions() WHERE loaded").fetchall()}
    finally:
        connection.close()
    missing = [name for name in REQUIRED_EXTENSIONS if name not in loaded]
    if missing:
        remedy = ("this Zircolite build is incomplete, please report it" if getattr(sys, "frozen", False)
                  else "reinstall duckdb from PyPI")
        raise PackageError(
            f"this duckdb build does not include {', '.join(missing)}; packages are built "
            f"offline and cannot download it ({remedy})")


@dataclass
class Column:
    key: str
    name: str
    mask: int
    count: int

    @property
    def sql_type(self) -> str:
        # Anything mixed stays text: forcing integer and real values into
        # DOUBLE would round integers above 2**53.
        if self.mask == 1:
            return "BIGINT"
        if self.mask == 2:
            return "DOUBLE"
        return "VARCHAR"


def merge_columns(parts: list[PartRecord], time_field: str) -> list[Column]:
    """Every column of the run, named after the lowest-numbered part that has it.

    DuckDB, like SQLite, folds ASCII case, so one column can carry only one
    name; each part's own spelling travels in the manifest instead. The time
    field always prints under its --timefield name, as in detected_events.json.
    """
    merged: dict[str, Column] = {}
    for record in sorted(parts, key=lambda r: r.part):
        for column in record.columns:
            existing = merged.get(column["key"])
            if existing is None:
                merged[column["key"]] = Column(column["key"], column["name"], column["mask"], column["count"])
            else:
                existing.mask |= column["mask"]
                existing.count += column["count"]
    time_key = ascii_lower(time_field)
    if time_field and time_key in merged:
        merged[time_key].name = time_field
    return list(merged.values())


@dataclass(frozen=True)
class RunInfo:
    zircolite_version: str
    mode: str
    executor: str
    timestamp_format: str
    # None when the run could not apply them: a saved database is read whole.
    after: str | None
    before: str | None
    limit: int
    rules_loaded: int


@dataclass
class PackageData:
    tables: dict[str, Path]
    manifest: dict[str, Any]


def _struct(spec: dict[str, str]) -> str:
    return "{" + ", ".join(f"{sql_string(name)}: {sql_string(kind)}" for name, kind in spec.items()) + "}"


def _paths(paths: list[str]) -> str:
    return "[" + ", ".join(sql_string(path) for path in paths) + "]"


def _empty(spec: dict[str, str]) -> str:
    """Typed columns and no rows, for a table nothing filled."""
    columns = ", ".join(f"CAST(NULL AS {kind}) AS {sql_identifier(name)}" for name, kind in spec.items())
    return f"SELECT {columns} WHERE false"


def row_group_size(column_count: int) -> int:
    """At most about four million values per row group, within DuckDB's row minimum."""
    return max(2048, min(ROW_GROUP_SIZE, 1000 * (4_000_000 // (1000 * max(1, column_count)))))


def _duckdb_settings() -> dict[str, Any]:
    """Threads and memory for stage two, sized by what is free once the workers are gone.

    Keeping insertion order, duckdb spills to disk what does not fit under
    memory_limit, and a spill costs more than threads gain: 1.9 million events
    of 386 columns took 31 s under 3 GB, spilling 5.5 GiB, and 13 s under 12 GB.
    """
    settings = dict(DUCKDB_SETTINGS)
    cpus = usable_cpus()
    try:
        available: int | None = psutil.virtual_memory().available
    except (OSError, psutil.Error):
        available = None
        cpus = 1
    cgroup = cgroup_memory()
    if cgroup is not None:
        available = cgroup[1] if available is None else min(cgroup[1], available)
        if available < (4 << 30):
            settings["memory_limit"] = f"{max(DUCKDB_MIN_MEMORY, available // 2) >> 20}MiB"
    if cpus >= 2 and available is not None and available >= (4 << 30):
        settings.update(threads=min(4, cpus), memory_limit=f"{min(32, (available // 2) >> 30)}GB")
    return settings


@contextmanager
def _watched(connection: duckdb.DuckDBPyConnection, report: Reporter | None, label: str) -> Iterator[None]:
    """Report how far duckdb is through the statements run inside, from a second thread.

    ``query_progress`` answers -1 until duckdb has an estimate, so the step
    shows without a bar until then. Also polls shutdown so Ctrl+C interrupts
    running DuckDB queries promptly.
    """
    if is_shutdown_requested():
        raise PackageError("interrupted")
    if report is not None:
        report(label)
    stop = threading.Event()
    interrupted = False

    def poll() -> None:
        nonlocal interrupted, report
        while not stop.wait(0.2):
            if is_shutdown_requested():
                interrupted = True
                with contextlib.suppress(duckdb.Error):
                    connection.interrupt()
                return
            if report is not None:
                try:
                    value = connection.query_progress()
                except duckdb.Error:
                    report = None
                    continue
                if value >= 0:
                    report(label, int(value * 10), 1000)

    watcher = threading.Thread(target=poll, name="zircolite-package-progress", daemon=True)
    watcher.start()
    try:
        yield
    except duckdb.InterruptException as exc:
        if interrupted or is_shutdown_requested():
            raise PackageError("interrupted") from exc
        raise
    finally:
        stop.set()
        watcher.join()
    if interrupted or is_shutdown_requested():
        raise PackageError("interrupted")


def _copy(connection: duckdb.DuckDBPyConnection, query: str, target: Path,
          group_size: int = ROW_GROUP_SIZE) -> Path:
    connection.execute(
        f"COPY ({query}) TO {sql_string(str(target))} "
        f"(FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE {group_size})")
    return target


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def write_events(connection: duckdb.DuckDBPyConnection, work: Path,
                 parts: list[PartRecord], columns: list[Column], *,
                 group_size: int = ROW_GROUP_SIZE) -> Path:
    target = work / "events.parquet"
    files = [path for record in parts for path in record.event_files]
    if not files:
        return _copy(connection, _empty(EVENT_COLUMNS), target, group_size)
    spec = {**EVENT_SPOOL_COLUMNS, **{column.key: column.sql_type for column in columns}}
    longest = max(record.longest_line for record in parts)
    projection = ", ".join([
        f"CAST(_zl_part AS BIGINT) * {UID_FACTOR} + _zl_rid AS _zl_uid",
        "_zl_part",
        "make_timestamp(_zl_time) AS _zl_time",
        "_zl_spelling",
        *(f"{sql_identifier(column.key)} AS {sql_identifier(column.name)}" for column in columns),
    ])
    source = (f"read_json({_paths(files)}, format = 'newline_delimited', compression = 'auto_detect', "
              f"columns = {_struct(spec)}, maximum_object_size = {max(16 << 20, longest + 1)})")
    return _copy(connection, f"SELECT {projection} FROM {source}", target, group_size)  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string


def write_explore(connection: duckdb.DuckDBPyConnection, work: Path, events: Path, columns: list[Column], *,
                  group_size: int) -> Path:
    """The physical Parquet row number is the event's position in ascending time order."""
    pivots = {"channel", "eventid", "computer", "computername", "hostname", "host"}
    fields = ["_zl_uid", "_zl_time", *(sql_identifier(c.name) for c in columns if c.key in pivots)]
    query = (f"SELECT {', '.join(fields)} FROM read_parquet({sql_string(str(events))}) "  # noqa: S608 -- quoted names and path
             "ORDER BY _zl_time ASC NULLS LAST, _zl_uid ASC")
    connection.execute("SET preserve_insertion_order = false")
    try:
        return _copy(connection, query, work / "explore.parquet", group_size)
    finally:
        with contextlib.suppress(duckdb.Error):
            connection.execute("SET preserve_insertion_order = true")


def write_text(connection: duckdb.DuckDBPyConnection, work: Path, events: Path, columns: list[Column], *,
               group_size: int = ROW_GROUP_SIZE) -> Path:
    """Each event's values, lowercased and joined by chr(31), for the viewer's full-text search.

    Read in the browser, one column of text answers a bare-word search about
    eight times faster than concatenating every column on the fly. The
    separator keeps a quoted phrase from matching across two fields, as the
    viewer's own scan does.
    """
    target = work / "text.parquet"
    values = ", ".join(
        sql_identifier(column.name) if column.sql_type == "VARCHAR"
        else f"CAST({sql_identifier(column.name)} AS VARCHAR)"
        for column in columns
    )
    text = f"lower(concat_ws(chr(31), {values}))" if values else "''"
    query = f"SELECT _zl_uid, {text} AS _zl_text FROM read_parquet({sql_string(str(events))})"  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string
    return _copy(connection, query, target, group_size)


def rule_rows(parts: list[PartRecord], rulesets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per ruleset entry that matched anywhere in the run, its counts summed over parts.

    Variants of one rule are separate entries with their own title and hits;
    ``key`` groups them, as the run summary does.
    """
    totals: dict[int, dict[str, int]] = {}
    for record in parts:
        for rule_idx, counts in record.rules.items():
            total = totals.setdefault(rule_idx, dict.fromkeys(counts, 0))
            for name, value in counts.items():
                total[name] += value
    rows = []
    for rule_idx in sorted(totals):
        rule = rulesets[rule_idx]
        tags = _strings(rule.get("tags"))
        level = str(rule.get("level") or "unknown")
        rows.append({
            "rule_idx": rule_idx,
            "key": rule_key(rule),
            "id": str(rule.get("id") or ""),
            "title": str(rule.get("title") or "Unnamed Rule"),
            "level": level,
            "level_rank": RULE_LEVELS.index(level) if level in RULE_LEVELS else -1,
            "description": str(rule.get("description") or ""),
            "falsepositives": _strings(rule.get("falsepositives")),
            "tags": tags,
            "tactics": extract_attack_tactics(tags),
            "techniques": extract_attack_techniques(tags),
            "sigmafile": str(rule.get("filename") or ""),
            "result_type": "correlation" if is_correlation_plan_rule(rule) else "match",
            **totals[rule_idx],
        })
    return rows


def write_rules(connection: duckdb.DuckDBPyConnection, work: Path, rows: list[dict[str, Any]], *,
                group_size: int = ROW_GROUP_SIZE) -> Path:
    target = work / "rules.parquet"
    if not rows:
        return _copy(connection, _empty(RULE_COLUMNS), target, group_size)
    source = work / "rules.ndjson"
    source.write_bytes(b"".join(orjson.dumps(row) + b"\n" for row in rows))
    names = ", ".join(sql_identifier(name) for name in RULE_COLUMNS)
    query = f"SELECT {names} FROM read_json({sql_string(str(source))}, format = 'newline_delimited', columns = {_struct(RULE_COLUMNS)})"  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string
    return _copy(connection, query, target, group_size)


def write_hits(connection: duckdb.DuckDBPyConnection, work: Path, parts: list[PartRecord], *,
               group_size: int = ROW_GROUP_SIZE) -> Path:
    target = work / "hits.parquet"
    files = [record.hits_file for record in parts if record.hits_file]
    if not files:
        return _copy(connection, _empty(HIT_COLUMNS), target, group_size)
    source = (f"read_csv({_paths(files)}, header = false, delim = ',', auto_detect = false, "
              f"columns = {_struct(HIT_SPOOL_COLUMNS)})")
    # A correlation's evidence and the rule's own match can name one event twice.
    query = f"SELECT DISTINCT rule_idx, CAST(part AS BIGINT) * {UID_FACTOR} + rid AS _zl_uid FROM {source} ORDER BY rule_idx, _zl_uid"  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string
    connection.execute("SET preserve_insertion_order = false")
    try:
        return _copy(connection, query, target, group_size)
    finally:
        with contextlib.suppress(duckdb.Error):
            connection.execute("SET preserve_insertion_order = true")


def write_alerts(connection: duckdb.DuckDBPyConnection, work: Path, parts: list[PartRecord], *,
                 group_size: int = ROW_GROUP_SIZE) -> dict[str, Path]:
    alerts, links = work / "alerts.parquet", work / "alert_events.parquet"
    files = [record.alerts_file for record in parts if record.alerts_file]
    if not files:
        return {"alerts": _copy(connection, _empty(ALERT_COLUMNS), alerts, group_size),
                "alert_events": _copy(connection, _empty(ALERT_EVENT_COLUMNS), links, group_size)}
    spool_query = f"CREATE TEMP TABLE alert_spool AS SELECT CAST(row_number() OVER (ORDER BY part, seq) - 1 AS INTEGER) AS alert_idx, * FROM read_json({_paths(files)}, format = 'newline_delimited', columns = {_struct(ALERT_SPOOL_COLUMNS)})"  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string
    connection.execute(spool_query)
    _copy(connection, "SELECT alert_idx, rule_idx, part AS _zl_part, alert_id, group_keys, "
                      "make_timestamp(occurrence_us) AS occurrence_time, make_timestamp(window_start_us) AS window_start, "
                      "make_timestamp(window_end_us) AS window_end, metric_name, metric_value, event_count, "
                      "child_alert_ids FROM alert_spool ORDER BY alert_idx", alerts, group_size)
    link_query = f"SELECT alert_idx, CAST(part AS BIGINT) * {UID_FACTOR} + rid AS _zl_uid, CAST(ord AS INTEGER) AS ord FROM (SELECT alert_idx, part, unnest(rids) AS rid, generate_subscripts(rids, 1) AS ord FROM alert_spool) ORDER BY alert_idx, ord"  # noqa: S608 -- names and paths are quoted by sql_identifier/sql_string
    _copy(connection, link_query, links, group_size)
    return {"alerts": alerts, "alert_events": links}


def _some(names: list[str]) -> str:
    return ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")


def build_manifest(*, parts: list[PartRecord], columns: list[Column], run: RunInfo, time_field: str,
                   failed_sources: list[str], totals: dict[str, int],
                   extra_warnings: list[str] | None = None) -> dict[str, Any]:
    canonical = {column.key: column.name for column in columns}
    time_key = ascii_lower(time_field)
    families: dict[tuple[str | None, str | None], set[str]] = {}
    for record in parts:
        for family in record.families:
            families.setdefault((family["channel"], family["eventid"]), set()).update(family["keys"])
    unparsed = sum(record.time.get("unparsed", 0) for record in parts)
    timeless = [source for record in parts if record.events and record.time.get("column") is None
                for source in record.sources]
    # A part without the time column counts every event as missing; it is
    # reported once, as timeless, instead.
    missing = sum(record.time.get("missing", 0) for record in parts if record.time.get("column") is not None)
    unlinked = sum(counts.get("unlinked", 0) for record in parts for counts in record.rules.values())
    unreadable = [source for record in parts for source in record.unreadable]
    warnings = []
    # Whoever opens the package may not have run Zircolite; without these, a narrowed run's
    # detections read as complete.
    if run.limit != DEFAULT_LIMIT:
        warnings.append(f"--limit {run.limit:,}: rules matching more than {run.limit:,} events per database "
                        "(alerts, for a correlation rule) are left out, as they are from the detections output")
    if run.after is not None and run.before is not None and (run.after, run.before) != (DEFAULT_AFTER, DEFAULT_BEFORE):
        warnings.append(f"--after/--before: only events from {run.after} to {run.before} were read; "
                        "events without a readable time were kept")
    if unparsed:
        warnings.append(f"{unparsed:,} event(s) have a {time_field} value that is not a time; "
                        "they are kept but have no place on the timeline")
    if missing:
        warnings.append(f"{missing:,} event(s) have no {time_field} value; "
                        "they are kept but have no place on the timeline")
    if timeless:
        warnings.append(f"{len(timeless):,} input(s) have no {time_field} field, so their events have no time: "
                        f"{_some(timeless)}")
    if unreadable:
        warnings.append(f"{len(unreadable):,} input(s) could be read only in part or not at all: {_some(unreadable)}")
    if unlinked:
        warnings.append(f"{unlinked:,} match(es) from custom SQL rules carry no event id and are not linked to events")
    if failed_sources:
        warnings.append(f"{len(failed_sources):,} input(s) failed to process and are not in this package")
    warnings.extend(extra_warnings or ())
    return {
        "format": PACKAGE_FORMAT,
        "zircolite": run.zircolite_version,
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run": {
            "mode": run.mode, "executor": run.executor, "time_field": time_field,
            "timestamp_format": run.timestamp_format, "event_filter": "off: --package keeps every event",
            "after": run.after, "before": run.before, "limit": run.limit, "rules_loaded": run.rules_loaded,
        },
        "tactics": list(TACTIC_ORDER),
        "levels": list(RULE_LEVELS),
        "totals": {"events": totals["events"], "parts": len(parts), "rules_matched": totals["rules"],
                   "hits": totals["hits"], "alerts": totals["alerts"]},
        "columns": [{"name": c.name, "key": c.key, "type": c.sql_type, "count": c.count} for c in columns],
        "families": [
            {"channel": channel, "eventid": eventid,
             "columns": sorted(canonical[key] for key in keys if key in canonical)}
            for (channel, eventid), keys in sorted(families.items(), key=lambda item: (item[0][0] or "", item[0][1] or ""))
        ],
        "parts": [
            {"part": record.part, "sources": record.sources, "events": record.events,
             "status": "partial" if record.unreadable else "complete", "unreadable": record.unreadable,
             "spellings": {c["key"]: c["name"] for c in record.columns
                           if c["key"] != time_key and c["name"] != canonical.get(c["key"])},
             "time": record.time}
            for record in parts
        ],
        "failed_sources": list(failed_sources),
        "warnings": warnings,
    }


def _count(connection: duckdb.DuckDBPyConnection, query: str, table: Path) -> int:
    row = connection.execute(query, [str(table)]).fetchone()
    if row is None:
        raise PackageError(f"duckdb returned no count for {table.name}")
    return int(row[0])


@dataclass(frozen=True)
class Viewer:
    directory: Path
    version: str
    copy: tuple[str, ...]
    wrap: tuple[str, ...]


def _file_names(value: Any, label: str, descriptor: Path) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(
            isinstance(name, str) and name and name == Path(name).name and name not in (".", "..")
            for name in value):
        raise PackageError(f"{descriptor}: {label} must list plain file names")
    return tuple(value)


def find_viewer() -> Viewer:
    """The packaged viewer, checked whole: a package built from half a viewer opens blank."""
    descriptor = bundled_asset("gui", "viewer", "viewer.json")
    try:
        meta = orjson.loads(descriptor.read_bytes())
    except (OSError, orjson.JSONDecodeError) as exc:
        raise PackageError(f"cannot read the viewer description {descriptor}: {exc}") from exc
    if not isinstance(meta, dict):
        raise PackageError(f"{descriptor} is not a viewer description")
    if meta.get("data_format") != PACKAGE_FORMAT:
        raise PackageError(
            f"{descriptor} reads package format {meta.get('data_format')!r}, but this Zircolite "
            f"writes format {PACKAGE_FORMAT}; rebuild the viewer")
    copy = _file_names(meta.get("copy"), "copy", descriptor)
    wrap = _file_names(meta.get("wrap"), "wrap", descriptor)
    if "index.html" not in copy:
        raise PackageError(f"{descriptor} does not ship index.html")
    missing = [name for name in (*copy, *wrap) if not (descriptor.parent / name).is_file()]
    if missing:
        raise PackageError(f"the viewer in {descriptor.parent} is missing {', '.join(missing)}")
    return Viewer(descriptor.parent, str(meta.get("version", "")), copy, wrap)


def _archive_date_time() -> tuple[int, int, int, int, int, int]:
    source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if source_date_epoch:
        return time.gmtime(int(source_date_epoch))[:6]
    return time.localtime(time.time())[:6]


def _chunk_payload(label: bytes, index: int, block: bytes) -> bytes:
    return b"".join((b"__zircolite.chunk(", label, b",", str(index).encode(), b',"', base64.b64encode(block), b'");\n'))


def _compress_chunk(label: bytes, index: int, block: bytes, level: int) -> tuple[int, int, bytes]:
    payload = _chunk_payload(label, index, block)
    compressor = zlib.compressobj(level, zlib.DEFLATED, -zlib.MAX_WBITS)
    compressed = compressor.compress(payload) + compressor.flush()
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return len(payload), crc, compressed


def _zip_info_for_raw(
    archive: zipfile.ZipFile,
    entry: str,
    *,
    file_size: int,
    compress_size: int,
    crc: int,
    header_offset: int,
    date_time: tuple[int, int, int, int, int, int] | None = None,
) -> tuple[zipfile.ZipInfo, bool]:
    zinfo = zipfile.ZipInfo(entry, date_time=date_time if date_time is not None else _archive_date_time())
    zinfo.flag_bits &= 0x800
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = (0o40775 << 16) | 0x10 if entry.endswith("/") else 0o600 << 16
    zinfo.file_size = file_size
    zinfo.compress_size = compress_size
    zinfo.CRC = crc
    zinfo.header_offset = header_offset
    local_zip64 = (
        file_size > zipfile.ZIP64_LIMIT
        or compress_size > zipfile.ZIP64_LIMIT
        or header_offset > zipfile.ZIP64_LIMIT
    )
    return zinfo, local_zip64


def _write_raw_deflate_entry(
    archive: zipfile.ZipFile,
    entry: str,
    file_size: int,
    crc: int,
    compressed: bytes,
    *,
    date_time: tuple[int, int, int, int, int, int] | None = None,
) -> zipfile.ZipInfo:
    fp = archive.fp
    if fp is None:
        raise ValueError("Attempt to write to ZIP archive that was already closed")
    if archive._writing:  # type: ignore[attr-defined]
        raise ValueError("Can't write to ZIP archive while an open writing handle exists.")
    with archive._lock:  # type: ignore[attr-defined]
        if archive._seekable:  # type: ignore[attr-defined]
            fp.seek(archive.start_dir)
        header_offset = fp.tell()
        zinfo, local_zip64 = _zip_info_for_raw(
            archive,
            entry,
            file_size=file_size,
            compress_size=len(compressed),
            crc=crc,
            header_offset=header_offset,
            date_time=date_time,
        )
        archive._writecheck(zinfo)  # type: ignore[attr-defined]
        archive._didModify = True  # type: ignore[attr-defined]
        fp.write(zinfo.FileHeader(local_zip64))
        fp.write(compressed)
        archive.start_dir = fp.tell()
        archive.filelist.append(zinfo)
        archive.NameToInfo[zinfo.filename] = zinfo
        return zinfo


def _wrap_sequential(
    archive: zipfile.ZipFile,
    source: Path,
    name: str,
    folder: str,
    kind: str,
    level: int,
    date_time: tuple[int, int, int, int, int, int],
    wrote: Callable[[int], None] | None,
) -> dict[str, Any]:
    digest = hashlib.sha256()
    chunks: list[str] = []
    size = 0
    label = orjson.dumps(name)
    with open(source, "rb") as handle:
        while block := handle.read(CHUNK_BYTES):
            if is_shutdown_requested():
                raise PackageError("interrupted")
            index = len(chunks)
            entry = f"{folder}/{name}.{index:04d}.js"
            payload_size, crc, compressed = _compress_chunk(label, index, block, level)
            _write_raw_deflate_entry(archive, entry, payload_size, crc, compressed, date_time=date_time)
            chunks.append(entry)
            digest.update(block)
            size += len(block)
            if wrote is not None:
                wrote(len(block))
    return {"name": name, "kind": kind, "bytes": size, "sha256": digest.hexdigest(), "chunks": chunks}


def _wrap_parallel(
    archive: zipfile.ZipFile,
    source: Path,
    name: str,
    folder: str,
    kind: str,
    level: int,
    max_workers: int,
    date_time: tuple[int, int, int, int, int, int],
    wrote: Callable[[int], None] | None,
) -> dict[str, Any]:
    digest = hashlib.sha256()
    chunks: list[str] = []
    size = 0
    label = orjson.dumps(name)
    window = max_workers * 2
    pending: deque[tuple[str, int, Future[tuple[int, int, bytes]]]] = deque()
    with open(source, "rb") as handle, ThreadPoolExecutor(max_workers=max_workers) as pool:
        next_index = 0
        eof = False

        def submit_until_full() -> None:
            nonlocal next_index, eof
            while not eof and len(pending) < window:
                if is_shutdown_requested():
                    raise PackageError("interrupted")
                block = handle.read(CHUNK_BYTES)
                if not block:
                    eof = True
                    return
                index = next_index
                next_index += 1
                entry = f"{folder}/{name}.{index:04d}.js"
                digest.update(block)
                pending.append((entry, len(block), pool.submit(_compress_chunk, label, index, block, level)))

        try:
            submit_until_full()
            while pending:
                if is_shutdown_requested():
                    raise PackageError("interrupted")
                entry, raw_len, future = pending.popleft()
                payload_size, crc, compressed = future.result()
                _write_raw_deflate_entry(archive, entry, payload_size, crc, compressed, date_time=date_time)
                chunks.append(entry)
                size += raw_len
                if wrote is not None:
                    wrote(raw_len)
                submit_until_full()
        except BaseException:
            for _, _, future in pending:
                future.cancel()
            raise
    return {"name": name, "kind": kind, "bytes": size, "sha256": digest.hexdigest(), "chunks": chunks}


def _wrap(archive: zipfile.ZipFile, source: Path, name: str, folder: str, kind: str,
          wrote: Callable[[int], None] | None = None) -> dict[str, Any]:
    """Write ``source`` into the archive as ``__zircolite.chunk`` scripts."""
    file_size = source.stat().st_size
    if file_size == 0:
        return {"name": name, "kind": kind, "bytes": 0, "sha256": hashlib.sha256().hexdigest(), "chunks": []}
    total_chunks = (file_size + CHUNK_BYTES - 1) // CHUNK_BYTES
    max_workers = min(4, usable_cpus())
    level = DATA_ZIP_LEVEL if archive.compresslevel is None else archive.compresslevel
    date_time = _archive_date_time()
    if total_chunks <= 1 or max_workers <= 1:
        return _wrap_sequential(archive, source, name, folder, kind, level, date_time, wrote)
    return _wrap_parallel(archive, source, name, folder, kind, level, max_workers, date_time, wrote)


def _write_wrapped(source: Path, name: str, folder: str, kind: str,
                   write: Callable[[str, bytes], None], wrote: Callable[[int], None] | None = None) -> dict[str, Any]:
    """``wrote`` is told the size of each chunk once it is written."""
    digest = hashlib.sha256()
    chunks: list[str] = []
    size = 0
    label = orjson.dumps(name)
    with open(source, "rb") as handle:
        while block := handle.read(CHUNK_BYTES):
            if is_shutdown_requested():
                raise PackageError("interrupted")
            index = len(chunks)
            entry = f"{folder}/{name}.{index:04d}.js"
            write(entry, _chunk_payload(label, index, block))
            chunks.append(entry)
            digest.update(block)
            size += len(block)
            if wrote is not None:
                wrote(len(block))
    return {"name": name, "kind": kind, "bytes": size, "sha256": digest.hexdigest(), "chunks": chunks}


def _fresh_name(directory: Path) -> Path:
    while True:
        candidate = directory / f"zircolite-package-{random_suffix(4)}.zip"
        if not candidate.exists():
            return candidate


def write_package(viewer: Viewer, data: PackageData, destination: Path, work: Path, *,
                  cache_directory: Path | None = None, progress: Reporter | None = None,
                  cleanup_spools: bool = False) -> Path:
    """Write the zip beside the spool, then move it into place under a fresh name.

    The spool lives in the destination directory, so the move is a rename: a
    failed write leaves no half package where the user looks for one.
    """
    temporary = work / "package.zip"
    entries = {name: (viewer.directory / name).read_bytes() for name in viewer.copy}
    files = [_write_wrapped(viewer.directory / name, name, "assets", "engine", entries.__setitem__)
             for name in viewer.wrap]
    entries["README.txt"] = README_TEXT.encode()
    descriptor = viewer.directory / "viewer.json"
    context = orjson.dumps([PACKAGE_FORMAT, CHUNK_BYTES, viewer.version, viewer.copy, viewer.wrap])
    if descriptor.is_file():
        context += descriptor.read_bytes()
    prepare_archive(temporary, entries, context=context, cache_directory=cache_directory)
    del entries
    wrapped = [(table, "data") for table in DATA_TABLES]
    if "explore" in data.tables:
        wrapped.append(("explore", "data"))
    if "text" in data.tables:
        wrapped.append(("text", "index"))
    total = sum(data.tables[table].stat().st_size for table, _ in wrapped)
    done = 0

    def wrote(size: int) -> None:
        nonlocal done
        done += size
        if progress is not None:
            progress("Writing the package", done, total)

    with zipfile.ZipFile(temporary, "a", compression=zipfile.ZIP_DEFLATED, compresslevel=DATA_ZIP_LEVEL) as archive:
        for table, kind in wrapped:
            if is_shutdown_requested():
                raise PackageError("interrupted")
            source = data.tables[table]
            files.append(_wrap(archive, source, f"{table}.parquet", "data", kind, wrote))
            if cleanup_spools:
                with contextlib.suppress(OSError):
                    source.unlink()
        manifest = orjson.dumps({**data.manifest, "viewer": viewer.version, "files": files})
        archive.writestr("data/manifest.js", b"__zircolite.manifest(" + manifest + b");\n")
    target = _fresh_name(destination)
    os.replace(temporary, target)
    return target


class PackageBuilder:
    """Turns the spooled parts of a run into Parquet tables and a manifest."""

    def __init__(self, spool: PackageSpool, *, logger: logging.Logger | None = None,
                 cache_directory: Path | None = None, explore_index: bool = False) -> None:
        self.spool = spool
        self.explore_index = explore_index
        self.cache_directory = cache_directory
        self.logger = logger or logging.getLogger(__name__)
        self.work = Path(spool.directory) / "build"

    def build_data(self, *, parts: list[PartRecord], rulesets: list[dict[str, Any]], run: RunInfo,
                   failed_sources: list[str], expected_events: int, progress: Reporter | None = None,
                   cleanup_spools: bool = False) -> PackageData:
        """``expected_events`` is what the run ingested: a package holds every event or is not written."""
        parts = sorted(parts, key=lambda record: record.part)
        for previous, record in pairwise(parts):
            if previous.part == record.part:
                raise PackageError(f"part {record.part} was spooled twice; each working database is one part")
        spooled = sum(record.events for record in parts)
        if spooled != expected_events:
            raise PackageError(f"the spooled parts hold {spooled:,} events where the run ingested {expected_events:,}")
        self.work.mkdir(parents=True, exist_ok=True)
        columns = merge_columns(parts, self.spool.time_field)
        group_size = row_group_size(len(columns) + len(EVENT_COLUMNS))
        notes: list[str] = []
        connection = duckdb.connect(":memory:", config={**_duckdb_settings(), "temp_directory": str(self.work / "duckdb")})
        try:
            if progress is not None:
                connection.execute("SET enable_progress_bar = true")
                connection.execute("SET enable_progress_bar_print = false")
            with _watched(connection, progress, "Writing the events"):
                events = write_events(connection, self.work, parts, columns, group_size=group_size)
            if cleanup_spools:
                for record in parts:
                    for path in record.event_files:
                        with contextlib.suppress(OSError):
                            Path(path).unlink()
            with _watched(connection, progress, "Writing the detections"):
                rules = write_rules(connection, self.work, rule_rows(parts, rulesets), group_size=group_size)
                hits = write_hits(connection, self.work, parts, group_size=group_size)
                if cleanup_spools:
                    for record in parts:
                        if record.hits_file:
                            with contextlib.suppress(OSError):
                                Path(record.hits_file).unlink()
                alerts = write_alerts(connection, self.work, parts, group_size=group_size)
                if cleanup_spools:
                    for record in parts:
                        if record.alerts_file:
                            with contextlib.suppress(OSError):
                                Path(record.alerts_file).unlink()
                tables = {"events": events, "rules": rules, "hits": hits, **alerts}
            size = tables["events"].stat().st_size
            if size > EVENTS_PARQUET_LIMIT:
                raise PackageError(
                    f"the events take {size / 2**20:,.0f} MiB, more than the {EVENTS_PARQUET_LIMIT // 2**20:,} MiB "
                    "a browser can hold; narrow the run with --after/--before or -s")
            with _watched(connection, progress, "Writing the full-text index"):
                text = write_text(connection, self.work, tables["events"], columns, group_size=group_size)
            if self.explore_index:
                with _watched(connection, progress, "Writing the Explore index"):
                    explore = write_explore(connection, self.work, events, columns, group_size=group_size)
                if explore.stat().st_size > EXPLORE_PARQUET_LIMIT:
                    explore.unlink()
                    notes.append("The Explore index exceeds the browser size limit. Explore reads the events table.")
                else:
                    tables["explore"] = explore
            totals = {name: _count(connection, "SELECT count(*) FROM read_parquet(?)", tables[name])
                      for name in ("events", "hits", "alerts")}
            # Counted like the run summary, which collapses a rule's variants into one.
            totals["rules"] = _count(connection, "SELECT count(DISTINCT key) FROM read_parquet(?)", tables["rules"])
        except duckdb.Error as exc:
            raise PackageError(f"duckdb could not write the package data: {exc}") from exc
        finally:
            connection.close()
        expected = sum(record.events for record in parts)
        if totals["events"] != expected:
            raise PackageError(f"the events table holds {totals['events']:,} events where the spool held {expected:,}")
        text_size = text.stat().st_size
        if text_size > TEXT_PARQUET_LIMIT:
            text.unlink()
            notes.append("Full-text search reads every field of every event: the full-text index "
                         f"({text_size / 2**20:,.0f} MiB) is larger than a browser can hold, "
                         "so a bare-word search scans the events instead")
        else:
            tables["text"] = text
        manifest = build_manifest(parts=parts, columns=columns, run=run, time_field=self.spool.time_field,
                                  failed_sources=failed_sources, totals=totals, extra_warnings=notes)
        return PackageData(tables=tables, manifest=manifest)

    def build(self, *, viewer: Viewer, parts: list[PartRecord], rulesets: list[dict[str, Any]], run: RunInfo,
              failed_sources: list[str], expected_events: int, destination: Path,
              progress: Reporter | None = None, cleanup_spools: bool = False) -> Path:
        """``progress`` is told each step: duckdb's estimate while it writes Parquet, then the zip's bytes."""
        data = self.build_data(parts=parts, rulesets=rulesets, run=run, failed_sources=failed_sources,
                               expected_events=expected_events, progress=progress, cleanup_spools=cleanup_spools)
        return write_package(viewer, data, destination, self.work, cache_directory=self.cache_directory,
                             progress=progress, cleanup_spools=cleanup_spools)
