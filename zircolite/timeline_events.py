"""Join reported rule hits to the original records of one working database."""

import logging
import os
import sqlite3
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any

from ._json import loads
from .console import LEVEL_PRIORITY
from .fulltext import FIELD
from .package_spool import (
    ascii_lower,
    json_value,
    quoted_name,
    row_spellings,
    rowid_keyed,
    rule_position,
)
from .progress import Reporter
from .timeline import (
    Renderer,
    SortedRuns,
    TimelineError,
    TimelinePartRecord,
    TimelineSpool,
    rule_metadata,
)

_PART_ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, TimelineError)
_MEMORY_HIT_LIMIT = 50_000
_EMPTY_RULES: list[dict] = []
_PROGRESS_EVENTS = 4096
_EVIDENCE_BATCH = 900


def _event_key(event: dict) -> int | None:
    """The physical row ID carried in a logs row, as a SQLite integer or decimal text."""
    value = event.get("row_id")
    if value is None:
        value = next((v for k, v in event.items() if ascii_lower(k) == "row_id"), None)
    if isinstance(value, str) and len(value) <= 20:
        digits = value.removeprefix("-")
        if digits.isascii() and digits.isdigit():
            value = int(value)
    return value if type(value) is int and -(1 << 63) <= value < (1 << 63) else None


@lru_cache(maxsize=128)
def _renames(text: str) -> dict[str, str]:
    return {ascii_lower(name): name for name in loads(text)}


@lru_cache(maxsize=256)
def _renamed_names(text: str, names: tuple[str, ...], time_field: str) -> tuple[str, ...]:
    renamed = _renames(text)
    return tuple(renamed.get(ascii_lower(name), name) if name != time_field else name for name in names)


class AllEventsPart:
    """Keep annotations on disk while rules run, then render the logs table in one pass."""

    def __init__(self, spool: TimelineSpool, connection: sqlite3.Connection, sources: list[str], *,
                 locate: Callable[[int], tuple[str, int]] | None = None,
                 current_rule: Callable[[], int] | None = None):
        self._db = connection
        self._spool = spool
        self._source = sources[0] if sources else ""
        self._locate = locate
        self._current_rule = current_rule
        self._runs = SortedRuns(spool.directory)
        self._rules: dict[int, dict] = {}
        self._record = TimelinePartRecord(runs=[], rows=0)
        self._error: Exception | None = None
        self._path: Path | None = None
        self._index: sqlite3.Connection | None = None
        self._hits: dict[int, set[int]] | None = {}
        self._dup_counts: dict[tuple[int, int], int] = {}
        self._hit_count = 0
        self._hit_limit = _MEMORY_HIT_LIMIT
        try:
            self._render = Renderer(spool)
            columns = [row[1] for row in connection.execute("PRAGMA table_info(logs)")]
            if not columns:
                raise TimelineError("the database has no logs table")
            self._columns = [name for name in columns if ascii_lower(name) not in {"row_id", FIELD}]
            self._keyed = any(ascii_lower(name) == "row_id" for name in columns) and (
                rowid_keyed(connection) or connection.execute(
                    "SELECT count(*) = count(DISTINCT row_id) "
                    "AND count(*) = count(CASE WHEN typeof(row_id) = 'integer' THEN 1 END) FROM logs"
                ).fetchone()[0]
            )
            if not self._keyed and connection.execute("SELECT 1 FROM logs LIMIT 1").fetchone():
                logging.getLogger(__name__).warning("%s: logs has no unique integer row_id. "
                                                     "Timeline event linkage is unavailable.", self._source)
            # Fail early into _error rather than waiting until flush when the spool directory is missing.
            if not os.path.isdir(spool.directory):
                raise FileNotFoundError(f"timeline spool directory does not exist: {spool.directory}")
            if not os.access(spool.directory, os.W_OK):
                raise PermissionError(f"timeline spool directory is not writable: {spool.directory}")
        except _PART_ERRORS as exc:
            self._error = exc

    def _open_index(self) -> sqlite3.Connection:
        fd, path = tempfile.mkstemp(dir=self._spool.directory, prefix="timeline-hits-", suffix=".sqlite")
        self._path = Path(path)
        os.close(fd)
        index = sqlite3.connect(path)
        self._index = index
        try:
            # The index is disposable and private to this part's single writer.
            index.execute("PRAGMA journal_mode=OFF")
            index.execute("PRAGMA synchronous=OFF")
            index.execute("PRAGMA locking_mode=EXCLUSIVE")
            index.execute("PRAGMA temp_store=MEMORY")
            index.execute("PRAGMA cache_size=-16384")
            index.execute("CREATE TABLE hits (row_id INTEGER, rule INTEGER, occurrences INTEGER, "
                          "PRIMARY KEY(row_id, rule)) WITHOUT ROWID")
        except BaseException:
            self._close_index()
            raise
        return index

    def _spill_hits(self) -> sqlite3.Connection:
        index = self._open_index()
        if self._hits:
            dup_counts = self._dup_counts
            index.executemany(
                "INSERT INTO hits VALUES (?, ?, ?)",
                ((key, pos, dup_counts.get((key, pos), 1))
                 for key, positions in self._hits.items() for pos in positions),
            )
            self._hits = None
            dup_counts.clear()
        return index

    def _location(self, key: int) -> tuple[str, int]:
        return self._locate(key) if self._locate is not None else (self._source, key)

    def sink(self, result: dict[str, Any]) -> None:
        if self._error is not None:
            return
        try:
            position = (self._current_rule() if self._current_rule is not None
                        else rule_position(self._spool.rule_keys, result))
            if position is None:
                raise TimelineError(f"a timeline result names an unloaded rule {result.get('title')!r}")
            rule = self._rules[position] = rule_metadata(result)
            matches = result.get("matches") or ()
            if result.get("result_type") == "correlation":
                for alert in matches:
                    self._alert(alert, rule)
            elif self._index is not None:
                self._index.executemany(
                    "INSERT INTO hits VALUES (?, ?, 1) ON CONFLICT(row_id, rule) DO UPDATE "
                    "SET occurrences = occurrences + 1",
                    self._hit_pairs(position, matches))
            elif self._hits is None:
                raise TimelineError("timeline part is closed")
            else:
                hits = self._hits
                dup_counts = self._dup_counts
                hit_count = self._hit_count
                limit = self._hit_limit
                pair_iter = self._hit_pairs(position, matches)
                for key, pos in pair_iter:
                    bucket = hits.get(key)
                    if bucket is None:
                        hits[key] = {pos}
                        hit_count += 1
                    elif pos not in bucket:
                        bucket.add(pos)
                        hit_count += 1
                    else:
                        dup_key = (key, pos)
                        dup_counts[dup_key] = dup_counts.get(dup_key, 1) + 1
                    if hit_count > limit:
                        self._hit_count = hit_count
                        index = self._spill_hits()
                        index.executemany(
                            "INSERT INTO hits VALUES (?, ?, 1) ON CONFLICT(row_id, rule) DO UPDATE "
                            "SET occurrences = occurrences + 1",
                            pair_iter)
                        break
                else:
                    self._hit_count = hit_count
        except _PART_ERRORS as exc:
            # A timeline write failure must reach finish() without stopping the rule loop.
            self._error = exc

    def _hit_pairs(self, position: int, matches: Iterable[dict]) -> Iterator[tuple[int, int]]:
        for match in matches:
            key = _event_key(match) if self._keyed else None
            if key is None:
                self._record.unlinked += 1
            else:
                yield key, position

    def _alert(self, alert: dict, rule: dict) -> None:
        evidence = {e["event_id"]: e.get("event") for e in json_value(alert.get("evidence")) or ()
                    if isinstance(e, dict) and isinstance(e.get("event_id"), str)
                    and ascii_lower(str(e.get("source_table"))) == "logs"}
        candidates: list[int | None] = []
        lookup_keys: list[int] = []
        for identity in json_value(alert.get("event_ids")) or ():
            # The plan's identity may be any event field. Only the physical row ID
            # in the reported logs evidence identifies the row in this database.
            event = evidence.get(identity) if isinstance(identity, str) else None
            key = _event_key(event) if self._keyed and isinstance(event, dict) else None
            candidates.append(key)
            if key is not None:
                lookup_keys.append(key)
        existing: set[int] = set()
        if lookup_keys:
            unique_keys = list(dict.fromkeys(lookup_keys))
            for offset in range(0, len(unique_keys), _EVIDENCE_BATCH):
                chunk = unique_keys[offset:offset + _EVIDENCE_BATCH]
                placeholders = ",".join("?" * len(chunk))
                existing.update(
                    row[0] for row in self._db.execute(
                        f"SELECT row_id FROM logs WHERE row_id IN ({placeholders})", chunk  # noqa: S608
                    )
                )
        refs: list[str | None] = []
        first_source = None
        for key in candidates:
            if key is None or key not in existing:
                self._record.unresolved += 1
                refs.append(None)
            else:
                source, ordinal = self._location(key)
                refs.append(f"{source}#{ordinal}")
                if first_source is None:
                    first_source = source
        if first_source is None:
            # A unified database holds several files, and no evidence ties the alert to one of them.
            first_source = self._source if self._locate is None else ""
        line = self._render.all_alert(alert, rule, first_source, refs, self._record.correlations)
        self._runs.add(line)
        self._record.correlations += 1

    def _events(self) -> Iterator[tuple[int, dict]]:
        key_column = "row_id" if self._keyed else "NULL"
        columns = [key_column, *(quoted_name(name) for name in self._columns)]
        ordering = "ORDER BY row_id" if self._keyed else "NOT INDEXED"
        statement = f"SELECT {', '.join(columns)} FROM logs {ordering}"  # noqa: S608 -- identifiers quoted above
        time_field = self._spool.time_field
        time_key = ascii_lower(time_field) if time_field else None
        names = tuple(time_field if ascii_lower(name) == time_key else name for name in self._columns)
        # The spelling side table is ordered on row_id too. Advance both cursors
        # together instead of loading every row which needs a spelling override.
        with closing(row_spellings(self._db)) as spelled, closing(self._db.execute(statement)) as rows:
            pending = next(spelled, None) if self._keyed else None
            for number, values in enumerate(rows, 1):
                key = values[0] if self._keyed else number
                while pending is not None and pending[0] < key:
                    pending = next(spelled, None)
                row_names = _renamed_names(pending[1], names, time_field) if (pending is not None and pending[0] == key) else names
                row = {name: value.hex() if value.__class__ is bytes else value
                       for name, value in zip(row_names, islice(values, 1, None), strict=True) if value is not None}
                yield key, row

    def _render_events(self, report: Reporter | None = None) -> None:
        if self._index is None and self._hits is None:
            raise TimelineError("timeline part is closed")
        record = self._record
        wants_event_ref = "EventRef" in self._spool.columns
        priority = {pos: (LEVEL_PRIORITY.get(str(rule["Level"]).lower(), 5), pos)
                    for pos, rule in self._rules.items()}
        total = self._db.execute("SELECT COUNT(*) FROM logs").fetchone()[0] if report is not None else 0
        if report is not None:
            report("timeline", 0, total)
        if self._index is not None:
            with closing(self._index.execute("SELECT row_id, rule, occurrences FROM hits ORDER BY row_id, rule")) as hits:
                pending = next(hits, None)
                for key, row in self._events():
                    matches: list[int] = []
                    while pending is not None and pending[0] <= key:
                        if pending[0] == key:
                            matches.append(pending[1])
                        else:
                            record.unlinked += pending[2]
                        pending = next(hits, None)
                    if not matches:
                        rules = _EMPTY_RULES
                    elif len(matches) == 1:
                        rules = [self._rules[matches[0]]]
                    else:
                        rules = [self._rules[pos] for pos in sorted(matches, key=priority.__getitem__)]
                    source, ordinal = self._location(key)
                    event_ref = f"{source}#{ordinal}" if wants_event_ref else ""
                    self._runs.add(self._render.all_event(row, rules, source, event_ref, ordinal))
                    record.events += 1
                    if rules:
                        record.matched_events += 1
                        record.direct_matches += len(rules)
                    if report is not None and not record.events % _PROGRESS_EVENTS:
                        report("timeline", record.events, total)
                if pending is not None:
                    record.unlinked += pending[2] + sum(row[2] for row in hits)
        else:
            hits_map = self._hits or {}
            dup_counts = self._dup_counts
            ordered_keys = sorted(hits_map)
            hit_idx = 0
            hit_len = len(ordered_keys)
            pending_key = ordered_keys[0] if hit_len else None
            for key, row in self._events():
                while pending_key is not None and pending_key < key:
                    record.unlinked += sum(dup_counts.get((pending_key, pos), 1) for pos in hits_map[pending_key])
                    hit_idx += 1
                    pending_key = ordered_keys[hit_idx] if hit_idx < hit_len else None
                if pending_key == key:
                    matched_set = hits_map[pending_key]
                    if len(matched_set) == 1:
                        rules = [self._rules[next(iter(matched_set))]]
                    else:
                        rules = [self._rules[pos] for pos in sorted(matched_set, key=priority.__getitem__)]
                    hit_idx += 1
                    pending_key = ordered_keys[hit_idx] if hit_idx < hit_len else None
                else:
                    rules = _EMPTY_RULES
                source, ordinal = self._location(key)
                event_ref = f"{source}#{ordinal}" if wants_event_ref else ""
                self._runs.add(self._render.all_event(row, rules, source, event_ref, ordinal))
                record.events += 1
                if rules:
                    record.matched_events += 1
                    record.direct_matches += len(rules)
                if report is not None and not record.events % _PROGRESS_EVENTS:
                    report("timeline", record.events, total)
            while hit_idx < hit_len:
                unvisited = ordered_keys[hit_idx]
                record.unlinked += sum(dup_counts.get((unvisited, pos), 1) for pos in hits_map[unvisited])
                hit_idx += 1
        if report is not None:
            report("timeline", record.events, total)

    def finish(self, report: Reporter | None = None) -> TimelinePartRecord:
        try:
            if self._error is not None:
                raise TimelineError(str(self._error)) from self._error
            self._render_events(report=report)
            self._runs.flush()
            self._close_index()
            record = self._record
            record.rows = record.events + record.correlations
            record.runs = list(self._runs.paths)
            return record
        except _PART_ERRORS as exc:
            self.discard()
            raise TimelineError(str(exc)) from exc

    def _close_index(self) -> None:
        self._hits = None
        self._dup_counts.clear()
        if self._index is not None:
            self._index.close()
            self._index = None
        if self._path is not None:
            self._path.unlink(missing_ok=True)
            self._path = None

    def discard(self) -> None:
        try:
            self._close_index()
        finally:
            self._runs.discard()
