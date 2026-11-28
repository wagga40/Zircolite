"""Join reported rule hits to the original records of one working database."""

import logging
import os
import sqlite3
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from typing import Any

import orjson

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
from .timeline import (
    Renderer,
    SortedRuns,
    TimelineError,
    TimelinePartRecord,
    TimelineSpool,
    rule_metadata,
)

_PART_ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, TimelineError)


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
    return {ascii_lower(name): name for name in orjson.loads(text)}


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
            fd, path = tempfile.mkstemp(dir=spool.directory, prefix="timeline-hits-", suffix=".sqlite")
            self._path = Path(path)
            os.close(fd)
            self._index = sqlite3.connect(path)
            # The index is disposable and private to this part's single writer.
            self._index.execute("PRAGMA journal_mode=OFF")
            self._index.execute("CREATE TABLE hits (row_id INTEGER, rule INTEGER, occurrences INTEGER, "
                                "PRIMARY KEY(row_id, rule)) WITHOUT ROWID")
        except _PART_ERRORS as exc:
            self._error = exc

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
            else:
                if self._index is None:
                    raise TimelineError("timeline part is closed")
                self._index.executemany(
                    "INSERT INTO hits VALUES (?, ?, 1) ON CONFLICT(row_id, rule) DO UPDATE "
                    "SET occurrences = occurrences + 1",
                    self._hit_pairs(position, matches))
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
        refs: list[str | None] = []
        first_source = None
        for identity in json_value(alert.get("event_ids")) or ():
            # The plan's identity may be any event field. Only the physical row ID
            # in the reported logs evidence identifies the row in this database.
            event = evidence.get(identity) if isinstance(identity, str) else None
            key = _event_key(event) if self._keyed and isinstance(event, dict) else None
            if key is None or not self._db.execute("SELECT 1 FROM logs WHERE row_id = ?", (key,)).fetchone():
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
        names = [time_field if ascii_lower(name) == time_key else name for name in self._columns]
        # The spelling side table is ordered on row_id too. Advance both cursors
        # together instead of loading every row which needs a spelling override.
        with closing(row_spellings(self._db)) as spelled, closing(self._db.execute(statement)) as rows:
            pending = next(spelled, None) if self._keyed else None
            for number, values in enumerate(rows, 1):
                key = values[0] if self._keyed else number
                while pending is not None and pending[0] < key:
                    pending = next(spelled, None)
                row = {name: value.hex() if isinstance(value, bytes) else value
                       for name, value in zip(names, values[1:], strict=True) if value is not None}
                if pending is not None and pending[0] == key:
                    renamed = _renames(pending[1])
                    row = {renamed.get(ascii_lower(name), name) if name != time_field else name: value
                           for name, value in row.items()}
                yield key, row

    def _render_events(self) -> None:
        if self._index is None:
            raise TimelineError("timeline part is closed")
        record = self._record
        priority = {pos: (LEVEL_PRIORITY.get(str(rule["Level"]).lower(), 5), pos)
                    for pos, rule in self._rules.items()}
        with closing(self._index.execute("SELECT row_id, rule, occurrences FROM hits ORDER BY row_id, rule")) as hits:
            pending = next(hits, None)
            for key, row in self._events():
                matches = []
                while pending is not None and pending[0] <= key:
                    if pending[0] == key:
                        matches.append(pending[1])
                    else:
                        record.unlinked += pending[2]
                    pending = next(hits, None)
                rules = [self._rules[pos] for pos in sorted(matches, key=priority.__getitem__)]
                source, ordinal = self._location(key)
                self._runs.add(self._render.all_event(row, rules, source, f"{source}#{ordinal}", ordinal))
                record.events += 1
                if rules:
                    record.matched_events += 1
                    record.direct_matches += len(rules)
            if pending is not None:
                record.unlinked += pending[2] + sum(row[2] for row in hits)

    def finish(self) -> TimelinePartRecord:
        try:
            if self._error is not None:
                raise TimelineError(str(self._error)) from self._error
            self._render_events()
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
