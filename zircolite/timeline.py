"""Chronological CSV and JSONL timelines for detections and source events.

Rows are rendered where the event is. Each working database's results pass
through a :class:`TimelinePart` sink in the process that owns the database (a
worker, in parallel runs), which makes one line per match: a fixed-width sort
key, the source file and the finished row.
Each part sorts its lines as plain bytes, in runs of a bounded size; the main
process merges every run, drops duplicates and copies the rows into the CSV or
JSONL file (:func:`build_timeline`). Only finished rows cross process
boundaries, and the order comes from the key alone, never from the layout or the
worker that produced a row.

All-event lines instead break timestamp ties by row type, source path and source
ordinal. The merge streams every occurrence, including copies.

The detection key is ``<unparsed flag><instant><ruleset position><identity kind><identity>``.
Times sort first and unparseable ones last; the ruleset position orders the
rules matching one instant; the identity tells events apart and finds the copies
of one event.
"""

import difflib
import hashlib
import heapq
import itertools
import os
import re
import sys
import tempfile
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, BinaryIO

import orjson

from .attack import extract_attack_tactics, extract_attack_techniques
from .package_spool import (
    _EPOCH,
    _FIRST_US,
    RuleIndex,
    ascii_lower,
    rule_position,
    time_microseconds,
)
from .utils import _CSV_FORMULA_PREFIXES, safe_load, sanitize_value_for_csv

TIMELINE_FORMATS = {".csv": "csv", ".jsonl": "jsonl", ".ndjson": "jsonl"}
DEFAULT_TIMELINE = "timeline.csv"

COLUMNS = (
    "Timestamp", "Computer", "Channel", "EventID", "RecordID", "Level", "RuleTitle", "RuleID",
    "Tactics", "Techniques", "Details", "ExtraFields", "AllFields", "SourceFile",
    "RowType", "EventTitle", "MatchCount", "Matches", "EventRef", "EvidenceRefs",
    "EventCount", "WindowStart", "WindowEnd", "GroupKeys",
)
# Read from the event, through the field names the configuration lists for them.
ALIASED_COLUMNS = ("Computer", "Channel", "EventID", "RecordID")
SEPARATOR = " ¦ "

# What one part holds in memory before writing a sorted run: per worker, so small
PART_BUDGET = 16 * 1024 * 1024
MERGE_FAN_IN = 64
PROGRESS_LINES = 16_384

_NO_POSITION = 0xFFFFFFFF
_KEY_LENGTH = 1 + 16 + 8 + 1 + 32
_KIND_AT = 1 + 16 + 8
_RECORD, _CONTENT = "r", "c"
_RECORD_BYTE = ord(_RECORD)
_FIELD_COLUMN = re.compile(r"%([^%]+)%")
_LAYOUT_CACHE_LIMIT = 2048
_PROVIDER_CANDIDATES = ("Provider_Name", "ProviderName", "Provider", "EventSourceName")
_EVENT_TYPE_CANDIDATES = ("type", "event_type", "EventType")
# The primary key of a working database: it differs between layouts.
_INTERNAL = "row_id"
# Whole events and row IDs: what an alert is about, not what tells it apart.
_ALERT_BULK = frozenset({"evidence", "event_ids", "child_alert_ids"})
# Shown by Details itself, or by the Timestamp column.
_ALERT_SHOWN = frozenset({"result_type", "group_keys", "occurrence_time", "event_count",
                          "metric_name", "metric_value"})


class TimelineError(Exception):
    """A timeline the user asked for cannot be written faithfully."""


class TimelineConfigError(ValueError):
    """The timeline configuration cannot be used; the message names the key."""


class TimezoneError(ValueError):
    """A ``--timezone`` value that names no time zone."""


# The zone each instant falls in on this machine, daylight saving included
LOCAL = "local"
_OFFSET = re.compile(r"([+-])(\d{2}):?(\d{2})")


def resolve_timezone(name: str) -> tzinfo | str | None:
    """None for UTC, ``LOCAL``, or the zone: ``±HH:MM`` or an IANA name such as ``Europe/Paris``."""
    if name.upper() in ("UTC", "Z", "+00:00"):
        return None
    if name.lower() == LOCAL:
        return LOCAL
    offset = _OFFSET.fullmatch(name)
    if offset is not None:
        sign, hours, minutes = offset.groups()
        delta = timedelta(hours=int(hours), minutes=int(minutes))
        if delta >= timedelta(hours=24) or int(minutes) >= 60:
            raise TimezoneError(f"{name}: an offset runs from -23:59 to +23:59")
        if delta == timedelta(0):
            return None
        return timezone(-delta if sign == "-" else delta)
    import zoneinfo

    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError) as exc:
        if not zoneinfo.available_timezones():
            raise TimezoneError(f"{name}: this system has no time zone database; use UTC, local or an offset "
                                "such as +02:00, or install the tzdata package") from exc
        raise TimezoneError(f"{name}: no such time zone; use UTC, local, an offset such as +02:00 "
                            "or a name such as Europe/Paris") from exc


@dataclass(frozen=True)
class Layout:
    """The fields Details shows for the events whose ``when`` fields all hold one of the values."""

    # (field, accepted values), both folded to lower case
    when: tuple[tuple[str, frozenset[str]], ...]
    show: tuple[str, ...]
    title: str | None = None


@dataclass(frozen=True)
class Presentation:
    """What ``config/timeline.yaml`` says about columns, profiles and Details."""

    aliases: dict[str, tuple[str, ...]]
    profiles: dict[str, tuple[str, ...]]
    skip: frozenset[str]
    layouts: tuple[Layout, ...] = ()
    # field -> value -> what it means, field and value folded to lower case
    value_maps: dict[str, dict[str, str]] = field(default_factory=dict)


def load_presentation(path: str | Path) -> Presentation:
    import yaml

    try:
        with open(path, encoding="utf-8") as handle:
            raw = safe_load(handle)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise TimelineConfigError(f"{path}: {exc}") from exc
    return parse_presentation(raw, str(path))


def parse_presentation(raw: Any, source: str) -> Presentation:
    """Validate a timeline configuration, naming the first key that is wrong."""

    def fail(key: str, problem: str) -> TimelineConfigError:
        return TimelineConfigError(f"{source}: {key} {problem}")

    def mapping(value: Any, key: str, known: Iterable[str] | None = None) -> dict:
        if not isinstance(value, dict):
            raise fail(key, "must be a mapping")
        if known is not None:
            for name in value:
                if name not in known:
                    close = difflib.get_close_matches(str(name), [str(k) for k in known], n=1)
                    hint = f". Did you mean '{close[0]}'?" if close else ""
                    raise fail(f"{key}.{name}" if key else str(name), f"is not a timeline setting{hint}")
        return value

    def names(value: Any, key: str) -> tuple[str, ...]:
        if not isinstance(value, list) or not value:
            raise fail(key, "must be a non-empty list")
        for index, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                raise fail(f"{key}[{index}]", "must be a field name")
        return tuple(value)

    def scalar(value: Any) -> bool:
        return isinstance(value, (str, int, float)) and not isinstance(value, bool)

    document = mapping(raw, "", ("columns", "profiles", "details", "value_maps"))
    for section in ("columns", "profiles", "details"):
        if section not in document:
            raise fail(section, "is missing")

    columns = mapping(document["columns"], "columns", ALIASED_COLUMNS)
    aliases = {}
    for column in ALIASED_COLUMNS:
        if column not in columns:
            raise fail(f"columns.{column}", "is missing")
        aliases[column] = names(columns[column], f"columns.{column}")

    profiles: dict[str, tuple[str, ...]] = {}
    for name, entries in mapping(document["profiles"], "profiles").items():
        key = f"profiles.{name}"
        listed = names(entries, key)
        seen: set[str] = set()
        for index, entry in enumerate(listed):
            match = _FIELD_COLUMN.fullmatch(entry)
            if match is None and entry not in COLUMNS:
                close = difflib.get_close_matches(entry, COLUMNS, n=1)
                hint = f". Did you mean '{close[0]}'?" if close else ""
                raise fail(f"{key}[{index}]", f"is neither a column ({', '.join(COLUMNS)}) nor a %Field%{hint}")
            header = match.group(1) if match else entry
            if ascii_lower(header) in seen:
                raise fail(f"{key}[{index}]", f"repeats the column {header}")
            seen.add(ascii_lower(header))
        profiles[str(name)] = listed
    if not profiles:
        raise fail("profiles", "must name at least one profile")

    details = mapping(document["details"], "details", ("skip", "layouts"))
    skip = names(details.get("skip"), "details.skip") if "skip" in details else ()
    layouts = []
    listed_layouts = details.get("layouts", [])
    if not isinstance(listed_layouts, list):
        raise fail("details.layouts", "must be a list")
    for index, listed_layout in enumerate(listed_layouts):
        key = f"details.layouts[{index}]"
        layout = mapping(listed_layout, key, ("when", "show", "title"))
        when = mapping(layout.get("when"), f"{key}.when")
        if not when:
            raise fail(f"{key}.when", "must name at least one field")
        conditions = []
        for name, accepted in when.items():
            values = accepted if isinstance(accepted, list) else [accepted]
            if not values or not all(scalar(value) for value in values):
                raise fail(f"{key}.when.{name}", "must be a value or a list of values")
            conditions.append((ascii_lower(str(name)), frozenset(str(value).lower() for value in values)))
        title = layout.get("title")
        if "title" in layout and (not isinstance(title, str) or not title.strip()):
            raise fail(f"{key}.title", "must be non-empty text")
        layouts.append(Layout(when=tuple(sorted(conditions)), show=names(layout.get("show"), f"{key}.show"),
                              title=title))

    value_maps: dict[str, dict[str, str]] = {}
    for name, meanings in mapping(document.get("value_maps", {}), "value_maps").items():
        meanings = mapping(meanings, f"value_maps.{name}")
        for value, meaning in meanings.items():
            if not scalar(value) or not isinstance(meaning, str) or not meaning.strip():
                raise fail(f"value_maps.{name}.{value}", "must map a value to a text")
        value_maps[ascii_lower(str(name))] = {str(value).lower(): meaning for value, meaning in meanings.items()}
    return Presentation(aliases=aliases, profiles=profiles, skip=frozenset(ascii_lower(name) for name in skip),
                        layouts=tuple(layouts), value_maps=value_maps)


def all_scope_columns(columns: tuple[str, ...], profile_name: str, fmt: str) -> tuple[str, ...]:
    """Extend a profile with the columns needed to interpret all-scope rows."""
    required = ["RowType", "EventTitle", "MatchCount"]
    if fmt == "jsonl":
        required.append("Matches")
    if profile_name in ("standard", "full"):
        required.extend(("EventRef", "EvidenceRefs", "EventCount", "WindowStart", "WindowEnd", "GroupKeys",
                         "%OriginalLogfile%"))
    canonical = {name.strip("%").lower(): name for name in required}
    # A custom %RowType% would otherwise share a header with the required RowType.
    projected = [canonical.get(column.strip("%").lower(), column) for column in columns]
    return tuple(dict.fromkeys([*projected, *required]))


def timeline_format(destination: str) -> str | None:
    """``csv`` or ``jsonl`` for a destination, ``-`` being JSONL on stdout; None when unknown."""
    if destination == "-":
        return "jsonl"
    return TIMELINE_FORMATS.get(Path(destination).suffix.lower())


def format_instant(microseconds: int, zone: tzinfo | str | None = None) -> str:
    """ISO 8601 with microseconds and the offset ``zone`` has at that instant (UTC for None).

    An instant the platform cannot place in the local zone, such as one in
    year 1, is written in UTC: the offset printed with it keeps it exact.
    """
    moment = _EPOCH + timedelta(microseconds=microseconds)
    with suppress(OverflowError, OSError, ValueError):
        if isinstance(zone, tzinfo):
            moment = moment.astimezone(zone)
        elif zone == LOCAL:
            moment = moment.astimezone()
    return moment.isoformat(timespec="microseconds")


def _timestamp_text(raw: Any, instant: int | None, zone: tzinfo | str | None = None) -> str | None:
    """The Timestamp column: the instant in ISO 8601, or the value as it is when it is not a time.

    Windows writes UTC as ``2017-06-09T19:21:26.968669Z`` (or with a seventh
    digit), which already reads as the formatted instant once it has parsed:
    cutting it costs a tenth of formatting it again.
    """
    if instant is None:
        return None if raw is None else str(raw)
    if zone is None and raw.__class__ is str:
        length = len(raw)
        if length >= 20 and raw[4] == "-" and raw[7] == "-" and "0" <= raw[5] <= "1" and raw[10] == "T":
            if length in (27, 28) and raw[-1] == "Z" and raw[19] == ".":
                return raw[:26] + "+00:00"
            if length == 20 and raw[-1] == "Z":
                return raw[:19] + ".000000+00:00"
            if length == 32 and raw[19] == "." and raw[26:] == "+00:00":
                return raw
    return format_instant(instant, zone)


def _text(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return orjson.dumps(value, option=orjson.OPT_SORT_KEYS).decode()
    return str(value)


# Written as they are; lists and dicts are written as JSON, anything else with str()
_SCALARS = (str, int, float)


def _joined(pairs: Iterable[tuple[str, Any]]) -> str | None:
    text = SEPARATOR.join(f"{name}: {_text(value)}" for name, value in pairs if value is not None)
    return text or None


# The fields one Details or ExtraFields cell lists, and the value map of each
# (None for a cell whose fields have none, which takes the quicker path).
_Fields = tuple[tuple[str, ...], tuple[dict[str, str] | None, ...] | None]


def _pairs(row: dict[str, Any], fields: _Fields) -> str | None:
    """``Name: value ¦ Name: value``, a mapped value followed by what it means."""
    names, maps = fields
    # An empty value has nothing to show: listed, it would only add a bare "Name:".
    if maps is None:
        text = SEPARATOR.join([f"{name}: {value}" if value.__class__ in _SCALARS else f"{name}: {_text(value)}"
                               for name in names if (value := row[name]) is not None and value != ""])
        return text or None
    pairs = []
    for name, meanings in zip(names, maps, strict=True):
        value = row[name]
        if value is None or value == "":
            continue
        shown = value if value.__class__ is str else _text(value)
        meaning = meanings.get(shown.lower()) if meanings is not None else None
        pairs.append(f"{name}: {shown} ({meaning})" if meaning is not None else f"{name}: {shown}")
    return SEPARATOR.join(pairs) or None


def _lookup_folded(row: dict[str, Any], folded: dict[str, str], names: Iterable[str]) -> Any:
    for name in names:
        key = folded.get(ascii_lower(name))
        if key is not None and row[key] is not None:
            return row[key]
    return None


def _lookup(row: dict[str, Any], names: Iterable[str]) -> Any:
    """The value of the first of ``names`` the row carries, ignoring case: logs columns do."""
    folded = {ascii_lower(key): key for key in row}
    return _lookup_folded(row, folded, names)


def rank_sources(sources: Iterable[str]) -> dict[str, int]:
    """Assign order-isomorphic ranks to source strings by exact UTF-8 byte order."""
    unique = sorted({source for source in sources if source}, key=lambda s: s.encode("utf-8", "surrogatepass"))
    ranks = {"": 0}
    ranks.update((source, index) for index, source in enumerate(unique, 1))
    return ranks


def _identity(kind: str, text: str) -> str:
    return kind + hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).hexdigest()


def _csv_cell(value: Any) -> str:
    """One CSV field, defused and quoted.

    Quoted as the csv module's QUOTE_MINIMAL would, by hand: defusing has
    already turned line breaks into spaces, which leaves only the comma and
    the quote, and two scans in C cost a third of a csv.writer call per row.
    """
    if value is None:
        return "-"
    cls = value.__class__
    if cls is int and value >= 0:
        return str(value)
    if cls is str:
        text = value
        if "\r" in text:
            text = text.replace("\r\n", " ").replace("\r", " ")
        if "\n" in text:
            text = text.replace("\n", " ")
        if text and text[0] in _CSV_FORMULA_PREFIXES:
            text = "'" + text
    else:
        if isinstance(value, list):
            value = SEPARATOR.join(_text(item) for item in value)
        elif isinstance(value, dict):
            value = _joined(value.items()) or ""
        text = sanitize_value_for_csv(value)
    if '"' in text:
        return '"' + text.replace('"', '""') + '"'
    return f'"{text}"' if "," in text else text


def csv_header(headers: list[str]) -> bytes:
    return (",".join(_csv_cell(header) for header in headers) + "\r\n").encode("utf-8")


@dataclass
class TimelinePartRecord:
    """One finished part, as a worker returns it: plain data only."""

    runs: list[str]
    rows: int
    events: int = 0
    matched_events: int = 0
    direct_matches: int = 0
    correlations: int = 0
    unlinked: int = 0
    unresolved: int = 0


@dataclass
class TimelineSpool:
    """Where a run's timeline parts are spooled, and how every part renders a row.

    It reaches process workers inside the ProcessingContext payload, so it
    holds plain data only.
    """

    directory: str
    columns: tuple[str, ...]
    presentation: Presentation
    fmt: str = "csv"
    timezone: str = "UTC"
    time_field: str = "SystemTime"
    timestamp_format: str = "iso"
    rule_keys: RuleIndex = field(default_factory=dict)
    scope: str = "detections"
    # When non-empty, must cover every source written to this spool (including "").
    source_ranks: dict[str, int] = field(default_factory=dict)

    def open_part(self) -> "TimelinePart":
        return TimelinePart(self)

    @property
    def headers(self) -> list[str]:
        return [match.group(1) if (match := _FIELD_COLUMN.fullmatch(column)) else column
                for column in self.columns]


class _Plan:
    """Where a row with one set of field names finds each column: worked out once per set."""

    __slots__ = ("aliases", "all", "cells", "content", "details", "event_type", "fields", "folded",
                 "groups", "layout_caches", "provider", "record", "time")

    time: str | None
    aliases: dict[str, str | None]
    fields: dict[str, str | None]
    folded: dict[str, str]
    # Fields Details may list: none a column shows, none the skip list names
    details: tuple[str, ...]
    all: tuple[str, ...]
    content: tuple[tuple[str, str], ...]
    record: bool
    provider: tuple[str, ...]
    event_type: tuple[str, ...]
    # The layout groups this row can match: its own spelling of their fields
    groups: tuple[tuple[tuple[str, ...], dict[tuple[str, ...], int]], ...]
    layout_caches: tuple[dict[tuple[Any, ...], int | None], ...]
    # Details and ExtraFields per matching layout (None: no layout matched)
    cells: dict[int | None, tuple[_Fields, _Fields]]


def rule_metadata(result: dict[str, Any]) -> dict[str, Any]:
    """Display metadata shared by detections, event annotations and correlations."""
    tags = result.get("tags") or []
    return {
        "Level": result.get("rule_level", "unknown"),
        "RuleTitle": result.get("title"),
        "RuleID": result.get("id") or None,
        "Tactics": extract_attack_tactics(tags),
        "Techniques": extract_attack_techniques(tags),
    }


class Renderer:
    """Turns one rule result into finished timeline lines.

    Rows of one rule, or of one event type, carry the same field names, so
    what depends on the names alone is planned once per set of names.
    """

    PLANS = 4096

    def __init__(self, spool: TimelineSpool) -> None:
        self.spool = spool
        self.columns = spool.columns
        self.headers = spool.headers
        self.aliases = spool.presentation.aliases
        self.skip = spool.presentation.skip
        self.fields = {column: match.group(1) for column in spool.columns
                       if (match := _FIELD_COLUMN.fullmatch(column))}
        self.wants_details = "Details" in spool.columns
        self.wants_extra = "ExtraFields" in spool.columns
        self.wants_all = "AllFields" in spool.columns
        self.wants_event_title = "EventTitle" in spool.columns
        self.wants_matches = "Matches" in spool.columns
        self.wants_source_file = "SourceFile" in spool.columns
        self._header_columns = tuple(zip(self.headers, self.columns, strict=True))
        self.layouts = spool.presentation.layouts
        self.value_maps = spool.presentation.value_maps
        # Layouts testing the same fields share one index of their values; the
        # earliest layout an event matches in any of them is the one it gets.
        groups: dict[tuple[str, ...], dict[tuple[str, ...], int]] = {}
        for position, layout in enumerate(self.layouts):
            index = groups.setdefault(tuple(name for name, _ in layout.when), {})
            for values in itertools.product(*(sorted(accepted) for _, accepted in layout.when)):
                index.setdefault(values, position)
        self.layout_groups = tuple(groups.items())
        self.csv = spool.fmt == "csv"
        self.end = b"\r\n" if self.csv else b"\n"
        self.zone = resolve_timezone(spool.timezone)
        self._plans: dict[tuple[str, ...], _Plan] = {}
        self._source_ranks = spool.source_ranks
        self._use_ranks = bool(spool.source_ranks)
        self._locators: dict[str, str] = {}
        self._csv_source_cache: dict[str, str] = {}
        self._csv_title_cache: dict[str, str] = {}

    def lines(self, result: dict[str, Any]) -> Iterator[bytes]:
        position = rule_position(self.spool.rule_keys, result)
        rule = rule_metadata(result)
        position = _NO_POSITION if position is None else position
        if self.csv:
            # Alike on every row of the result, so written for CSV once
            rule = {column: _csv_cell(value) for column, value in rule.items()}
        alert = result.get("result_type") == "correlation"
        for row in result.get("matches") or ():
            yield self._alert(row, rule, position) if alert else self._event(row, rule, position)

    def _plan(self, names: tuple[str, ...]) -> _Plan:
        plan = self._plans.get(names)
        if plan is not None:
            return plan
        folded: dict[str, str] = {}
        for name in names:
            folded.setdefault(ascii_lower(name), name)

        def find(candidates: Iterable[str]) -> str | None:
            return next((folded[key] for c in candidates if (key := ascii_lower(c)) in folded), None)

        plan = _Plan()
        plan.time = find((self.spool.time_field,))
        plan.aliases = {column: find(self.aliases[column]) for column in ALIASED_COLUMNS}
        plan.fields = {column: find((name,)) for column, name in self.fields.items()}
        shown = {_INTERNAL}
        shown.update(ascii_lower(name) for column, name in plan.aliases.items() if name and column in self.columns)
        shown.update(ascii_lower(name) for name in (plan.time, *plan.fields.values()) if name)
        if "SourceFile" in self.columns:
            shown.add("originallogfile")
        # Column order follows each database's first sighting of a field, so a
        # unified run and a per-file run list the same event's fields differently.
        ordered = sorted(names, key=str.lower)
        plan.details = tuple(name for name in ordered if (key := ascii_lower(name)) not in shown and key not in self.skip)
        plan.all = tuple(name for name in ordered if name != _INTERNAL)
        plan.content = tuple((name.lower(), name) for name in ordered
                             if name != _INTERNAL and name.lower() != "originallogfile")
        plan.record = all(plan.aliases[column] for column in ("Computer", "Channel", "RecordID"))
        plan.provider = tuple(folded[key] for c in _PROVIDER_CANDIDATES if (key := ascii_lower(c)) in folded)
        plan.event_type = tuple(folded[key] for c in _EVENT_TYPE_CANDIDATES if (key := ascii_lower(c)) in folded)
        plan.folded = folded
        groups = []
        for when, index in self.layout_groups:
            spelled = tuple(folded.get(name) for name in when)
            if all(spelled):
                groups.append((tuple(name for name in spelled if name), index))
        plan.groups = tuple(groups)
        plan.layout_caches = tuple({} for _ in groups)
        plan.cells = {}
        if len(self._plans) >= self.PLANS:
            self._plans.pop(next(iter(self._plans)))
        self._plans[names] = plan
        return plan

    def _event_values(self, row: dict[str, Any], plan: _Plan, *, include_source: bool = True) -> tuple[dict[str, Any], int | None]:
        get = row.get
        raw_time = get(plan.time) if plan.time else None
        instant = None if raw_time is None else time_microseconds(raw_time, self.spool.timestamp_format)
        values = {column: get(name) if name else None for column, name in plan.aliases.items()}
        for column, name in plan.fields.items():
            values[column] = get(name) if name else None
        layout = None
        for (names, index), cache in zip(plan.groups, plan.layout_caches, strict=True):
            raw_key = tuple(row[name] for name in names)
            if all(value.__class__ in (str, int) for value in raw_key):
                try:
                    found = cache[raw_key]
                except KeyError:
                    found = index.get(tuple(str(value).lower() for value in raw_key))
                    if len(cache) >= _LAYOUT_CACHE_LIMIT:
                        cache.pop(next(iter(cache)))
                    cache[raw_key] = found
            else:
                found = index.get(tuple(str(value).lower() for value in raw_key))
            if found is not None and (layout is None or found < layout):
                layout = found
        if self.wants_event_title:
            title = self.layouts[layout].title if layout is not None else None
            if title is None:
                provider = None
                for name in plan.provider:
                    candidate = row[name]
                    if candidate is not None:
                        provider = candidate
                        break
                provider = provider or values["Channel"]
                event_id = values["EventID"]
                if provider and event_id is not None:
                    title = f"{provider} {event_id}"
                else:
                    event_type = None
                    for name in plan.event_type:
                        candidate = row[name]
                        if candidate is not None:
                            event_type = candidate
                            break
                    title = event_type or "Event"
            values["EventTitle"] = title
        if self.wants_details or self.wants_extra:
            details, extra = plan.cells.get(layout) or self._cells(plan, layout)
            values["Details"] = _pairs(row, details)
            values["ExtraFields"] = _pairs(row, extra) if (self.wants_extra and extra[0]) else None
        if self.wants_all:
            values["AllFields"] = {name: row[name] for name in plan.all}
        if include_source:
            values["SourceFile"] = get("OriginalLogfile")
        values["Timestamp"] = _timestamp_text(raw_time, instant, self.zone)
        return values, instant

    def _event(self, row: dict[str, Any], rule: dict[str, Any], position: int) -> bytes:
        plan = self._plan(tuple(row))
        values, instant = self._event_values(row, plan)
        computer, channel, record = values["Computer"], values["Channel"], values["RecordID"]
        if plan.record and computer is not None and channel is not None and record is not None:
            identity = _identity(_RECORD, f"{computer}\x1f{channel}\x1f{record}")
        else:
            identity = _identity(_CONTENT, "\x1e".join([
                f"{folded}\x1f{value}" if (value := row[name]).__class__ in _SCALARS else f"{folded}\x1f{_text(value)}"
                for folded, name in plan.content]))
        return self._line(values, rule, instant, position, identity, values["SourceFile"])

    def _fields(self, names: Iterable[str]) -> _Fields:
        listed = tuple(names)
        maps = tuple(self.value_maps.get(ascii_lower(name)) for name in listed)
        return listed, maps if any(meanings is not None for meanings in maps) else None

    def _cells(self, plan: _Plan, layout: int | None) -> tuple[_Fields, _Fields]:
        """Details and ExtraFields for a row of ``plan`` under ``layout``.

        Without a layout Details lists every field and ExtraFields nothing; with
        one, Details lists the layout's fields the event has, in its order, and
        ExtraFields the rest.
        """
        if layout is None:
            cells = (self._fields(plan.details), self._fields(()))
        else:
            shown = [plan.folded[key] for name in self.layouts[layout].show if (key := ascii_lower(name)) in plan.folded]
            listed = set(shown)
            cells = (self._fields(shown), self._fields(name for name in plan.details if name not in listed))
        plan.cells[layout] = cells
        return cells

    def _alert_values(self, row: dict[str, Any]) -> tuple[dict[str, Any], int | None]:
        occurrence = row.get("occurrence_time")
        instant = None
        if isinstance(occurrence, (int, float)) and not isinstance(occurrence, bool):
            instant = time_microseconds(occurrence, "unix")
        raw_time = row.get(self.spool.time_field, occurrence)
        group_keys = row.get("group_keys")
        group: dict[str, Any] = group_keys if isinstance(group_keys, dict) else {}
        group_folded = {ascii_lower(key): key for key in group}
        row_folded = {ascii_lower(key): key for key in row} if self.fields else {}
        values: dict[str, Any] = {
            column: _lookup_folded(group, group_folded, self.aliases[column]) for column in ALIASED_COLUMNS
        }
        for column, name in self.fields.items():
            found = _lookup_folded(group, group_folded, (name,))
            values[column] = found if found is not None else _lookup_folded(row, row_folded, (name,))
        if self.wants_details or self.wants_extra:
            details = [("Events", row.get("event_count")), *sorted(group.items(), key=lambda item: item[0].lower())]
            if row.get("metric_name"):
                details.append((str(row["metric_name"]), row.get("metric_value")))
            values["Details"] = _joined(details)
            values["ExtraFields"] = _joined(
                (name, value) for name, value in sorted(row.items(), key=lambda item: item[0].lower())
                if name not in _ALERT_SHOWN and name not in _ALERT_BULK and name != self.spool.time_field)
        if self.wants_all:
            values["AllFields"] = {name: row[name] for name in sorted(row, key=str.lower) if name != _INTERNAL}
        values["SourceFile"] = None
        values["Timestamp"] = _timestamp_text(raw_time, instant, self.zone)
        return values, instant

    def _alert(self, row: dict[str, Any], rule: dict[str, Any], position: int) -> bytes:
        values, instant = self._alert_values(row)
        identity = _identity(_CONTENT, "\x1e".join(
            f"{name.lower()}\x1f{_text(row[name])}" for name in sorted(row, key=str.lower)
            if name not in _ALERT_BULK and name != _INTERNAL))
        return self._line(values, rule, instant, position, identity, None)

    def all_event(self, row: dict, rules: list[dict], source: str, event_ref: str, ordinal: int) -> bytes:
        """Render one collected occurrence with its distinct, severity-ordered direct matches."""
        values, instant = self._event_values(row, self._plan(tuple(row)), include_source=False)
        values["RowType"] = "event"
        values["EventRef"] = event_ref
        values["SourceFile"] = source
        values["MatchCount"] = len(rules)
        if self.wants_matches:
            values["Matches"] = rules
        if rules:
            values["Level"] = rules[0].get("Level")
            for column in ("RuleTitle", "RuleID"):
                values[column] = [rule.get(column) for rule in rules]
            for column in ("Tactics", "Techniques"):
                values[column] = list(dict.fromkeys(tag for rule in rules for tag in rule.get(column) or ()))
        return self._all_line(values, instant, source, ordinal)

    def all_alert(self, row: dict, rule: dict, source: str, evidence_refs: list, ordinal: int) -> bytes:
        """Render a correlation at its occurrence time, retaining the reported evidence order."""
        values, instant = self._alert_values(row)
        values.update(rule)
        values.update(RowType="correlation", EventTitle=rule.get("RuleTitle"), SourceFile=source or None,
                      EvidenceRefs=evidence_refs, EventCount=row.get("event_count"), GroupKeys=row.get("group_keys"))
        if self.wants_matches:
            values["Matches"] = [rule]
        for column, name in (("WindowStart", "window_start"), ("WindowEnd", "window_end")):
            raw = row.get(name)
            values[column] = _timestamp_text(raw, time_microseconds(raw, "unix"), self.zone)
        return self._all_line(values, instant, source, ordinal)

    def _all_line(self, values: dict, instant: int | None, source: str, ordinal: int) -> bytes:
        # Hex preserves path order and cannot contain our delimiters. '!' sorts
        # before any hex digit so a path sorts before its longer namesakes.
        kind = "0" if values["RowType"] == "event" else "1"
        locator = self._locators.get(source)
        if locator is None:
            if self._use_ranks:
                rank = self._source_ranks.get(source)
                if rank is None:
                    raise ValueError(f"Unranked timeline source {source!r} in ranked spool")
                locator = f"{rank:08x}"
            else:
                locator = source.encode("utf-8", "surrogatepass").hex()
            if len(self._locators) < 4096:
                self._locators[source] = locator
        key = f"{self._time_key(instant)}{kind}{locator}!{ordinal + (1 << 63):016x}"
        if self.csv:
            # Missing IDs and unresolved evidence retain their position in their lists.
            for column in ("RuleID", "RuleTitle", "EvidenceRefs"):
                items = values.get(column)
                if isinstance(items, list):
                    values[column] = None if items == [None] else [item if item is not None else "-" for item in items]
            preformatted: dict[str, str] = {}
            if self.wants_source_file and (src := values.get("SourceFile")) is not None and src.__class__ is str:
                cell = self._csv_source_cache.get(src)
                if cell is None:
                    cell = _csv_cell(src)
                    if len(self._csv_source_cache) < 4096:
                        self._csv_source_cache[src] = cell
                preformatted["SourceFile"] = cell
            if self.wants_event_title and (ttl := values.get("EventTitle")) is not None and ttl.__class__ is str:
                cell = self._csv_title_cache.get(ttl)
                if cell is None:
                    cell = _csv_cell(ttl)
                    if len(self._csv_title_cache) < 512:
                        self._csv_title_cache[ttl] = cell
                preformatted["EventTitle"] = cell
            return key.encode("ascii") + b"\t\t" + self._payload(values, preformatted) + self.end
        return key.encode("ascii") + b"\t\t" + self._payload(values, {}) + self.end

    @staticmethod
    def _time_key(instant: int | None) -> str:
        return f"0{instant - _FIRST_US:016x}" if instant is not None else "1" + "0" * 16

    def _payload(self, values: dict, rule: dict) -> bytes:
        if self.csv:
            get = values.get
            if rule:
                return ",".join([rule[c] if c in rule else ("-" if (v := get(c)) is None else _csv_cell(v))
                                 for c in self.columns]).encode("utf-8")
            return ",".join(["-" if (v := get(c)) is None else _csv_cell(v) for c in self.columns]).encode("utf-8")
        if rule:
            values.update(rule)
        get = values.get
        return orjson.dumps({header: get(column) for header, column in self._header_columns})

    def _line(self, values: dict[str, Any], rule: dict[str, Any], instant: int | None,
              position: int, identity: str, source: Any) -> bytes:
        """A detection line with its fixed-length identity key and copy source."""
        key = f"{self._time_key(instant)}{position:08x}{identity}"
        return b"".join((key.encode("ascii"), b"\t", orjson.dumps(source or ""), b"\t", self._payload(values, rule), self.end))


class SortedRuns:
    """Lines sorted within a memory budget, each full buffer written out as one sorted run."""

    def __init__(self, directory: str, budget: int | None = None) -> None:
        self.directory = directory
        self.budget = PART_BUDGET if budget is None else budget
        self.paths: list[str] = []
        self._lines: list[bytes] = []
        self._size = 0

    def add(self, line: bytes) -> None:
        self._lines.append(line)
        self._size += len(line)
        if self._size >= self.budget:
            self.flush()

    def flush(self) -> None:
        if self._lines:
            self._lines.sort()
            self.paths.append(_write_run(self.directory, self._lines))
            self._lines = []
            self._size = 0

    def discard(self) -> None:
        self._lines = []
        for path in self.paths:
            Path(path).unlink(missing_ok=True)


def _write_run(directory: str, lines: Iterable[bytes]) -> str:
    fd, path = tempfile.mkstemp(dir=directory, prefix="run-", suffix=".tl")
    try:
        with os.fdopen(fd, "wb", buffering=1 << 20) as handle:
            handle.writelines(lines)
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise
    return path


def _merge(runs: list[str]) -> Generator[bytes, None, None]:
    with ExitStack() as stack:
        handles = [stack.enter_context(open(run, "rb", buffering=256 << 10)) for run in runs]
        yield from heapq.merge(*handles) if len(handles) > 1 else (handles[0] if handles else ())


def merge_runs(runs: list[str], directory: str, fan_in: int = MERGE_FAN_IN, *,
               progress: Callable[[int, int], None] | None = None) -> Generator[bytes, None, None]:
    """Every line of the sorted runs, in order; each run is removed once merged.

    Never more than ``fan_in`` runs are open at once: a per-file run over
    hundreds of files would exceed the descriptors a process may hold, so
    batches are merged into longer runs first.
    """
    runs = list(runs)
    batches_done = 0
    batches_total = (len(runs) - 2) // (fan_in - 1) if len(runs) > fan_in and fan_in > 1 else 0
    if progress is not None and batches_total:
        progress(0, batches_total)
    try:
        while len(runs) > fan_in:
            batch = runs[:fan_in]
            with closing(_merge(batch)) as lines:
                runs.append(_write_run(directory, lines))
            for run in batch:
                Path(run).unlink(missing_ok=True)
            del runs[:fan_in]
            if progress is not None:
                batches_done += 1
                progress(batches_done, batches_total)
        yield from _merge(runs)
    finally:
        for run in runs:
            Path(run).unlink(missing_ok=True)


class TimelinePart:
    """One working database's timeline rows, sorted as rules report them.

    Sorting here, in runs, spreads the work over the workers and leaves the
    main process a merge.
    """

    def __init__(self, spool: TimelineSpool) -> None:
        self._render = Renderer(spool)
        self._runs = SortedRuns(spool.directory)
        self.rows = 0
        self._error: str | None = None

    def sink(self, result: dict[str, Any]) -> None:
        """A result sink for ``execute_ruleset``.

        A failure is kept rather than raised: an exception here would stop the
        rule loop and lose the detections output with it. After the first one
        nothing more is written, and ``finish`` raises it.
        """
        if self._error is not None:
            return
        try:
            for line in self._render.lines(result):
                self._runs.add(line)
                self.rows += 1
        except (OSError, ValueError, TypeError) as exc:
            self._error = str(exc)

    def finish(self) -> TimelinePartRecord:
        if self._error is None:
            try:
                self._runs.flush()
            except OSError as exc:
                self._error = f"cannot write a timeline part: {exc}"
        if self._error is not None:
            self.discard()
            raise TimelineError(self._error)
        return TimelinePartRecord(runs=list(self._runs.paths), rows=self.rows)

    def discard(self) -> None:
        self._runs.discard()


@dataclass
class TimelineStats:
    rows: int = 0
    duplicates: int = 0
    unparsed: int = 0
    events: int = 0
    matched_events: int = 0
    direct_matches: int = 0
    correlations: int = 0
    unlinked: int = 0
    unresolved: int = 0
    first_instant: int | None = None
    last_instant: int | None = None


def _kept(group: list[bytes]) -> list[bytes]:
    """The lines of a duplicate group that stay.

    A Windows record (computer, channel and record ID) exists once, so any
    other copy of it came from a second copy of the log. An event without
    one is only a copy when it comes from another file: identical lines in
    one log are events of their own. Of those, the file holding the most
    keeps its lines, the first in order winning a tie.
    """
    if group[0][_KIND_AT] == _RECORD_BYTE:
        return group[:1]
    by_source: dict[bytes, list[bytes]] = {}
    for line in group:
        by_source.setdefault(line.split(b"\t", 2)[1], []).append(line)
    return max(by_source.values(), key=len)


def _counted(lines: Iterator[bytes], total: int, progress: Callable[[int, int], None]) -> Iterator[bytes]:
    for done, line in enumerate(lines, 1):
        if not done % PROGRESS_LINES:
            progress(done, total)
        yield line
    progress(total, total)


def build_timeline(spool: TimelineSpool, parts: list[TimelinePartRecord], destination: str, *,
                   keep_duplicates: bool = False,
                   progress: Callable[[int, int], None] | None = None,
                   merge_progress: Callable[[int, int], None] | None = None) -> TimelineStats:
    """Sort every part's lines, drop the copies and write the timeline.

    The file is written beside the destination and moved over it once
    complete, so a failure leaves neither a partial timeline nor a damaged
    earlier one. ``-`` writes to stdout. ``progress`` gets the lines merged
    so far and the lines of every part.
    """
    if timeline_format(destination) != spool.fmt:
        raise TimelineError(f"{destination}: the extension must be one of {', '.join(TIMELINE_FORMATS)}, "
                            f"and the parts were written as {spool.fmt}")
    runs = [run for part in parts for run in part.runs]
    stats = TimelineStats(
        events=sum(part.events for part in parts),
        matched_events=sum(part.matched_events for part in parts),
        direct_matches=sum(part.direct_matches for part in parts),
        correlations=sum(part.correlations for part in parts),
        unlinked=sum(part.unlinked for part in parts),
        unresolved=sum(part.unresolved for part in parts),
    )
    keep_duplicates = keep_duplicates or spool.scope == "all"
    header = csv_header(spool.headers) if spool.fmt == "csv" else b""
    try:
        with closing(merge_runs(runs, spool.directory, progress=merge_progress)) as merged, _timeline_output(destination) as handle:
            lines = _counted(merged, sum(part.rows for part in parts), progress) if progress else merged
            _write(handle, header, lines, keep_duplicates, stats)
    except BaseException:
        # A destination or header write can fail before the merge iterator starts.
        for run in runs:
            Path(run).unlink(missing_ok=True)
        raise
    return stats


@contextmanager
def _timeline_output(destination: str) -> Iterator[BinaryIO]:
    if destination == "-":
        yield sys.stdout.buffer
        sys.stdout.buffer.flush()
        return
    target = Path(destination)
    # Opened rather than made with mkstemp, so the file gets the umask's
    # permissions like every other output, not mkstemp's owner-only ones.
    temporary = target.resolve().parent / f".{target.name}.{os.urandom(4).hex()}.tmp"
    handle = open(temporary, "xb", buffering=1 << 20)  # noqa: SIM115
    try:
        with handle:
            yield handle
        os.replace(temporary, target)
    except BaseException:
        with suppress(OSError):
            temporary.unlink()
        raise


def _write(handle: BinaryIO, header: bytes, lines: Iterator[bytes], keep_duplicates: bool, stats: TimelineStats) -> None:
    handle.write(header)
    first_key: bytes | None = None
    last_key: bytes | None = None
    if keep_duplicates:
        write = handle.write
        rows = 0
        unparsed = 0
        for line in lines:
            write(line.split(b"\t", 2)[2])
            rows += 1
            if line[0] == 49:
                unparsed += 1
            else:
                tkey = line[:17]
                if first_key is None:
                    first_key = tkey
                last_key = tkey
        stats.rows += rows
        stats.unparsed += unparsed
        if first_key is not None and last_key is not None:
            stats.first_instant = int(first_key[1:], 16) + _FIRST_US
            stats.last_instant = int(last_key[1:], 16) + _FIRST_US
        return
    group: list[bytes] = []
    group_key = b""
    for line in lines:
        # Lines sharing a key are one event matched by one rule, and its copies
        line_key = line[:_KEY_LENGTH]
        if group and line_key != group_key:
            _write_group(handle, group, stats)
            group = []
        if not group:
            group_key = line_key
            if line[0] != 49:
                tkey = line_key[:17]
                if first_key is None:
                    first_key = tkey
                last_key = tkey
        group.append(line)
    if group:
        _write_group(handle, group, stats)
    if first_key is not None and last_key is not None:
        stats.first_instant = int(first_key[1:], 16) + _FIRST_US
        stats.last_instant = int(last_key[1:], 16) + _FIRST_US


def _write_group(handle: BinaryIO, group: list[bytes], stats: TimelineStats) -> None:
    if len(group) == 1:
        line = group[0]
        stats.rows += 1
        if line[0] == 49:
            stats.unparsed += 1
        handle.write(line.split(b"\t", 2)[2])
        return
    kept = _kept(group)
    stats.duplicates += len(group) - len(kept)
    stats.rows += len(kept)
    if group[0][0] == 49:
        stats.unparsed += len(kept)
    handle.writelines(line.split(b"\t", 2)[2] for line in kept)
