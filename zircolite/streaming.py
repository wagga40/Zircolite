"""
Streaming event processor for Zircolite.

This module contains the StreamingEventProcessor class for:
- Single-pass streaming of events from various log formats
- Dynamic schema discovery during streaming
- Batch database insertion
- Early event filtering based on channel/eventID
"""

import base64
import builtins as _py_builtins
import codecs
import contextlib
import csv as csv_module
import hashlib
import importlib
import logging
import math
import operator
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import types
from collections.abc import Callable, Generator, Iterable
from functools import lru_cache, wraps
from itertools import chain, islice
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    NamedTuple,
    Optional,
)

from ._json import (
    JSONDecodeError,
    JSONValidationError,
    decode_evtx_filter,
    decode_lines,
    dumps,
    loads,
)
from .config import ProcessingConfig
from .console import literal
from .evtx_slices import EvtxSlice, SliceReader
from .formats import (
    DEFAULT_INPUT_FORMAT,
    NON_WINDOWS_INPUT_FLAGS,
    format_by_name,
    format_from_args,
)
from .fulltext import FIELD, ensure_provenance
from .shutdown import is_shutdown_requested
from .spellings import record_spellings
from .utils import (
    _EXCLUDED_SENTINEL,
    _NON_ALNUM_RE,
    COMPRESSED_SUFFIXES,
    load_field_mappings,
    open_maybe_compressed,
    parse_timestamp,
    sniff_csv_delimiter,
)

if TYPE_CHECKING:
    from .event_filter import EventFilter
    from .extractor import EvtxExtractor


# ---------------------------------------------------------------------------
# Module-level constants – built once, shared across all instances
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1024)
def _compile_transform(code: str):
    """Share immutable bytecode, never mutable transform namespaces."""
    from RestrictedPython import compile_restricted

    return compile_restricted(code, filename="<inline code>", mode="exec")


@lru_cache(maxsize=256)
def _read_transform(path: str, mtime_ns: int, size: int) -> str:
    """Reload an external transform when its file changes."""
    return Path(path).read_text(encoding="utf-8")


# Input formats without Channel/EventID semantics: event filtering is skipped
# for these unless event_filter.filter_all_sources is enabled in the config
_NON_WINDOWS_INPUTS = NON_WINDOWS_INPUT_FLAGS

# wevtutil qe /f:xml, Get-WinEvent's ToXml() and evtx_dump write <Event> records
# back to back with no element around them, and an XML parser stops at the end
# of the first one, leaving the rest of the file unread without an error. The
# reader puts one synthetic document element around the whole file instead.
# The name must not be "Event", which is how the reader recognises a record.
_XML_WRAPPER_TAG = "ZircoliteXmlDocument"
# How much of a file may precede its first element before the reader gives up
# on wrapping it and parses it as it is
_XML_PROLOG_LIMIT = 1 << 20
_XML_READ_SIZE = 64 * 1024
_JSONL_CHUNK_BYTES = 128 * 1024
# Probe window for adaptive EVTX struct early filtering: two-pass filtering
# (typed struct decode + full decode on kept events) only beats single-pass
# full decode once enough records are dropped; below ~35% drops we disable the
# struct pre-filter for the rest of the file/slice.
_EVTX_FILTER_PROBE_RECORDS = 256
_EVTX_FILTER_MIN_DROPS = 90  # ~35% of _EVTX_FILTER_PROBE_RECORDS

# Once libxml2's recovering parser has met one error, it stops expanding entity
# references for the rest of the document, so a single malformed record would
# erase every later &gt; &amp; and &lt; (2>&1 read as 21). Character references
# are expanded regardless and mean the same, so the readers hand libxml2 those.
_PREDEFINED_ENTITY_REFS = {
    "amp": "&#38;", "lt": "&#60;", "gt": "&#62;", "quot": "&#34;", "apos": "&#39;",
}
def _as_character_references(text: str) -> str:
    """Rewrite entities only where XML interprets them, preserving literal sections."""
    rewriter = _EntityReferenceRewriter("latin-1")
    return (rewriter.feed(text.encode("utf-8")) + rewriter.flush()).decode("utf-8")


class _EntityReferenceRewriter:
    """``_as_character_references`` over a byte stream in one encoding, chunk by chunk.

    A reference cut in two by a read boundary is held back until the next
    chunk completes it. In UTF-16 only matches that start on a code unit
    count: the same bytes read one byte off belong to other characters.
    """

    def __init__(self, codec: str):
        self._unit = 1 if codec == "latin-1" else 2
        self._refs = {
            f"&{name};".encode(codec): ref.encode(codec)
            for name, ref in _PREDEFINED_ENTITY_REFS.items()
        }
        self._sections = {
            start.encode(codec): end.encode(codec)
            for start, end in (("<![CDATA[", "]]>"), ("<!--", "-->"), ("<?", "?>"))
        }
        tokens = (*self._refs, *self._sections, *self._sections.values())
        self._pattern = re.compile(b"|".join(re.escape(token) for token in tokens))
        self._longest = max(map(len, tokens))
        self._closing: bytes | None = None
        self._pending = b""
        self._offset = 0  # stream offset of self._pending[0]

    def feed(self, data: bytes) -> bytes:
        return self._rewrite(self._pending + data)

    def flush(self) -> bytes:
        return self._rewrite(self._pending, final=True)

    def _rewrite(self, data: bytes, *, final: bool = False) -> bytes:
        # Retain enough bytes for a partial entity or markup delimiter. A whole
        # CDATA section need not fit in memory: only its closing delimiter does.
        end = len(data) - (self._offset + len(data)) % self._unit
        limit = len(data) if final else max(0, end - self._longest + self._unit)
        parts = []
        pos = 0
        for match in self._pattern.finditer(data):
            if match.start() >= limit:
                break
            if (self._offset + match.start()) % self._unit:
                continue
            parts.append(data[pos:match.start()])
            token = match.group()
            if self._closing is not None:
                if token == self._closing:
                    self._closing = None
            elif token in self._sections:
                self._closing = self._sections[token]
            else:
                token = self._refs.get(token, token)
            parts.append(token)
            pos = match.end()
        cut = max(pos, limit)
        parts.append(data[pos:cut])
        self._pending = data[cut:]
        self._offset += cut
        return b"".join(parts)


def _xml_byte_layout(head: bytes) -> tuple[int, str] | None:
    """(BOM length, codec) for reading the prolog of an XML byte stream.

    Any ASCII-compatible encoding reads as latin-1, which maps bytes to
    characters one to one, so character offsets are byte offsets. None for
    the encodings the prolog scan cannot be trusted with.
    """
    if head.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return None
    if head.startswith(codecs.BOM_UTF8):
        return len(codecs.BOM_UTF8), "latin-1"
    if head.startswith(codecs.BOM_UTF16_LE):
        return len(codecs.BOM_UTF16_LE), "utf-16-le"
    if head.startswith(codecs.BOM_UTF16_BE):
        return len(codecs.BOM_UTF16_BE), "utf-16-be"
    if head.startswith(b"<\x00"):
        return 0, "utf-16-le"
    if head.startswith(b"\x00<"):
        return 0, "utf-16-be"
    return 0, "latin-1"


def _first_element_offset(prolog: str) -> int | None:
    """Index of the first element's ``<`` in *prolog*.

    The XML declaration, processing instructions and comments are skipped.
    -1 for a DOCTYPE, which cannot sit inside an element, so the file has to
    be parsed exactly as written; None when *prolog* ends before telling.
    """
    i = 0
    while (i := prolog.find("<", i)) != -1:
        if i + 1 == len(prolog):
            return None
        if prolog.startswith("<?", i):
            end, skip = prolog.find("?>", i + 2), 2
        elif prolog.startswith("<!--", i):
            end, skip = prolog.find("-->", i + 4), 3
        elif prolog.startswith("<!", i):
            return -1
        else:
            return i
        if end == -1:
            return None
        i = end + skip
    return None


class _XmlDocumentStream:
    """A binary file read with every top-level element under one root.

    ``head`` is what has already been read from ``raw``; the synthetic start
    tag goes in at ``split``, a byte offset into it, and the end tag after the
    last byte of ``raw``. With a codec, predefined entity references are
    rewritten as character references; without one the bytes pass through.
    """

    def __init__(
        self, raw: Any, head: bytes, split: int | None = None, codec: str | None = None
    ):
        self._raw = raw
        self._head: bytes | None = head
        self._closing = b""
        if codec is not None and split is not None:
            self._head = head[:split] + f"<{_XML_WRAPPER_TAG}>".encode(codec) + head[split:]
            self._closing = f"</{_XML_WRAPPER_TAG}>".encode(codec)
        self._rewriter = _EntityReferenceRewriter(codec) if codec is not None else None
        self._buffer = bytearray()
        self._done = False

    def _fill(self, size: int) -> None:
        while not self._done and (size < 0 or len(self._buffer) < size):
            if self._head is not None:
                piece, self._head = self._head, None
            else:
                piece = self._raw.read(_XML_READ_SIZE)
                if not piece:
                    piece, self._done = self._closing, True
            if self._rewriter is not None:
                piece = self._rewriter.feed(piece)
                if self._done:
                    piece += self._rewriter.flush()
            self._buffer += piece

    def read(self, size: int | None = -1) -> bytes:
        size = -1 if size is None else size
        self._fill(size)
        if size < 0:
            size = len(self._buffer)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data


def _xml_document_stream(raw: Any) -> _XmlDocumentStream:
    """Wrap *raw* so that records written back to back parse as one document."""
    head = b""
    codec = None
    while len(head) < _XML_PROLOG_LIMIT:
        chunk = raw.read(_XML_READ_SIZE)
        if not chunk:
            break
        head += chunk
        layout = _xml_byte_layout(head)
        if layout is None:
            codec = None
            break
        bom, codec = layout
        body = head[bom:]
        if codec != "latin-1":
            body = body[: len(body) // 2 * 2]
        prolog = body.decode(codec, errors="replace")
        offset = _first_element_offset(prolog)
        if offset == -1:
            break
        if offset is not None:
            split = bom + len(prolog[:offset].encode(codec, errors="replace"))
            return _XmlDocumentStream(raw, head, split, codec)
    return _XmlDocumentStream(raw, head, codec=codec)


def _field_path_plan(field_paths: tuple) -> dict:
    """Group pre-split field paths by top-level key: {key: ((rest, path), ...)}.

    Drops ``path + ('#text',)`` only when ``path`` itself is also configured,
    since ``_filter_value`` unwraps ``#text`` from dict values at ``path``.
    """
    path_set = set(field_paths)
    plan: dict[str, list] = {}
    for path in field_paths:
        if len(path) > 1 and path[-1] == "#text" and path[:-1] in path_set:
            continue
        plan.setdefault(path[0], []).append((path[1:], path))
    return {key: tuple(entries) for key, entries in plan.items()}


class StrictParseError(Exception):
    """A parse error that --strict asked us to stop on.

    Distinct from the generic per-file failure so that the run aborts instead
    of continuing over a partially ingested file.
    """


def marks_degraded(label: str):
    """Wrap a reader so aborting mid-file is recorded, not merely logged.

    A reader that catches, logs and returns leaves every caller believing the
    file was read to the end: the event count looks healthy and the file is
    reported as complete. Marking the run degraded is what makes it show up as
    partial in the performance report and in parallel-mode errors.

    Every reader is wrapped, so a new one inherits the guarantee rather than
    having to remember it. ``stream_evtx_events`` handles its own errors first
    -- it distinguishes a truncated EVTX from an archive of the wrong format --
    and re-raises whatever it cannot explain into this.
    """

    def decorate(reader):
        @wraps(reader)
        def wrapper(self, source, *args, **kwargs):
            try:
                yield from reader(self, source, *args, **kwargs)
            except StrictParseError:
                raise
            except Exception as exc:
                self._had_parse_error = True
                self.logger.error(
                    f"[red]    [-] Error streaming {label} file {literal(source)}: {literal(exc)}[/]"
                )

        return wrapper

    return decorate


def _quote_identifier(name: str) -> str:
    """Quote a SQL identifier, escaping embedded double quotes.

    Column names are derived from event data (attacker-controlled), so they
    must never be interpolated into SQL unescaped.
    """
    return '"' + name.replace('"', '""') + '"'


# SQLite reads these names as the row ID unless a column declares them.
_ROWID_ALIASES = frozenset({"rowid", "oid", "_rowid_"})

# Every logs table declares the aliases an event field can be called (field names
# lose their underscores, so none is called _rowid_). SQLite 3.54 refuses them in
# ALTER TABLE ADD COLUMN, and rebuilding the table to add one later slows every
# insert that follows it.
ROWID_ALIAS_COLUMNS = ("rowid", "oid")
_LOGS_DECLARATION = 'logs (row_id INTEGER PRIMARY KEY, "rowid" TEXT COLLATE NOCASE, "oid" TEXT COLLATE NOCASE)'
_CREATE_LOGS_TABLE = f"CREATE TABLE IF NOT EXISTS {_LOGS_DECLARATION}"

# As many as the finished statements a sqlite3 connection caches by default.
_BLANK_STATEMENTS = tuple(f"-- {number}" for number in range(128))

# Key sets whose INSERT statement is kept; more than this many in one file is
# unusual enough to just start over.
_MAX_SHAPE_INSERTS = 4096

# Past these, grouping the prefilter scan by source would not pay off.
_MAX_SOURCES_PER_SHAPE = 128
_MAX_SOURCE_SHAPES = 256

# SQLite matches column names whatever the case of their ASCII letters, and no other.
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _populated(columns: Iterable[str]) -> frozenset[str]:
    """The columns an event keyed by ``columns`` fills, however it spells them."""
    return frozenset(column.translate(_ASCII_LOWER) for column in columns)


def _source_getter(columns: Iterable[str]) -> Callable[[dict], tuple]:
    """``(Channel, EventID)`` as SQLite stores them from an event keyed by ``columns``.

    SQLite matches column names whatever their case, and stores NULL for a
    key the event lacks.
    """
    found = {column.lower(): column for column in columns if column.lower() in ("channel", "eventid")}
    channel, event_id = found.get("channel"), found.get("eventid")
    if channel is not None and event_id is not None:
        return operator.itemgetter(channel, event_id)
    if channel is not None:
        return lambda event: (event[channel], None)
    if event_id is not None:
        return lambda event: (None, event[event_id])
    return lambda event: (None, None)


def _merging_shape(columns: tuple[str, ...], spellings: dict[str, str]) -> tuple:
    """The insert of an event that spells one of its own fields two ways.

    One column per field, bound to the first of its values that is not empty,
    else the first: the rule ``_build_rows`` applies to a whole batch, and
    ``StreamingEventProcessor._spelled_rows`` to the name the value prints
    under. The event's own key order decides, so it is read per event.
    ``spellings`` gives each field its column, as for any other shape.
    """
    named: dict[str, str] = {}
    for name in columns:
        named.setdefault(name.lower(), spellings.get(name.lower(), name))
    folded = tuple(named)
    channel = folded.index("channel") if "channel" in named else None
    event_id = folded.index("eventid") if "eventid" in named else None

    def getter(event: dict) -> tuple:
        merged: dict[str, Any] = {}
        for key, value in event.items():
            lower = key.lower()
            kept = merged.get(lower)
            if kept is None or (kept == "" and value is not None and value != ""):
                merged[lower] = value
        return tuple(map(merged.get, folded))

    def sources(event: dict) -> tuple:
        row = getter(event)
        return (None if channel is None else row[channel], None if event_id is None else row[event_id])

    return (
        # Column names go through _quote_identifier; values are bound.
        f"INSERT INTO logs ({', '.join(map(_quote_identifier, named.values()))}) "  # noqa: S608
        f"VALUES ({', '.join('?' * len(named))})",
        getter, _populated(named.values()), sources,
    )


def _dedupe_case_variant_columns(
    columns: frozenset[str], canonical: dict[str, str]
) -> tuple[str, ...]:
    """Sort columns, collapsing names that differ only by case.

    SQLite identifiers are case-insensitive: "EventID" and "eventid" are the
    same column. Keeping both in an INSERT would silently drop one binding.
    Where two spellings really do collide here, the survivor is the one the
    schema recorded a type under, so the column keeps its type instead of
    falling back to TEXT.

    A column with only one spelling in this batch keeps that spelling, even
    when the schema knows another. ``canonical`` spans the whole run, so
    rewriting unconditionally renamed columns to a spelling the events in this
    batch do not carry -- and the row builder then either raised KeyError and
    abandoned the file, or wrote NULL into every one of those cells. SQLite
    matches the identifier case-insensitively either way.
    """
    spellings_per_name: dict[str, int] = {}
    for col in columns:
        col_lower = col.lower()
        spellings_per_name[col_lower] = spellings_per_name.get(col_lower, 0) + 1

    result: list[str] = []
    seen_lower: set[str] = set()
    for col in sorted(columns):
        col_lower = col.lower()
        if col_lower in seen_lower:
            continue
        seen_lower.add(col_lower)
        collided = spellings_per_name[col_lower] > 1
        result.append(canonical.get(col_lower, col) if collided else col)
    return tuple(result)


class _TransformSpec(NamedTuple):
    """Baked transform config for fast attribute access in the hot path."""

    alias_name: str
    alias: bool
    source_condition: frozenset[str]
    enabled: bool
    code: str

# Fallback when a transform file is missing or invalid (no-op pass-through)
_NOOP_TRANSFORM_CODE = "def transform(param):\n    return param"


class _SandboxModule:
    """Read-only stand-in for a module, exposing only a vetted set of names.

    Handing a transform the real module hands it everything that module
    imported as well: ``re.enum.sys`` reaches ``sys.modules`` without a single
    underscore, so ``safer_getattr`` lets every hop through.

    Each stand-in is the only instance of its own subclass, built by
    :func:`_sandbox_module`, which carries the vetted names as class
    attributes: transforms run per event, and a type-dict hit is cheaper than
    a failed lookup followed by a Python-level ``__getattr__`` call.
    """

    __slots__ = ()
    _name = ""
    _names: tuple[str, ...] = ()

    def __getattr__(self, attr: str) -> Any:
        # Only reached for a name the stand-in does not carry
        raise AttributeError(f"{attr!r} is not available from {self._name!r} in transforms")

    def __setattr__(self, attr: str, value: Any) -> None:
        raise AttributeError(f"{self._name!r} is read-only in transforms")

    def __delattr__(self, attr: str) -> None:
        raise AttributeError(f"{self._name!r} is read-only in transforms")

    def __dir__(self) -> list[str]:
        return sorted(self._names)

    def __repr__(self) -> str:
        return f"<transform module {self._name!r}>"


def _sandbox_module(module: Any, names: Iterable[str]) -> _SandboxModule:
    attrs = {name: getattr(module, name) for name in names if hasattr(module, name)}
    # Plain functions would bind to the stand-in as methods
    namespace: dict[str, Any] = {
        name: staticmethod(value) if isinstance(value, types.FunctionType) else value
        for name, value in attrs.items()
    }
    namespace.update(__slots__=(), _name=module.__name__, _names=tuple(attrs))
    stand_in: _SandboxModule = type(f"_Sandbox_{module.__name__}", (_SandboxModule,), namespace)()
    return stand_in


_BUILTINS_LOCK = threading.RLock()
_sandbox_modules: dict[str, _SandboxModule] | None = None


def _get_sandbox_modules() -> dict[str, _SandboxModule]:
    """Build the sandboxed transform module registry on first use."""
    global _sandbox_modules
    if _sandbox_modules is None:
        with _BUILTINS_LOCK:
            if _sandbox_modules is None:
                import chardet

                _sandbox_modules = {
                    "re": _sandbox_module(re, (
                        "search", "match", "fullmatch", "findall", "finditer", "sub", "subn",
                        "split", "compile", "escape", "error",
                        "A", "ASCII", "I", "IGNORECASE", "M", "MULTILINE", "S", "DOTALL",
                        "X", "VERBOSE", "U", "UNICODE", "NOFLAG",
                    )),
                    "base64": _sandbox_module(base64, (
                        "b64encode", "b64decode", "standard_b64encode", "standard_b64decode",
                        "urlsafe_b64encode", "urlsafe_b64decode", "b32encode", "b32decode",
                        "b32hexencode", "b32hexdecode", "b16encode", "b16decode",
                        "a85encode", "a85decode", "b85encode", "b85decode",
                    )),
                    "math": _sandbox_module(math, (name for name in dir(math) if not name.startswith("_"))),
                    "chardet": _sandbox_module(chardet, ("detect", "detect_all")),
                }
    return _sandbox_modules


def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    """``__import__`` for transforms: only the sandboxed modules, never the real ones."""
    module = _get_sandbox_modules().get(name) if level == 0 else None
    if module is None:
        raise ImportError(f"import of {name!r} is not allowed in transforms")
    return module


def _build_restricted_builtins() -> dict:
    """Build RestrictedPython builtins dict lazily on first transform use."""
    from RestrictedPython import limited_builtins, safe_builtins, utility_builtins
    from RestrictedPython.Eval import default_guarded_getiter
    from RestrictedPython.Guards import guarded_iter_unpack_sequence, safer_getattr

    def _guarded_getitem(ob, index):
        item = ob[index]
        # Defence in depth: no container a transform can reach should hold a
        # module (``sys.modules['os']`` is the shape of every escape).
        if isinstance(item, types.ModuleType):
            raise TypeError("module objects are not available in transforms")
        return item

    def _safe_write_(obj):
        """Allow writes to safe container types (dict, list, set) only."""
        if isinstance(obj, (dict, list, set)):
            return obj
        raise TypeError(f"Write access to {type(obj).__name__} is not allowed")

    _INPLACE_OPS = {
        "+=": lambda x, y: x + y,
        "-=": lambda x, y: x - y,
        "*=": lambda x, y: x * y,
        "/=": lambda x, y: x / y,
        "//=": lambda x, y: x // y,
        "%=": lambda x, y: x % y,
        "**=": lambda x, y: x**y,
        "|=": lambda x, y: x | y,
        "&=": lambda x, y: x & y,
        "^=": lambda x, y: x ^ y,
    }

    def _inplacevar_(op, x, y):
        """Handle augmented assignment operators (+=, -=, *=, etc.)."""
        fn = _INPLACE_OPS.get(op)
        if fn is None:
            raise TypeError(f"Unsupported in-place operator: {op}")
        return fn(x, y)

    builtins = {
        "__name__": "script",
        "_getiter_": default_guarded_getiter,
        "_getitem_": _guarded_getitem,
        "_write_": _safe_write_,
        "_inplacevar_": _inplacevar_,
        "_iter_unpack_sequence_": guarded_iter_unpack_sequence,
    }
    builtins.update(safe_builtins)
    builtins.update(limited_builtins)
    builtins.update(utility_builtins)
    # utility_builtins hands out the real random module, which no transform
    # needs and which is not part of the documented sandbox.
    del builtins["random"], builtins["whrandom"]
    # Pure functions RestrictedPython leaves out that the shipped transforms use.
    for name in ("all", "any", "dict", "enumerate", "filter", "iter", "map",
                 "max", "min", "next", "reversed", "sum"):
        builtins.setdefault(name, getattr(_py_builtins, name))
    # Last, so nothing above can put a real module or plain getattr back:
    # utility_builtins carries the real ``math`` module.
    builtins.update(_get_sandbox_modules())
    builtins["_getattr_"] = safer_getattr
    builtins["__import__"] = _guarded_import
    return builtins


# A transform's remembered results: the longest value looked up, and the most
# text one transform keeps. Longer values are script blocks, which seldom repeat.
_MEMO_VALUE_CHARS = 4096
_MEMO_CHARS = 1 << 20
# What an entry costs beside its text
_MEMO_ENTRY_CHARS = 64


@lru_cache(maxsize=1024)
def _keeps_no_state(code: str) -> bool:
    """Whether a transform's result can only depend on the value it is given.

    A counter or a list of values already seen would make the second call on a
    value answer differently from the first. Anything this check does not know
    to be free of state counts as keeping some.
    """
    import ast

    def is_constant(node: ast.AST) -> bool:
        if isinstance(node, ast.Tuple):
            return all(map(is_constant, node.elts))
        return isinstance(node, ast.Constant)

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return False
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
            if node.decorator_list or not all(map(is_constant, defaults)):
                return False
        elif isinstance(node, (ast.Assign, ast.Expr)):
            if not is_constant(node.value):
                return False
        elif not isinstance(node, (ast.Import, ast.ImportFrom)):
            return False
    return not any(isinstance(node, ast.Global) for node in ast.walk(tree))


class _TransformMemo:
    """Results of one transform by value, emptied when they reach the bound."""

    __slots__ = ("chars", "results")

    def __init__(self) -> None:
        self.results: dict[str | int, str | int | None] = {}
        self.chars = 0

    def store(self, param: str | int, result: Any) -> None:
        # A list or dict could be changed by the next transform on the field
        if result is not None and type(result) is not str and type(result) is not int:
            return
        size = _MEMO_ENTRY_CHARS
        if type(param) is str:
            size += len(param)
        if type(result) is str:
            size += len(result)
        if size > _MEMO_CHARS:
            return
        if self.chars + size > _MEMO_CHARS:
            self.results.clear()
            self.chars = 0
        self.results[param] = result
        self.chars += size


def _exec_transform(byte_code, builtins: dict) -> Any:
    """Run compiled transform code and return its ``transform`` function, if any.

    The builtins must go in as ``__builtins__``: handed to exec() as the globals
    themselves, CPython adds the interpreter's real builtins module beside them,
    and ``import os`` or ``open()`` resolve to the real thing. A fresh globals
    dict per transform also keeps one transform's ``global`` writes out of the
    next.
    """
    namespace: dict[str, Any] = {"__builtins__": builtins}
    exec(byte_code, namespace)
    return namespace.get("transform")


def _get_restricted_builtins() -> dict[str, Any]:
    """Return the shared RestrictedPython builtins singleton, built on first access."""
    cached = globals().get("_RESTRICTED_BUILTINS")
    if cached is None:
        with _BUILTINS_LOCK:
            cached = globals().get("_RESTRICTED_BUILTINS")
            if cached is None:
                cached = _build_restricted_builtins()
                globals()["_RESTRICTED_BUILTINS"] = cached
    return cached


def _get_evtx_parser() -> Any:
    """Return PyEvtxParser lazily while honoring unittest.mock patches on this module."""
    parser_cls = globals().get("PyEvtxParser")
    if parser_cls is None:
        from evtx import PyEvtxParser as parser_cls

        globals()["PyEvtxParser"] = parser_cls
    return parser_cls


def __getattr__(name: str) -> Any:
    if name == "_RESTRICTED_BUILTINS":
        return _get_restricted_builtins()
    if name == "PyEvtxParser":
        return _get_evtx_parser()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _build_rows(batch, all_columns, all_columns_frozen, uniform):
    """Bind each event to ``all_columns``; a field the event lacks becomes NULL.

    Large-integer normalisation already happened while flattening. Plain Python on
    purpose: every step here is a C call already, and the compiled kernel measured
    slower (5.4 µs per event against 3.3 µs for ``map`` over ``dict.get``).
    """
    if len(all_columns) != len(all_columns_frozen):
        # Case-collision batch: merge values across case variants per event
        # and bind against the canonical column. The first value that is not
        # empty wins, else the first that is not null: an empty spelling must
        # not hide the value another spelling of the field carries.
        # StreamingEventProcessor._spelled_rows records the spelling by the same
        # rule, so output prints each stored value under its own name.
        canonical_lower = tuple(col.lower() for col in all_columns)
        rows = []
        lower = str.lower
        for event in batch:
            # The variants usually sit in different events: fold the keys in C
            # and merge key by key only for an event holding two spellings.
            merged: dict[str, Any] = dict(zip(map(lower, event), event.values(), strict=True))
            if len(merged) != len(event):
                merged = {}
                for k, v in event.items():
                    kl = k.lower()
                    kept = merged.get(kl)
                    if kept is None or (kept == "" and v is not None and v != ""):
                        merged[kl] = v
            rows.append(tuple(map(merged.get, canonical_lower)))
        return rows
    if uniform and len(all_columns) > 1:
        # Every event shares the first event's columns (a stable source).
        row_getter = operator.itemgetter(*all_columns)
        return [row_getter(event) for event in batch]
    return [tuple(map(event.get, all_columns)) for event in batch]


def _load_native_kernel():
    """Return ``(module, None)``, or ``(None, reason)`` when it cannot be used.

    An extension built from an older ``flatten_kernel.py`` would silently apply
    the old flattening rules, so it counts as unavailable. Frozen builds ship no
    source to compare against; their extension is built in the same job.
    """
    try:
        native = importlib.import_module("zircolite._flatten_native")
    except ImportError as exc:
        return None, (f"native extension unavailable ({exc}); build it by rerunning pdm install, "
                      "uv sync or poetry install with a C compiler available")
    try:
        source = Path(__file__).with_name("flatten_kernel.py").read_bytes()
    except OSError:
        return native, None
    if getattr(native, "SOURCE_SHA256", None) != hashlib.sha256(source).hexdigest():
        return None, ("native extension is older than flatten_kernel.py; rebuild it by rerunning "
                      "pdm install, uv sync or poetry install")
    return native, None


def select_flatten_kernel(backend):
    """Choose native ingestion once; source checkouts need no compiler to run."""
    if backend not in ("auto", "python", "cython"):
        raise ValueError(f"Unknown flatten_backend: {backend}")
    if backend != "python":
        native, reason = _load_native_kernel()
        if native is not None:
            return native
        if backend == "cython":
            raise RuntimeError(f"Cython flattening cannot be used: {reason}, or use --flatten-backend auto")
    from . import flatten_kernel

    return flatten_kernel


class StreamingEventProcessor:
    """
    Single-pass streaming processor that combines extraction, flattening, and DB insertion.

    This eliminates intermediate file I/O and double JSON parsing by processing events
    as they are extracted from EVTX/XML/Auditd sources and directly inserting them
    into the SQLite database in batches.

    Supports early event filtering based on channel/eventID to skip events that won't
    match any detection rules.
    """

    __slots__ = (
        "_alt_spelling_cols",
        "_batch_runs",
        # Event filter config (from the field-mappings config)
        "_channel_field_paths",
        "_channel_field_plan",
        # Last field path that yielded a Channel/EventID value; tried first on
        # the next event since a file's schema is stable
        "_channel_path_hint",
        # DB column caching
        "_column_spellings",
        "_db_columns",
        "_detected_time_field",
        "_event_filter_config_enabled",
        "_event_is_wanted",
        "_eventid_field_paths",
        "_eventid_field_plan",
        "_eventid_path_hint",
        "_events_filtered_count",
        "_events_time_filtered_count",
        "_evtx_eventid_text_only",
        "_evtx_filter_paths",
        "_evtx_progress_path",
        "_evtx_struct_filter_eligible",
        "_failed_splits",
        "_failed_transforms",
        "_filter_all_sources",
        # Channel/EventID reader of the flattening kernel (event_filter_values)
        "_filter_values",
        "_filtering_enabled",
        "_flatten_impl",
        "_had_parse_error",
        # Time filter cache – includes string bounds for comparison
        "_has_time_filter",
        "_ignore_source_condition",
        # Where read_progress looks: the open input, or the EVTX records read
        # (_records_read), against its size or record count
        "_input",
        "_input_total",
        # Sorted-column caching for _insert_batch
        "_last_column_frozenset",
        "_last_insert_columns",
        "_last_insert_stmt",
        "_last_sorted_columns",
        "_last_spelled_frozenset",
        "_last_stray",
        # Field path trie of the flattening kernel: key -> [dotted path,
        # resolved (raw_name, mapped_key) or _EXCLUDED_SENTINEL, nested node,
        # plain column, seen]
        "_path_trie",
        "_path_trie_entries",
        # Row ID of the placeholder a slice starts its table with, while it is there
        "_placeholder_row",
        "_real_fields_lower",
        "_records_read",
        "_reserved_field_seen",
        # Exclusion and mapping lookup for one field path
        "_resolve_path",
        # Leaf keys whose schema bookkeeping is already done (skip repeat work)
        "_seen_leaf_keys",
        "_seen_real_keys",
        # INSERT statement and row getter per event key set (see _insert_shapes)
        "_shape_inserts",
        "_skipped_records",
        "_source_values",
        # Field names that need alias/split/transform handling. Leaves whose
        # mapped or raw name is absent here take the ultra-fast leaf path.
        "_special_fields",
        "_spelled_groups",
        "_spelling_cache",
        "_spelling_tables_ready",
        "_time_after",
        "_time_before",
        # One-shot flag: warn once when --timefield value is absent from events
        "_timefield_warned",
        "_timestamp_auto_detect",
        # Timestamp config (from the field-mappings config)
        "_timestamp_detection_fields",
        "_transform_func_cache",
        "_transform_memos",
        "_transforms_baked",
        "_verified_columns",
        "aliases",
        # Archive password for encrypted zip/7z files
        "archive_password",
        "args_config",
        "batch_size",
        "chosen_input",
        # Caches
        "compiled_code_cache",
        "config_file",
        # Schema tracking
        "discovered_fields",
        "enabled_transforms_set",
        # Event filtering (early skip based on channel/eventID)
        "event_filter",
        "evtx_threads",
        # Config data (loaded once)
        "field_exclusions",
        "field_mappings",
        "field_split_list",
        "field_types",
        "flattening_info",
        "fulltext_capture",
        "logger",
        "rounded_integer_fields",
        "sources_by_shape",
        # EVTX parsing strictness
        "strict_evtx",
        "time_field",
        "transform_categories",
        "transforms",
        "transforms_dir",
        "transforms_enabled",
        "useless_values",
    )
    enabled_transforms_set: frozenset[Any] | None
    _detected_time_field: str | None

    def __init__(
        self,
        config_file: str,
        args_config: Any,
        processing_config: ProcessingConfig | None = None,
        *,
        logger: logging.Logger | None = None,
        event_filter: "EventFilter | None" = None,
        _raw_config: dict | None = None,
    ):
        """
        Initialize StreamingEventProcessor.

        Args:
            config_file: Path to field mappings configuration file
            args_config: Argparse namespace with input format options
            processing_config: Processing configuration (uses defaults if None)
            logger: Logger instance (creates default if None)
            event_filter: Optional EventFilter for early event filtering based on channel/eventID
            _raw_config: Pre-parsed field mappings dict – when provided, skips
                         re-reading ``config_file`` from disk (used by parallel
                         workers to avoid redundant I/O).
        """
        proc = processing_config or ProcessingConfig()

        self.logger = logger or logging.getLogger(__name__)
        self.config_file = config_file
        self.time_field = proc.time_field
        self.fulltext_capture = proc.fulltext_capture
        self._reserved_field_seen = False
        self.args_config = args_config
        self.batch_size = proc.batch_size
        kernel = select_flatten_kernel(proc.flatten_backend)
        self.flattening_info = {
            "requested": proc.flatten_backend,
            "selected": "cython" if kernel.__name__.endswith("_flatten_native") else "python",
            "module": kernel.__name__, "path": kernel.__file__,
        }
        if proc.flatten_backend == "auto" and self.flattening_info["selected"] == "python":
            self.flattening_info["reason"] = _load_native_kernel()[1]
        self._flatten_impl = kernel.flatten_event
        self._batch_runs = kernel.batch_runs
        self._source_values = kernel.source_values
        self._filter_values = kernel.event_filter_values
        self._event_is_wanted = kernel.event_is_wanted
        self.archive_password = proc.archive_password
        self.strict_evtx = proc.strict_evtx
        self.evtx_threads = proc.evtx_threads

        # Event filter for early filtering based on channel/eventID
        self.event_filter = event_filter
        self._events_filtered_count = 0
        self._events_time_filtered_count = 0
        self._skipped_records = 0
        self._had_parse_error = False
        self._input: Any = None
        self._input_total = 0
        self._evtx_progress_path: str | None = None
        self._records_read = 0
        # Pre-compute filtering enabled flag (avoids repeated checks in hot loop)
        self._filtering_enabled = event_filter is not None and event_filter.is_enabled

        # Schema tracking - fields discovered during streaming
        self.discovered_fields: dict = {}  # field_name_lower -> original_field_name
        # field_name -> SQLite declaration. Both carry COLLATE NOCASE: a field
        # is typed from the first value ever seen for it, so a numeric first
        # value would otherwise leave the column comparing text case-sensitively
        # for the rest of the run -- and a later string value silently stopped
        # matching. NOCASE on an INTEGER column costs nothing: numeric equality
        # and range comparisons are unaffected.
        self.field_types: dict = {}
        # Fields that held an integer SQLite can only store as REAL
        self.rounded_integer_fields: set[str] = set()
        # Leaf keys already passed through schema bookkeeping. Shares the
        # lifetime of discovered_fields (never cleared mid-instance).
        self._seen_leaf_keys: set = set()
        # Non-split (real) fields seen across events; never cleared on trie reset.
        self._real_fields_lower: set[str] = set()
        self._seen_real_keys: set[str] = set()

        # Event-filter path hints (populated lazily during streaming)
        self._channel_path_hint: tuple | None = None
        self._eventid_path_hint: tuple | None = None

        # Caches for transforms
        self.compiled_code_cache: dict = {}
        self._transform_func_cache: dict = {}
        self._transform_memos: dict[str, _TransformMemo] = {}
        self._failed_transforms: set[str] = set()
        self._failed_splits: set[str] = set()

        # DB column caching for batch inserts (avoid repeated PRAGMA queries)
        self._db_columns: set | None = (
            None  # Set of known columns in DB, None = needs refresh
        )
        # Lower-cased column name -> the spelling the column was created with
        self._column_spellings: dict[str, str] = {}
        # Exact-case keys verified present in _db_columns, and those differing from canonical spelling
        self._verified_columns: set[str] = set()
        self._alt_spelling_cols: set[str] = set()
        # Persistent spelling-ID cache and table-existence flag for record_spellings
        self._spelling_cache: dict[tuple[str, ...], int] = {}
        self._spelling_tables_ready = False
        # (column spelling, batch spellings) for each column a batch spells otherwise
        self._spelled_groups: tuple[tuple[str, tuple[str, ...]], ...] = ()
        self._last_spelled_frozenset: frozenset = frozenset()
        self._last_insert_stmt: str | None = None  # Cached INSERT statement
        self._last_insert_columns: tuple | None = (
            None  # Columns used in cached statement (as tuple for comparison)
        )

        # Pre-parse the bounds once; events are parsed to the same type per event
        self._has_time_filter = (
            proc.time_after != "1970-01-01T00:00:00"
            or proc.time_before != "9999-12-12T23:59:59"
        )
        if self._has_time_filter:
            self._time_after = parse_timestamp(proc.time_after)
            self._time_before = parse_timestamp(proc.time_before)
        else:
            self._time_after = None
            self._time_before = None

        # Deterministic precedence when several *_input flags are truthy (API
        # edge; the CLI always sets exactly one)
        self.chosen_input = (
            format_from_args(args_config).args_flag
            if args_config
            else DEFAULT_INPUT_FORMAT.args_flag
        )

        # Sorted-column caching for _insert_batch
        self._last_column_frozenset: frozenset = frozenset()
        self._last_sorted_columns: tuple[str, ...] = ()
        self._placeholder_row: int | None = None
        self._last_stray: frozenset[str] = frozenset()
        self._shape_inserts: dict[frozenset, tuple[str, Callable[[dict], tuple], frozenset[str],
                                                   Callable[[dict], tuple]]] = {}
        # Enabled by the core only for a freshly ingested EVTX database.
        self.sources_by_shape: dict[frozenset[str], set[tuple]] | None = None

        # Load field mappings config (includes event_filter and timestamp_detection)
        self._load_config(_raw_config=_raw_config)
        if self.fulltext_capture:
            configured = [*self.field_mappings.values(), *self.aliases.values()]
            configured += [spec.alias_name for specs in self._transforms_baked.values()
                           for spec in specs if spec.alias_name]
            if any(isinstance(name, str) and name.lower() == FIELD for name in configured):
                raise ValueError(f"Mapping or alias uses reserved keyword-search name {FIELD}")

        # Recompute after config load: event_filter.enabled can disable filtering
        self._filtering_enabled = (
            self._filtering_enabled and self._event_filter_config_enabled
        )
        if self._filtering_enabled:
            writer = self._filter_field_writer()
            if writer is not None:
                self._filtering_enabled = False
                self.logger.info(
                    f"[+] Event filter disabled: {writer} can change Channel or EventID"
                )

        # Timestamp auto-detection state
        self._detected_time_field = None
        self._timefield_warned = False

        # Called once per field path: the flattening kernel keeps the answers
        # in its path trie.
        def _resolve_path(raw_field_name: str, last_part: str):
            for exclusion in self.field_exclusions:
                if exclusion in raw_field_name:
                    return _EXCLUDED_SENTINEL
            mapped_key = self.field_mappings.get(raw_field_name)
            if mapped_key is None:
                mapped_key = _NON_ALNUM_RE.sub("", last_part)
            return (raw_field_name, mapped_key)

        self._resolve_path = _resolve_path
        self._path_trie: dict = {}
        self._path_trie_entries = 0

    def _load_config(self, *, _raw_config: dict | None = None):
        """Load field mappings configuration (supports JSON and YAML formats).

        When *_raw_config* is provided the disk read is skipped, which
        eliminates redundant I/O when many parallel workers share the
        same configuration file.
        """
        config = _raw_config or load_field_mappings(
            self.config_file, logger=self.logger
        )
        self.field_exclusions = tuple(config["exclusions"])
        self.field_mappings = config["mappings"]
        self.useless_values = (
            frozenset(config["useless"]) if config["useless"] else frozenset()
        )
        self.aliases = config["alias"]
        self.field_split_list = config["split"]
        self.transforms = config["transforms"]
        self.transforms_enabled = config["transforms_enabled"]

        # Resolve transforms_dir (default: transforms/ relative to config file)
        transforms_dir_raw = config.get("transforms_dir", "transforms/")
        config_dir = Path(self.config_file).parent
        self.transforms_dir = (config_dir / transforms_dir_raw).resolve()

        # Resolve external file-based transforms (type: python_file)
        self._resolve_file_transforms()

        # Load enabled_transforms list for quick enable/disable control
        # If present, only transforms in this list are enabled (overrides per-transform 'enabled' flag)
        enabled_list = config.get("enabled_transforms", None)
        if enabled_list is not None:
            self.enabled_transforms_set = frozenset(enabled_list)
        else:
            # If no list provided, fall back to per-transform 'enabled' flag (set to None)
            self.enabled_transforms_set = None

        # Load transform categories for --transform-category support
        self.transform_categories = config.get("transform_categories", {})

        # --all-transforms bypasses per-transform source_condition gating
        self._ignore_source_condition = False

        # Handle CLI overrides: --all-transforms and --transform-category
        if self.args_config:
            if getattr(self.args_config, "all_transforms", False):
                # Enable ALL defined transforms by collecting every alias_name
                all_aliases = []
                for field_name, field_transforms in self.transforms.items():
                    for t in field_transforms:
                        alias = t.get("alias_name", "")
                        if alias:
                            all_aliases.append(alias)
                        elif not t.get("alias", True):
                            # Non-alias transforms are identified by field name
                            all_aliases.append(field_name)
                self.enabled_transforms_set = frozenset(all_aliases)
                # Also ensure transforms engine is on
                self.transforms_enabled = True
                # "All" means all: no shipped transform lists xml_input or
                # csv_input in its source_condition, so honouring that gate here
                # would make the flag a no-op for those formats.
                self._ignore_source_condition = True
            elif getattr(self.args_config, "transform_categories", None):
                # Enable transforms belonging to the requested categories
                requested = self.args_config.transform_categories
                combined = (
                    set(self.enabled_transforms_set)
                    if self.enabled_transforms_set
                    else set()
                )
                for cat_name in requested:
                    cat_transforms = self.transform_categories.get(cat_name, [])
                    if not cat_transforms:
                        self.logger.warning(
                            f"    [!] Unknown transform category: '{cat_name}'"
                        )
                    combined.update(cat_transforms)
                self.enabled_transforms_set = frozenset(combined)
                self.transforms_enabled = True
                self._warn_if_no_transform_applies(requested)

        # Load event filter field paths from config (defaults provided by load_field_mappings)
        # Pre-split dot-notation paths into tuples for nested access
        event_filter_cfg = config.get("event_filter", {})
        self._event_filter_config_enabled = event_filter_cfg.get("enabled", True)
        self._filter_all_sources = event_filter_cfg.get("filter_all_sources", False)
        self._channel_field_paths = tuple(
            tuple(p.split(".")) for p in event_filter_cfg.get("channel_fields", [])
        )
        self._eventid_field_paths = tuple(
            tuple(p.split(".")) for p in event_filter_cfg.get("eventid_fields", [])
        )
        self._channel_field_plan = _field_path_plan(self._channel_field_paths)
        self._eventid_field_plan = _field_path_plan(self._eventid_field_paths)
        ev_ch = {p for p in self._channel_field_paths if p and p[0] == "Event"}
        ev_eid = {p for p in self._eventid_field_paths if p and p[0] == "Event"}
        self._evtx_struct_filter_eligible = (
            ev_ch == {("Event", "System", "Channel")}
            and bool(ev_eid)
            and ev_eid <= {("Event", "System", "EventID"), ("Event", "System", "EventID", "#text")}
        )
        self._evtx_eventid_text_only = ev_eid == {("Event", "System", "EventID", "#text")}
        # A plain EventID is not one of the configured values when only its #text is.
        self._evtx_filter_paths = self._evtx_struct_filter_eligible and not self._evtx_eventid_text_only

        # Load timestamp detection config (defaults provided by load_field_mappings)
        timestamp = config.get("timestamp_detection", {})
        self._timestamp_detection_fields = tuple(timestamp.get("detection_fields", []))
        self._timestamp_auto_detect = timestamp.get("auto_detect", True)
        if not self.time_field:
            # Honor the config's default timestamp field when none was requested
            self.time_field = timestamp.get("default_field", "SystemTime")

        # Bake transform dicts to NamedTuples for fast access in the hot path
        self._transforms_baked: dict[str, list[_TransformSpec]] = {}
        for field_name, field_transforms in self.transforms.items():
            for t in field_transforms:
                if not t.get("source_condition"):
                    # An empty source_condition matches no input type: the
                    # transform would be silently skipped for every event
                    self.logger.warning(
                        f"    [!] Transform on field '{literal(field_name)}' has no "
                        f"source_condition and will never run"
                    )
            self._transforms_baked[field_name] = [
                _TransformSpec(
                    alias_name=t.get("alias_name", ""),
                    alias=t.get("alias", True),
                    source_condition=frozenset(t.get("source_condition", [])),
                    enabled=t.get("enabled", True),
                    code=t.get("code", ""),
                )
                for t in field_transforms
            ]

        # Bake only transforms which can run for this input and selection.
        # This also lets inactive transform fields take the simple leaf path.
        self._transforms_baked = {
            name: [spec for spec in specs if self._transform_applies(name, spec)]
            for name, specs in self._transforms_baked.items()
        } if self.transforms_enabled else {}
        self._transforms_baked = {name: specs for name, specs in self._transforms_baked.items() if specs}
        if self.transforms_enabled:
            seen_codes: set[str] = set()
            for specs in self._transforms_baked.values():
                for spec in specs:
                    if spec.code and spec.code not in seen_codes:
                        seen_codes.add(spec.code)
                        self._get_transform_func(spec.code)

        # Fields that require alias, split, or transform handling. A leaf whose
        # mapped key and raw name are both absent here cannot produce extra
        # columns, so it skips the alias/split/transform lookups entirely.
        # Transform fields only count when the engine is enabled, mirroring the
        # ``not transforms_enabled`` short-circuit in the per-leaf fast path.
        special_fields = set(self.aliases) | set(self.field_split_list)
        if self.transforms_enabled:
            special_fields |= set(self._transforms_baked)
        self._special_fields = special_fields

    def _transform_applies(self, field_name: str, spec: _TransformSpec) -> bool:
        enabled = ((spec.alias_name or field_name) in self.enabled_transforms_set
                   if self.enabled_transforms_set is not None else spec.enabled)
        return enabled and (self._ignore_source_condition or self.chosen_input in spec.source_condition)

    def _filter_field_writer(self) -> str | None:
        """Name the configured field that can write Channel/EventID, if any.

        The filter reads Channel and EventID from their configured source paths.
        It is decided once here, from the configuration: a mapping from another
        path, an alias or a transform that writes either column makes those
        paths unreliable, so the filter is turned off rather than consulted.
        """
        filter_columns = {"channel", "eventid"}
        source_paths = {
            "channel": {".".join(path) for path in self._channel_field_paths},
            "eventid": {".".join(path) for path in self._eventid_field_paths},
        }
        for raw, mapped in self.field_mappings.items():
            column = str(mapped).lower()
            if column in filter_columns and raw not in source_paths[column]:
                return f"the mapping '{raw}' -> '{mapped}'"
        for raw, alias in self.aliases.items():
            if str(alias).lower() in filter_columns:
                return f"the alias '{raw}' -> '{alias}'"
        for name, specs in self._transforms_baked.items():
            if any(spec.alias and spec.alias_name.lower() in filter_columns for spec in specs):
                return f"a transform on '{name}'"
            if all(spec.alias for spec in specs):
                continue
            # A transform can be named by a raw path or its mapped field. An
            # ordinary alias also receives a non-alias transform's new value.
            for raw in {name, *self.field_mappings, *self.aliases}:
                mapped = self.field_mappings.get(raw)
                # Any suffix can be a literal leaf key containing dots.
                parts = raw.split(".")
                mapped_names = (mapped,) if mapped is not None else tuple(
                    _NON_ALNUM_RE.sub("", ".".join(parts[index:]))
                    for index in range(len(parts))
                )
                for mapped in mapped_names:
                    if name not in (raw, mapped):
                        continue
                    outputs = (name, mapped, self.aliases.get(raw), self.aliases.get(mapped))
                    if any(column is not None and column.lower() in filter_columns for column in outputs):
                        return f"a transform on '{name}'"
        return None

    def _resolve_file_transforms(self):
        """Resolve python_file transforms by loading code from external files.

        Transforms with ``type: python_file`` have their ``file`` key resolved
        relative to ``self.transforms_dir``.  The file contents are stored in the
        ``code`` key so that the rest of the processing pipeline (compilation,
        caching, execution) remains unchanged.

        Transforms with ``type: python`` (or missing type) are left untouched
        (backward compatible).
        """
        copied_map = False
        for field_name, field_transforms in list(self.transforms.items()):
            updated = None
            for index, transform in enumerate(field_transforms):
                ttype = transform.get("type", "python")
                if ttype != "python_file":
                    continue
                rel_path = transform.get("file", "")
                if not rel_path:
                    self.logger.warning(
                        f"    [!] Transform for '{literal(field_name)}' has type python_file but no 'file' key – skipped"
                    )
                    code = _NOOP_TRANSFORM_CODE
                else:
                    file_path = Path(rel_path)
                    if not file_path.is_absolute():
                        file_path = self.transforms_dir / file_path
                    try:
                        stat = file_path.stat()
                        code = _read_transform(str(file_path), stat.st_mtime_ns, stat.st_size)
                    except FileNotFoundError:
                        self.logger.error(
                            f"    [!] Transform file not found: {literal(file_path)} (field '{literal(field_name)}')"
                        )
                        code = _NOOP_TRANSFORM_CODE
                    except Exception as exc:
                        self.logger.error(
                            f"    [!] Error reading transform file {literal(file_path)}: {literal(exc)}"
                        )
                        code = _NOOP_TRANSFORM_CODE
                if updated is None:
                    updated = list(field_transforms)
                updated[index] = {**transform, "code": code}
            if updated is not None:
                if not copied_map:
                    self.transforms = dict(self.transforms)
                    copied_map = True
                self.transforms[field_name] = updated

    def _extract_event_filter_fields(self, event_dict: dict) -> tuple:
        """Channel and EventID of a raw event for early filtering, failing open.

        Every configured path is read (dot notation for nested fields, a
        ``#text`` value for XML-derived events). When the paths present in the
        event disagree, the value is None and the filter keeps the event: see
        ``flatten_kernel.event_filter_values``, which runs compiled.

        Returns ``(channel, eventid)``: a non-empty str or None, an int or None.
        """
        channel, self._channel_path_hint, eventid, self._eventid_path_hint = self._filter_values(
            event_dict, self._channel_field_plan, self._channel_path_hint,
            self._eventid_field_plan, self._eventid_path_hint,
        )
        return channel, eventid

    def _get_nested_value(self, obj: dict, parts: tuple) -> Any:
        """
        Get a value from a nested dictionary using pre-split path parts.

        Args:
            obj: The dictionary to search
            parts: Pre-split path tuple (e.g., ("Event", "System", "Channel"))

        Returns:
            The value at the path, or None if not found
        """
        if not parts or not isinstance(obj, dict):
            return None

        current: Any = obj

        for part in parts:
            if not isinstance(current, dict):
                return None
            current = current.get(part)
            if current is None:
                return None

        return current

    def _detect_timestamp_field(self, flattened_event: dict) -> str | None:
        """
        Auto-detect the timestamp field from a flattened event.

        Tries the default time_field first, then falls back to configured
        detection fields in order of priority.

        Args:
            flattened_event: A flattened event dictionary

        Returns:
            The name of the detected timestamp field, or None if not found
        """
        # First, try the explicitly configured time_field (if set)
        if self.time_field and self.time_field in flattened_event:
            return self.time_field

        # If auto-detect is enabled, try detection fields from config
        if self._timestamp_auto_detect:
            for field in self._timestamp_detection_fields:
                if field in flattened_event:
                    return field

        return None

    def _is_filter_active(self) -> bool:
        """Whether early channel/eventID filtering applies to the current input."""
        return (
            self._filtering_enabled
            and self.event_filter is not None
            and (self._filter_all_sources or self.chosen_input not in _NON_WINDOWS_INPUTS)
        )

    def _should_process_event(self, event_dict: dict) -> bool:
        """
        Check if an event should be processed based on the event filter.

        This is a fast check performed before expensive flattening operations.

        Args:
            event_dict: Raw event dictionary

        Returns:
            True if the event should be processed, False if it can be skipped
        """
        # Fast path: use pre-computed flag instead of repeated attribute checks
        if not self._filtering_enabled:
            return True
        if self.event_filter is None:
            return True
        # channel/eventID semantics are Windows-specific; unless the config
        # opts in (filter_all_sources), skip filtering for non-Windows inputs
        if not self._filter_all_sources and self.chosen_input in _NON_WINDOWS_INPUTS:
            return True
        if self._event_is_wanted(event_dict, self._evtx_filter_paths, self._channel_field_plan,
                                 self._eventid_field_plan, self.event_filter.bounds):
            return True
        self._events_filtered_count += 1
        return False

    def _evtx_early_filter_allows(self, raw_data: str | bytes) -> bool | None:
        """Early-filter an EVTX JSON record using a typed msgspec struct.

        Assumes the standard single-``<Event>``-root EVTX JSON envelope; other
        shapes fall back to full decoding. Returns ``True`` to keep, ``False``
        to drop (incrementing ``_events_filtered_count``), or ``None`` when the
        JSON shape must fall back to full ``loads`` + ``_should_process_event``.
        Syntax errors raise ``JSONDecodeError`` so the caller records skipped
        rows and honors ``strict_evtx``.
        """
        if self.event_filter is None:
            return True
        try:
            envelope = decode_evtx_filter(raw_data)
        except JSONValidationError:
            return None
        if envelope.Event is None or envelope.Event.System is None:
            return None
        system = envelope.Event.System
        raw_ch = system.Channel
        if isinstance(raw_ch, dict):
            raw_ch = raw_ch.get("#text")
        channel = raw_ch if isinstance(raw_ch, str) and raw_ch else None

        raw_eid = system.EventID
        if raw_eid is None or raw_eid == "":
            eventid: int | None = None
        else:
            if isinstance(raw_eid, dict):
                raw_eid = raw_eid.get("#text")
                # Support EventID.#text-only configs when EventID nests a second #text mapping.
                if self._evtx_eventid_text_only and isinstance(raw_eid, dict):
                    raw_eid = raw_eid.get("#text")
            elif self._evtx_eventid_text_only:
                raw_eid = None
            if type(raw_eid) is int:
                eventid = raw_eid
            elif raw_eid is not None and raw_eid != "":
                try:
                    eventid = int(raw_eid)
                except (ValueError, TypeError):
                    eventid = None
            else:
                eventid = None

        should_process = self.event_filter.should_process_event(channel, eventid)
        if not should_process:
            self._events_filtered_count += 1
            return False
        return True

    @property
    def events_filtered_count(self) -> int:
        """Return the number of events skipped by the event filter."""
        return self._events_filtered_count

    @property
    def has_time_filter(self) -> bool:
        """Return True when --after/--before narrow the range being processed."""
        return self._has_time_filter

    @property
    def events_time_filtered_count(self) -> int:
        """Return the number of events skipped by --after/--before.

        Kept separate from the channel/eventID count: the two drop events at
        different stages and conflating them would make the per-file "filtered"
        column ambiguous.
        """
        return self._events_time_filtered_count

    def _warn_if_no_transform_applies(self, requested: list[str]) -> None:
        """Warn when the selected transforms all exclude the current input format.

        Every transform is gated on ``source_condition``, so asking for a
        category that names none of them produces no enrichment at all -- and
        silently, which reads as "these transforms found nothing".
        """
        selected = self.enabled_transforms_set or frozenset()
        for field_transforms in self.transforms.values():
            for transform in field_transforms:
                name = transform.get("alias_name") or ""
                if (name or "") in selected and self.chosen_input in transform.get(
                    "source_condition", []
                ):
                    return
        self.logger.warning(
            f"[yellow]   [!] No transform in {', '.join(requested)} applies to "
            f"{self.chosen_input} input; no enrichment field will be created[/]"
        )

    @property
    def ingest_degraded(self) -> bool:
        """Whether the last file failed to ingest fully.

        A file Zircolite could not read in full is reported as partial, never
        as a clean run with fewer events.
        """
        return self._had_parse_error or (self._skipped_records > 0)

    def _note_skipped_record(self, source: str, exc: Exception) -> None:
        """Record an unparsable record. A silent skip reads as 'no events here'."""
        self._skipped_records += 1
        if self._skipped_records == 1:
            self.logger.debug(f"Skipping unparsable record in {source}: {exc}")

    def _note_recovered_xml(self, source: str, error_log: Any) -> None:
        """Flag an XML file lxml had to recover: what was read is not what was written.

        Recovery drops the offending characters or markup and carries on, so
        the records around an error arrive incomplete rather than missing. The
        file is marked degraded.
        """
        from lxml import etree  # type: ignore[attr-defined]

        errors = [e for e in error_log if e.level >= etree.ErrorLevels.ERROR]
        if not errors:
            return
        self._had_parse_error = True
        first = errors[0]
        self.logger.warning(
            f"[yellow]    [!] Recovered from {len(errors):,} XML error(s) in "
            f"{literal(Path(source).name)} (first at line {first.line}: "
            f"{literal(first.message)}); the records concerned may be incomplete[/]"
        )

    def _get_transform_func(self, code):
        """Get or create cached transform function."""
        func = self._transform_func_cache.get(code)
        if func is not None:
            return func
        try:
            byte_code = self.compiled_code_cache.get(code)
            if byte_code is None:
                byte_code = _compile_transform(code)
                self.compiled_code_cache[code] = byte_code
            func = _exec_transform(byte_code, self.RestrictedPython_BUILTINS)
            if func:
                self._transform_func_cache[code] = func
                if _keeps_no_state(code):
                    self._transform_memos[code] = _TransformMemo()
            return func
        except Exception as e:
            # Warn once, not once per value: a transform on CommandLine that
            # fails to compile would otherwise emit one line per event.
            if code not in self._failed_transforms:
                self._failed_transforms.add(code)
                snippet = code[:80].replace("\n", " ")
                self.logger.warning(
                    f"[yellow]   [!] Transform compilation failed: {literal(e)} "
                    f"(code: {snippet!r})[/]"
                )
            return None

    def _transform_value(self, code, param):
        """Transform a value, or recall the result when the value repeats.

        A failing transform falls back to the untransformed value rather than
        losing the event, but it is reported: an alias column quietly holding raw
        values makes every rule written against the derived field stop matching.
        """
        memo = None
        kind = type(param)
        # Not floats: 1.0 and 1 are the same dict key
        if kind is int or (kind is str and len(param) <= _MEMO_VALUE_CHARS):
            memo = self._transform_memos.get(code)
            if memo is not None:
                # The memo itself stands for "not there": None is a result
                known = memo.results.get(param, memo)
                if known is not memo:
                    return known
        try:
            func = self._get_transform_func(code)
            if not func:
                return param
            result = func(param)
            if memo is not None:
                memo.store(param, result)
            return result
        except Exception as exc:
            if code not in self._failed_transforms:
                self._failed_transforms.add(code)
                snippet = code[:80].replace("\n", " ")
                self.logger.warning(
                    f"[yellow]   [!] Transform failed at runtime, values left "
                    f"untransformed: {literal(exc)} (code: {snippet!r})[/]"
                )
            return param

    def _flatten_event(self, event_dict: dict, filename: str) -> dict | None:
        # Keyword search reads the source values, before mapping, exclusions
        # and transforms change them.
        text = self._source_values(event_dict) if self.fulltext_capture else None
        flat = self._flatten_impl(self, event_dict, filename)
        if flat is not None and text is not None:
            reserved = [key for key in flat if key.lower() == FIELD]
            if reserved:
                # Refusing the event would let anyone who controls a field name
                # hide it from every rule. Its value is in the text already.
                for key in reserved:
                    del flat[key]
                    if key != FIELD:
                        self.field_types.pop(key, None)
                if not self._reserved_field_seen:
                    self._reserved_field_seen = True
                    self.logger.warning(
                        f"[yellow]   [!] Events in {literal(filename)} carry a field named {FIELD}: "
                        "only keyword rules read its value[/]"
                    )
            flat[FIELD] = text
            self.discovered_fields[FIELD] = FIELD
            self.field_types[FIELD] = "TEXT"
        return flat

    def _track_input(self, handle: Any) -> None:
        """Let ``read_progress`` follow ``handle`` through the file under it.

        Compressed streams hand down the descriptor of the compressed file, so
        its offset still measures progress against its size on disk.
        """
        try:
            fd = handle.fileno()
            size = os.fstat(fd).st_size
            os.lseek(fd, 0, os.SEEK_CUR)
        except (OSError, ValueError, AttributeError):
            return
        self._input, self._input_total = handle, size

    def read_progress(self) -> tuple[int, int]:
        """How far the file being read is, as ``(done, total)``; ``(0, 0)`` when unknown."""
        total = self._input_total
        if not total:
            path = self._evtx_progress_path
            if path is None:
                return 0, 0
            from .parallel import evtx_record_count

            self._evtx_progress_path = None
            total = self._input_total = evtx_record_count(path)
            if not total:
                return 0, 0
        handle = self._input
        if handle is None:
            return min(self._records_read, total), total
        # A reader closes its file once through it, and the descriptor's
        # number can then belong to another file.
        if handle.closed:
            return total, total
        try:
            done = os.lseek(handle.fileno(), 0, os.SEEK_CUR)
        except (OSError, ValueError):
            return 0, 0
        return min(done, total), total

    @property
    def RestrictedPython_BUILTINS(self) -> dict[str, Any]:
        """Shared RestrictedPython builtins dict, built on first access."""
        return _get_restricted_builtins()

    def stream_evtx_events(self, evtx_file: str) -> Generator[dict, None, None]:
        """Stream and flatten events from an EVTX file (supports .evtx inside .gz/.bz2/.zip/.7z).

        ``evtx_file`` may also be an ``EvtxSlice``, read through ``SliceReader``.
        """
        parser_cls = _get_evtx_parser()
        tmp_path = None
        slice_source = None
        try:
            filepath = Path(evtx_file)
            filename = filepath.name
            path_to_parse = str(filepath)
            suffix = filepath.suffix.lower()

            if suffix in COMPRESSED_SUFFIXES:
                with open_maybe_compressed(
                    evtx_file, password=self.archive_password
                ) as f:
                    fd, tmp_path = tempfile.mkstemp(suffix=".evtx")
                    fd_handle: int | None = fd
                    try:
                        # Chunked copy keeps memory bounded for large
                        # compressed EVTX members
                        with os.fdopen(fd, "wb") as out:
                            fd_handle = None  # os.fdopen takes ownership of fd
                            shutil.copyfileobj(f, out)
                        path_to_parse = tmp_path
                    except Exception:
                        if fd_handle is not None:
                            with contextlib.suppress(OSError):
                                os.close(fd_handle)
                        if tmp_path and os.path.exists(tmp_path):
                            with contextlib.suppress(OSError):
                                os.unlink(tmp_path)
                        raise

            if isinstance(evtx_file, EvtxSlice):
                slice_source = SliceReader(evtx_file)
            source: Any = slice_source if slice_source is not None else path_to_parse
            parser = (parser_cls(source, number_of_threads=self.evtx_threads)
                      if self.evtx_threads is not None else parser_cls(source))
            fulltext = self.fulltext_capture
            flatten_event = self._flatten_event
            flatten_impl = self._flatten_impl
            json_loads = loads
            filter_active = self._is_filter_active()
            use_evtx_struct_filter = filter_active and self._evtx_struct_filter_eligible
            evtx_early_filter = self._evtx_early_filter_allows
            should_process = self._should_process_event  # Local reference for speed
            probe_remaining = _EVTX_FILTER_PROBE_RECORDS if use_evtx_struct_filter else 0
            probe_dropped = 0
            # Row IDs past a slice's bound would repeat the next slice's.
            bound = None
            if isinstance(evtx_file, EvtxSlice):
                self._input_total = bound = evtx_file.records
                self._evtx_progress_path = None
            else:
                self._input_total = 0
                self._evtx_progress_path = path_to_parse

            for record in parser.records_json():
                self._records_read += 1
                if bound is not None and self._records_read > bound:
                    raise ValueError(
                        f"the slice holds more than the {bound:,} records its chunk headers claim; "
                        "the rest of it is not read"
                    )
                if record is None:
                    continue
                try:
                    if isinstance(record, Exception):
                        raise record
                    raw_data = record.get("data")
                    if raw_data is None:
                        raise ValueError("EVTX record contains no event data")
                    if use_evtx_struct_filter:
                        allowed = evtx_early_filter(raw_data)
                        if probe_remaining:
                            probe_remaining -= 1
                            if allowed is False:
                                probe_dropped += 1
                            if probe_remaining == 0 and probe_dropped < _EVTX_FILTER_MIN_DROPS:
                                use_evtx_struct_filter = False
                        if allowed is False:
                            continue
                        event_dict = json_loads(raw_data)
                        if allowed is None and not should_process(event_dict):
                            continue
                    else:
                        event_dict = json_loads(raw_data)

                        # Early filter check before expensive flattening
                        if filter_active and not should_process(event_dict):
                            continue

                    flattened = (
                        flatten_event(event_dict, filename)
                        if fulltext
                        else flatten_impl(self, event_dict, filename)
                    )
                    if flattened:
                        yield flattened
                except Exception as e:
                    self._note_skipped_record(evtx_file, e)
                    if self.strict_evtx:
                        raise StrictParseError(f"Error processing EVTX record in {evtx_file}: {e}") from e
                    continue
        except StrictParseError:
            raise
        except Exception as e:
            err_msg = str(e)
            if (
                "Invalid EVTX" in err_msg or "ElfFile0" in err_msg
            ) and Path(evtx_file).suffix.lower() == ".7z":
                    self.logger.error(
                        f"[red]    [-] Error streaming EVTX file {literal(evtx_file)}: {literal(e)}[/]\n"
                        "[yellow]   [!] This archive contains non-EVTX data (e.g. JSON). "
                        "Use [cyan]-e/--events[/] without forcing EVTX so auto-detect can run, or [cyan]--json-input[/] for JSON in archives.[/]"
                    )
                    self._had_parse_error = True
                    return
            if self.strict_evtx:
                raise StrictParseError(
                    f"Error streaming EVTX file {evtx_file}: {e}"
                ) from e
            self._had_parse_error = True
            self.logger.warning(
                f"[yellow]    [!] EVTX parsing error in {literal(evtx_file)}: {literal(e)} — "
                "recovered events before the error were kept (use [cyan]--strict[/] to abort on parse errors)[/]"
            )
        finally:
            self._evtx_progress_path = None
            if slice_source is not None:
                slice_source.close()
            if tmp_path and os.path.exists(tmp_path):
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

    @marks_degraded("JSON")
    def stream_json_events(self, json_file: str) -> Generator[dict, None, None]:
        """Stream and flatten events from a JSONL file in chunks.

        Arrays go to :meth:`stream_json_array_chunked`, which isolates errors
        per event instead of losing the whole file to one bad element.
        """
        filename = os.path.basename(json_file)
        fulltext = self.fulltext_capture
        flatten_event = self._flatten_event
        flatten_impl = self._flatten_impl
        filter_active = self._is_filter_active()
        should_process = self._should_process_event  # Local reference
        first_chunk = True

        with open_maybe_compressed(json_file, password=self.archive_password) as f:
            self._track_input(f)
            while True:
                chunk = f.read(_JSONL_CHUNK_BYTES)
                if not chunk:
                    break
                if not chunk.endswith(b"\n"):
                    tail = f.readline()
                    if tail:
                        chunk += tail
                if first_chunk:
                    chunk = chunk.removeprefix(b"\xef\xbb\xbf")
                    first_chunk = False
                try:
                    events = decode_lines(chunk)
                except JSONDecodeError:
                    events = []
                    for line in chunk.splitlines():
                        if not line.strip():
                            continue
                        line = line.removeprefix(b"\xef\xbb\xbf")
                        try:
                            events.append(loads(line))
                        except Exception as exc:
                            self._note_skipped_record(json_file, exc)
                for event_dict in events:
                    try:
                        # Early filter check before expensive flattening
                        if filter_active and not should_process(event_dict):
                            continue
                        flattened = (
                            flatten_event(event_dict, filename)
                            if fulltext
                            else flatten_impl(self, event_dict, filename)
                        )
                        if flattened:
                            yield flattened
                    except Exception as exc:
                        self._note_skipped_record(json_file, exc)
                        continue

    @marks_degraded("XML")
    def stream_xml_events(
        self, xml_file: str, extractor: "EvtxExtractor"
    ) -> Generator[dict, None, None]:
        """Stream and flatten events from an XML file using incremental parsing."""
        from lxml import etree  # type: ignore[attr-defined]

        _fh = None
        try:
            filename = Path(xml_file).name
            fulltext = self.fulltext_capture
            flatten_event = self._flatten_event
            flatten_impl = self._flatten_impl
            filter_active = self._is_filter_active()
            should_process = self._should_process_event  # Local reference
            xml_to_dict = extractor.xml_to_dict

            if Path(xml_file).suffix.lower() in COMPRESSED_SUFFIXES:
                _fh = open_maybe_compressed(xml_file, password=self.archive_password)
            else:
                _fh = open(xml_file, "rb")  # noqa: SIM115 -- closed in the finally below
            self._track_input(_fh)
            context = etree.iterparse(
                _xml_document_stream(_fh), events=("end",), recover=True
            )
            seen_events = False
            for _action, elem in context:
                # The exact name: UserData payloads such as CompatibilityFixEvent
                # belong to the record around them
                if elem.tag == "Event" or elem.tag.endswith("}Event"):
                    seen_events = True
                    try:
                        ns = ""
                        if "}" in elem.tag:
                            ns = elem.tag.split("}")[0] + "}"

                        event_dict = xml_to_dict(elem, ns)
                        if event_dict:
                            # Early filter check before expensive flattening
                            if filter_active and not should_process(event_dict):
                                elem.clear()
                                while elem.getprevious() is not None:
                                    del elem.getparent()[0]
                                continue

                            flattened = (
                                flatten_event(event_dict, filename)
                                if fulltext
                                else flatten_impl(self, event_dict, filename)
                            )
                            if flattened:
                                yield flattened
                    except Exception as exc:
                        self._note_skipped_record(xml_file, exc)

                    # Clear element to save memory
                    elem.clear()
                    while elem.getprevious() is not None:
                        del elem.getparent()[0]

            self._note_recovered_xml(xml_file, context.error_log)
            if not seen_events:
                # Deliberately no --logs-encoding hint: XML is parsed with the
                # encoding declared in the document, so that flag changes
                # nothing here.
                self.logger.warning(
                    f"[yellow]    [!] No <Event> documents found in "
                    f"{literal(Path(xml_file).name)}; check that it is an EVTX-to-XML "
                    f"export and that its encoding declaration is correct[/]"
                )

        finally:
            if _fh is not None:
                with contextlib.suppress(Exception):
                    _fh.close()

    def _stream_line_events(
        self, log_file: str, extractor: "EvtxExtractor", convert, label: str
    ) -> Generator[dict, None, None]:
        """Stream a one-event-per-line text log through *convert*.

        Shared by the Sysmon-for-Linux and Auditd readers, which differ only
        in the converter and the wording of the error.
        """
        filename = Path(log_file).name
        fulltext = self.fulltext_capture
        flatten_event = self._flatten_event
        flatten_impl = self._flatten_impl
        filter_active = self._is_filter_active()
        should_process = self._should_process_event  # Local reference

        with open_maybe_compressed(
            log_file,
            "rt",
            encoding=extractor.encoding,
            password=self.archive_password,
        ) as f:
            self._track_input(f)
            for line in f:
                if not line.strip():
                    continue
                try:
                    event_dict = convert(line)
                    if not event_dict:
                        # A line the converter makes nothing of is a skipped
                        # record, not an absent one. Pointing --sysmon-linux at
                        # a plain syslog file yields one per line and would
                        # otherwise report a clean run over zero events.
                        self._note_skipped_record(
                            log_file, ValueError(f"{label} line yielded no event")
                        )
                        continue
                    # Early filter check before expensive flattening
                    if filter_active and not should_process(event_dict):
                        continue
                    flattened = (
                        flatten_event(event_dict, filename)
                        if fulltext
                        else flatten_impl(self, event_dict, filename)
                    )
                    if flattened:
                        yield flattened
                except Exception as exc:
                    self._note_skipped_record(log_file, exc)
                    continue

    @marks_degraded("Sysmon Linux")
    def stream_sysmon_linux_events(
        self, log_file: str, extractor: "EvtxExtractor"
    ) -> Generator[dict, None, None]:
        """Stream and flatten events from a Sysmon for Linux log file."""
        yield from self._stream_line_events(
            log_file, extractor, extractor.sysmon_xml_line_to_json, "Sysmon Linux"
        )

    @marks_degraded("Auditd")
    def stream_auditd_events(
        self, log_file: str, extractor: "EvtxExtractor"
    ) -> Generator[dict, None, None]:
        """Stream and flatten events from an Auditd log file."""
        yield from self._stream_line_events(
            log_file, extractor, extractor.auditd_line_to_json, "Auditd"
        )

    @marks_degraded("CSV")
    def stream_csv_events(self, csv_file: str) -> Generator[dict, None, None]:
        """
        Stream and flatten events from a CSV file.

        Memory-efficient: reads one row at a time using csv.DictReader.
        The delimiter is sniffed from the first lines so semicolon, tab and
        pipe separated exports are not collapsed into a single column.
        """
        filename = os.path.basename(csv_file)
        fulltext = self.fulltext_capture
        flatten_event = self._flatten_event
        flatten_impl = self._flatten_impl
        filter_active = self._is_filter_active()
        should_process = self._should_process_event  # Local reference
        encoding = getattr(
            self.args_config, "logs_encoding", None
        ) or format_from_args(self.args_config).default_encoding

        with open_maybe_compressed(
            csv_file, "rt", encoding=encoding, password=self.archive_password
        ) as f:
            self._track_input(f)
            # Buffer the sample instead of seeking: archive-backed streams
            # are not reliably seekable. DictReader accepts any iterable of
            # lines, so the sample is chained back in front of the rest.
            sample_lines = list(islice(f, 5))
            delimiter = sniff_csv_delimiter("".join(sample_lines))
            # A row with more values than the header would otherwise land
            # under the key None, which breaks flattening and silently
            # discards the whole row; restkey gives it a real name.
            reader = csv_module.DictReader(
                chain(sample_lines, f),
                delimiter=delimiter,
                restkey="_extra_values",
                restval="",
            )
            for row in reader:
                try:
                    # CSV rows are already flat dicts, check filter on them directly
                    if filter_active and not should_process(row):
                        continue
                    # CSV has no way to write "present but empty": an empty
                    # cell is a field the row does not carry.
                    row_data = {k: v for k, v in row.items() if v != ""}
                    flattened = (
                        flatten_event(row_data, filename)
                        if fulltext
                        else flatten_impl(self, row_data, filename)
                    )
                    if flattened:
                        yield flattened
                except Exception as exc:
                    self._note_skipped_record(csv_file, exc)
                    continue

    @marks_degraded("EVTXtract")
    def stream_evtxtract_events(
        self, log_file: str, extractor: "EvtxExtractor"
    ) -> Generator[dict, None, None]:
        """
        Stream and flatten events from an EVTXtract output file.

        EVTXtract output is not well-formed XML, so it cannot be parsed
        incrementally: the whole file is read, wrapped in a root element and
        recovered in one pass.
        """
        from lxml import etree  # type: ignore[attr-defined]

        filename = Path(log_file).name
        fulltext = self.fulltext_capture
        flatten_event = self._flatten_event
        flatten_impl = self._flatten_impl
        filter_active = self._is_filter_active()
        should_process = self._should_process_event  # Local reference
        xml_to_dict = extractor.xml_to_dict

        # Read and clean the file content
        with open_maybe_compressed(
            log_file,
            "rt",
            encoding=extractor.encoding,
            password=self.archive_password,
        ) as f:
            data = f.read()

        # Clean non-UTF-8 characters
        data = bytes(data.replace("\x00", "").replace("\x0b", ""), "utf-8").decode(
            "utf-8", "ignore"
        )
        data = f"<evtxtract>\n{_as_character_references(data)}\n</evtxtract>"

        # Parse with recovery mode for malformed XML
        parser = etree.XMLParser(recover=True)
        root = etree.fromstring(data, parser=parser)
        self._note_recovered_xml(log_file, parser.error_log)

        # Stream events from parsed tree
        ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
        for event in root.getchildren():
            if isinstance(event.tag, str) and (event.tag == "Event" or event.tag.endswith("}Event")):
                try:
                    event_dict = xml_to_dict(event, ns)
                    if event_dict:
                        # Early filter check before expensive flattening
                        if filter_active and not should_process(event_dict):
                            continue
                        flattened = (
                            flatten_event(event_dict, filename)
                            if fulltext
                            else flatten_impl(self, event_dict, filename)
                        )
                        if flattened:
                            yield flattened
                except Exception as exc:
                    self._note_skipped_record(log_file, exc)
                    continue

        # Free memory from parsed tree
        root.clear()

    @marks_degraded("JSON array")
    def stream_json_array_chunked(self, json_file: str) -> Generator[dict, None, None]:
        """
        Stream and flatten events from a large JSON array file incrementally.

        Uses ijson when installed, with a validating incremental fallback.
        Includes early event filtering based on channel/eventID and detects
        incomplete arrays even after yielding their valid prefix.
        """
        filename = os.path.basename(json_file)
        fulltext = self.fulltext_capture
        flatten_event = self._flatten_event
        flatten_impl = self._flatten_impl
        filter_active = self._is_filter_active()
        should_process = self._should_process_event  # Local reference

        with open_maybe_compressed(json_file, password=self.archive_password) as source:
            from .jsonstream import iter_json_array

            self._track_input(source)
            for event_dict in iter_json_array(source):
                try:
                    if filter_active and not should_process(event_dict):
                        continue
                    flattened = (
                        flatten_event(event_dict, filename)
                        if fulltext
                        else flatten_impl(self, event_dict, filename)
                    )
                    if flattened:
                        yield flattened
                except Exception as exc:
                    self._note_skipped_record(json_file, exc)

    def process_file_streaming(
        self,
        db_connection,
        log_file: "str | EvtxSlice",
        input_type: str = "evtx",
        extractor: Optional["EvtxExtractor"] = None,
        json_array: bool = False,
        keepflat_file=None,
        progress_callback=None,
    ) -> int:
        """
        Process a single log file with streaming, directly inserting into database.

        Args:
            db_connection: SQLite database connection
            log_file: Path to the log file to process
            input_type: Canonical format name (see zircolite.formats)
            extractor: EvtxExtractor instance (required for formats that need conversion)
            json_array: If True, treat a 'json' file as an array instead of JSONL
            keepflat_file: If provided, an open file handle to write flattened events to (JSONL)
            progress_callback: Optional callable(event_count) invoked every batch for live progress

        Returns the number of events processed.
        """
        # Per-file counters: one processor serves every file in unified mode
        self._skipped_records = 0
        self._had_parse_error = False
        self._input = None
        self._input_total = self._records_read = 0
        self._evtx_progress_path = None

        # Dispatch to the appropriate stream method
        spec = format_by_name(input_type)
        needs_extractor = spec is not None and spec.extractor_flag is not None
        if spec is None or spec.stream_method is None or (needs_extractor and extractor is None):
            self.logger.error(
                f"[error]    [-] Unsupported input type: {input_type}[/]"
            )
            return 0

        if spec.reads_json:
            # json_array is both a format of its own and a modifier on 'json'
            as_array = spec.json_array or json_array
            if as_array:
                event_stream = self.stream_json_array_chunked(log_file)
            else:
                event_stream = self.stream_json_events(log_file)
        elif needs_extractor:
            event_stream = getattr(self, spec.stream_method)(log_file, extractor)
        else:
            event_stream = getattr(self, spec.stream_method)(log_file)

        # Batch processing with local variable caching
        batch: list[dict[str, Any]] = []
        batch_append = batch.append
        batch_size = self.batch_size
        event_count = 0
        cursor = db_connection.cursor()
        insert_batch = self._insert_batch

        # A slice numbers its rows after the slices before it. The table hands
        # out the ID after the largest one, so a placeholder row at the base
        # starts them there; it goes once the slice is read.
        placeholder = log_file.row_id_base if isinstance(log_file, EvtxSlice) and log_file.row_id_base else None
        if placeholder is not None:
            cursor.execute("INSERT INTO logs (row_id) VALUES (?)", (placeholder,))
            if db_connection.in_transaction:
                db_connection.commit()
        self._placeholder_row = placeholder

        # Events already committed when a later batch fails. Reporting 0 for
        # the whole file would contradict the rows rules then match against.
        inserted_count = 0

        try:
            for event in event_stream:
                batch_append(event)
                event_count += 1

                # Write flattened event to keepflat file if requested.
                # In parallel mode the shared handle's lock covers exactly one
                # write() call, so each event must be emitted in a single write.
                if keepflat_file is not None:
                    exported = {k: v for k, v in event.items() if k != FIELD} if self.fulltext_capture else event
                    keepflat_file.write(dumps(exported) + b"\n")

                if len(batch) >= batch_size:
                    insert_batch(db_connection, cursor, batch)
                    inserted_count = event_count
                    batch = []
                    batch_append = batch.append  # Rebind after list replacement
                    if progress_callback is not None:
                        progress_callback(event_count)
                    if is_shutdown_requested():
                        return event_count

            # Insert remaining batch
            if batch:
                insert_batch(db_connection, cursor, batch)
                inserted_count = event_count
                if progress_callback is not None:
                    progress_callback(event_count)

            if event_count == 0 and self._skipped_records:
                # "0 events" on its own looks like an empty file rather than an
                # encoding or format mismatch that lost every record.
                self.logger.warning(
                    f"[yellow]   [!] No event could be parsed from "
                    f"{literal(os.path.basename(log_file))}: {self._skipped_records:,} "
                    f"record(s) were skipped. Check the format and encoding "
                    f"(--debug shows the first error)[/]"
                )
            return event_count
        except StrictParseError:
            raise
        except Exception as e:
            if inserted_count == 0:
                raise
            # The committed rows stay, but the file was not read to the end
            self._had_parse_error = True
            self.logger.error(
                f"[red]    [-] Partial ingest of {literal(os.path.basename(log_file))}: "
                f"{literal(e)}[/]\n"
                f"[yellow]   [!] {inserted_count:,} event(s) were committed "
                f"before the failure and are included in the results[/]"
            )
            return inserted_count
        finally:
            if placeholder is not None:
                cursor.execute("DELETE FROM logs WHERE row_id = ?", (placeholder,))
                if db_connection.in_transaction:
                    db_connection.commit()
                self._placeholder_row = None
            cursor.close()
            self._input = None
            self._input_total = 0
            self._evtx_progress_path = None

    def _insert_batch(self, db_connection, cursor, batch: list[dict]):
        """Insert a batch of events into the database with dynamic schema handling.

        Values arrive already normalized by ``_flatten_event``, so no
        per-value type check is needed here.
        """
        if not batch:
            return

        all_columns_frozen, runs = self._batch_runs(batch)

        if all_columns_frozen <= self._verified_columns:
            if all_columns_frozen.isdisjoint(self._alt_spelling_cols):
                self._insert_shapes(db_connection, cursor, runs, len(batch), [])
                return
            if all_columns_frozen != self._last_spelled_frozenset:
                self._last_spelled_frozenset = all_columns_frozen
                self._spelled_groups = self._spelling_groups(all_columns_frozen)
            spelled = self._spelled_rows(batch, runs)
            self._insert_shapes(db_connection, cursor, runs, len(batch), spelled)
            return

        # Cache sorted columns – only re-sort when the column set changes.
        # Case-variant duplicates (e.g. EventID/eventid) are collapsed here
        # because SQLite identifiers are case-insensitive.
        columns_changed = all_columns_frozen != self._last_column_frozenset
        if columns_changed:
            all_columns = _dedupe_case_variant_columns(
                all_columns_frozen, self.discovered_fields
            )
            self._last_column_frozenset = all_columns_frozen
            self._last_sorted_columns = all_columns
        else:
            all_columns = self._last_sorted_columns

        # Check if we need to update schema or INSERT statement
        schema_changed = self._ensure_columns_exist_cached(
            db_connection, cursor, all_columns
        )
        db_columns = self._db_columns or set()
        spellings = self._column_spellings
        verified = self._verified_columns
        alt_cols = self._alt_spelling_cols
        for col in all_columns_frozen:
            col_lower = col.lower()
            if col_lower in db_columns:
                verified.add(col)
                if col != spellings[col_lower]:
                    alt_cols.add(col)
        if columns_changed:
            # Without a column of its own, the name would write row_id itself.
            stray = frozenset(col for col in all_columns if col.lower() in _ROWID_ALIASES and col.lower() not in db_columns)
            if stray:
                all_columns = tuple(col for col in all_columns if col not in stray)
                self._last_sorted_columns = all_columns
            self._last_stray = stray
            self._spelled_groups = self._spelling_groups(all_columns_frozen)
            self._last_spelled_frozenset = all_columns_frozen
        elif schema_changed or all_columns_frozen != self._last_spelled_frozenset:
            self._spelled_groups = self._spelling_groups(all_columns_frozen)
            self._last_spelled_frozenset = all_columns_frozen
        spelled = self._spelled_rows(batch, runs)

        if not self._last_stray:
            # Insert each run of events that share their keys with only those
            # columns. Two events spelling a field differently each name it
            # their own way: SQLite finds the column whatever the case, and
            # Windows logs do this in nearly every batch (ProcessID, ProcessId).
            self._insert_shapes(db_connection, cursor, runs, len(batch), spelled)
            return

        # Reuse INSERT statement if columns haven't changed
        if self._last_insert_columns == all_columns and not schema_changed:
            insert_stmt = self._last_insert_stmt
        else:
            columns_escaped = ", ".join(_quote_identifier(col) for col in all_columns)
            placeholders = ", ".join(["?"] * len(all_columns))
            # Column names go through _quote_identifier; the values are bound
            # parameters and are never interpolated.
            insert_stmt = (
                f"INSERT INTO logs ({columns_escaped}) VALUES ({placeholders})"  # noqa: S608
            )
            self._last_insert_stmt = insert_stmt
            self._last_insert_columns = all_columns

        rows = _build_rows(batch, all_columns, all_columns_frozen, len(runs) == 1)

        # Execute batch insert with transaction
        try:
            db_connection.execute("BEGIN TRANSACTION")
            cursor.executemany(insert_stmt, rows)
            if self.sources_by_shape is not None:
                self._note_merged_sources(runs, rows, all_columns)
            if spelled:
                # Appended rows take consecutive IDs, so the batch ends at the largest.
                last_row_id = cursor.execute("SELECT max(row_id) FROM logs").fetchone()[0]
                record_spellings(
                    cursor,
                    last_row_id - len(rows) + 1,
                    spelled,
                    spelling_cache=self._spelling_cache,
                    tables_ready=self._spelling_tables_ready,
                )
                self._spelling_tables_ready = True
            db_connection.execute("COMMIT")
        except Exception as e:
            db_connection.execute("ROLLBACK")
            self._verified_columns.clear()
            self._alt_spelling_cols.clear()
            self._spelling_cache.clear()
            self._spelling_tables_ready = False
            self.logger.debug(f"Batch insert error: {e}")
            raise

    def _insert_shapes(self, db_connection, cursor, runs, size: int, spelled) -> None:
        """Insert ``batch`` one run of same-keyed events at a time, in order.

        Events from one source share a handful of key sets, but a batch mixing
        them binds every row to the union, mostly NULLs: on wide Windows logs
        that took insertion from 5.8 to 11.3 µs an event. Runs keep the batch
        order, so row IDs and the spelling positions stay what they were.
        """
        shapes = self._shape_inserts
        try:
            db_connection.execute("BEGIN TRANSACTION")
            executemany = cursor.executemany
            execute = cursor.execute
            for key_set, events in runs:
                shape = shapes.get(key_set)
                if shape is None:
                    columns = tuple(events[0])
                    # The statement names each field's column as the table spells
                    # it. Ingestion folds names as Python does and SQLite folds
                    # ASCII only, so a spelling SQLite keeps apart still has to
                    # reach the column its field was given.
                    spellings = self._column_spellings
                    if len(set(map(str.lower, columns))) != len(columns):
                        shape = _merging_shape(columns, spellings)
                    else:
                        named = tuple(spellings.get(name.lower(), name) for name in columns)
                        getter: Callable[[dict], tuple] = operator.itemgetter(*columns)
                        shape = (
                            # Column names go through _quote_identifier; values are bound.
                            f"INSERT INTO logs ({', '.join(map(_quote_identifier, named))}) "  # noqa: S608
                            f"VALUES ({', '.join('?' * len(named))})",
                            getter if len(columns) > 1 else (lambda event, getter=getter: (getter(event),)),
                            _populated(named),
                            _source_getter(columns),
                        )
                    if len(shapes) >= _MAX_SHAPE_INSERTS:
                        shapes.clear()
                    shapes[key_set] = shape
                statement, getter, keys_used, sources = shape
                if len(events) == 1:
                    event = events[0]
                    execute(statement, getter(event))
                    if self.sources_by_shape is not None:
                        pair = sources(event)
                        shapes_map = self.sources_by_shape
                        pairs = shapes_map.setdefault(keys_used, set())
                        try:
                            if pair not in pairs:
                                pairs.add(pair)
                        except TypeError:
                            self.sources_by_shape = None
                        else:
                            if len(pairs) > _MAX_SOURCES_PER_SHAPE or len(shapes_map) > _MAX_SOURCE_SHAPES:
                                self.sources_by_shape = None
                else:
                    executemany(statement, map(getter, events))
                    if self.sources_by_shape is not None:
                        self._note_sources(keys_used, map(sources, events))
            if spelled:
                last_row_id = cursor.execute("SELECT max(row_id) FROM logs").fetchone()[0]
                record_spellings(
                    cursor,
                    last_row_id - size + 1,
                    spelled,
                    spelling_cache=self._spelling_cache,
                    tables_ready=self._spelling_tables_ready,
                )
                self._spelling_tables_ready = True
            db_connection.execute("COMMIT")
        except Exception as e:
            db_connection.execute("ROLLBACK")
            self._verified_columns.clear()
            self._alt_spelling_cols.clear()
            self._spelling_cache.clear()
            self._spelling_tables_ready = False
            self.logger.debug(f"Batch insert error: {e}")
            raise

    def _note_sources(self, columns: frozenset[str], sources: Iterable[tuple]) -> None:
        """Add the ``(Channel, EventID)`` pairs stored in rows populating at most ``columns``."""
        shapes = self.sources_by_shape
        if shapes is None:
            return
        pairs = shapes.setdefault(columns, set())
        try:
            pairs.update(sources)
        except TypeError:
            self.sources_by_shape = None
            return
        if len(pairs) > _MAX_SOURCES_PER_SHAPE or len(shapes) > _MAX_SOURCE_SHAPES:
            self.sources_by_shape = None

    def _note_merged_sources(self, runs, rows: list[tuple], columns: tuple[str, ...]) -> None:
        """``_note_sources`` for a batch bound to columns that merge case variants or drop a rowid alias.

        Each key maps to the column its value went to, the same way the rows
        were built, and the pairs come from the bound rows themselves.
        """
        column_of = {column.lower(): column for column in columns}
        lowered = [column.lower() for column in columns]
        channel = lowered.index("channel") if "channel" in lowered else None
        event_id = lowered.index("eventid") if "eventid" in lowered else None
        start = 0
        for keys, events in runs:
            if self.sources_by_shape is None:
                break
            stop = start + len(events)
            names = frozenset(column_of[key] for key in map(str.lower, keys) if key in column_of)
            self._note_sources(names, ((None if channel is None else row[channel],
                                        None if event_id is None else row[event_id]) for row in rows[start:stop]))
            start = stop

    def _spelling_groups(self, columns: frozenset[str]) -> tuple[tuple[str, tuple[str, ...]], ...]:
        """``(column spelling, batch spellings)`` for each column the batch spells otherwise."""
        spellings = self._column_spellings
        groups: dict[str, list[str]] = {}
        for key in sorted(columns):
            groups.setdefault(key.lower(), []).append(key)
        return tuple(
            (spellings[lower], tuple(keys)) for lower, keys in sorted(groups.items())
            if lower in spellings and any(key != spellings[lower] for key in keys)
        )

    def _spelled_rows(
        self,
        batch: list[dict],
        runs: list[tuple[frozenset[str], list[dict]]] | None = None,
    ) -> list[tuple[int, tuple[str, ...]]]:
        """``(position, spellings)`` for events whose stored fields differ from their columns."""
        groups = self._spelled_groups
        if not groups:
            return []
        if runs is None:
            spelled = []
            for position, event in enumerate(batch):
                names = []
                for column, keys in groups:
                    present = [key for key in keys if event.get(key) is not None]
                    if not present:
                        continue
                    # An event carrying both spellings keeps the value _build_rows
                    # stores, the first that is not empty, and that key's spelling with it.
                    if len(present) == 1:
                        stored = present[0]
                    else:
                        ordered = [key for key in event if key in present]
                        stored = next((key for key in ordered if event[key] != ""), ordered[0])
                    if stored != column:
                        names.append(stored)
                if names:
                    spelled.append((position, tuple(names)))
            return spelled

        fast_non_null = (None in self.useless_values) and not self._transforms_baked
        spelled = []
        offset = 0
        for key_set, events in runs:
            # Preserve groups order so field_spellings tuples stay canonical.
            active: list[tuple[str | None, str, tuple[str, ...]]] = []
            fixed_names: list[str] = []
            needs_scan = False
            for column, keys in groups:
                in_run = tuple(key for key in keys if key in key_set)
                if not in_run:
                    continue
                if len(in_run) == 1:
                    only = in_run[0]
                    if only == column:
                        continue
                    if fast_non_null:
                        active.append((only, column, in_run))
                        fixed_names.append(only)
                        continue
                    active.append((None, column, in_run))
                    needs_scan = True
                else:
                    active.append((None, column, in_run))
                    needs_scan = True
            if not active:
                offset += len(events)
                continue
            if not needs_scan:
                names_tuple = tuple(fixed_names)
                spelled.extend((pos, names_tuple) for pos in range(offset, offset + len(events)))
                offset += len(events)
                continue
            for i, event in enumerate(events):
                names = []
                for fixed, column, keys in active:
                    if fixed is not None:
                        names.append(fixed)
                        continue
                    present = [key for key in keys if event.get(key) is not None]
                    if not present:
                        continue
                    if len(present) == 1:
                        stored = present[0]
                    else:
                        ordered = [key for key in event if key in present]
                        stored = next((key for key in ordered if event[key] != ""), ordered[0])
                    if stored != column:
                        names.append(stored)
                if names:
                    spelled.append((offset + i, tuple(names)))
            offset += len(events)
        return spelled

    def _read_columns(self, cursor) -> set:
        """Refresh column caches from the table itself."""
        cursor.execute("PRAGMA table_info(logs)")
        names = [row[1] for row in cursor.fetchall()]
        self._column_spellings = {name.lower(): name for name in names}
        self._db_columns = set(self._column_spellings)
        self._verified_columns.clear()
        self._alt_spelling_cols.clear()
        self._last_spelled_frozenset = frozenset()
        self._spelled_groups = ()
        return self._db_columns

    def _ensure_columns_exist_cached(
        self, db_connection, cursor, columns: tuple
    ) -> bool:
        """
        Dynamically add columns to the table if they don't exist.
        Uses cached column set to minimize PRAGMA queries.

        Returns True if schema was modified, False otherwise.
        """
        db_columns = self._read_columns(cursor) if self._db_columns is None else self._db_columns
        schema_changed = self._declare_first_columns(db_connection, cursor, columns, db_columns)
        field_types = self.field_types

        # Add missing columns
        for col in columns:
            col_lower = col.lower()
            if col_lower not in db_columns:
                canonical = self.discovered_fields.get(col_lower, col)
                sql_type = field_types.get(canonical, "TEXT COLLATE NOCASE")
                try:
                    cursor.execute(f"ALTER TABLE logs ADD COLUMN {_quote_identifier(col)} {sql_type}")
                    db_columns.add(col_lower)
                    self._column_spellings[col_lower] = col
                    schema_changed = True
                except Exception as exc:
                    # Usually the column already exists; refresh from the real
                    # schema and check. If it truly is not there, the INSERT is
                    # about to fail on it, so say which column and why.
                    db_columns = self._read_columns(cursor)
                    if col_lower not in db_columns:
                        self.logger.warning(
                            f"[yellow]   [!] Could not add column '{literal(col)}' to the "
                            f"events table: {literal(exc)}[/]"
                        )

        return schema_changed

    def _declare_first_columns(self, db_connection, cursor, columns: tuple, db_columns: set) -> bool:
        """Declare every missing column in one statement, while the table holds no event.

        SQLite parses the whole declaration again for each ALTER TABLE, so the
        few hundred columns of a first batch cost a small file more than its
        rows do. The declaration made here is, to the letter, the one those
        statements would leave. False, with nothing changed, when the table is
        in use or SQLite refuses it: columns are then added one by one.
        """
        missing: dict[str, str] = {}
        for col in columns:
            if (col_lower := col.lower()) not in db_columns:
                missing.setdefault(col_lower, col)
        if len(missing) < 2 or db_connection.in_transaction:
            return False
        placeholder = self._placeholder_row
        rows = cursor.execute("SELECT row_id FROM logs LIMIT 2").fetchall()
        if rows != ([] if placeholder is None else [(placeholder,)]):
            return False
        # An index or a trigger would go with the table, and one created elsewhere
        # is only ever widened.
        attached = cursor.execute("SELECT sql FROM sqlite_master WHERE tbl_name = 'logs' COLLATE NOCASE").fetchall()
        declaration = attached[0][0] if len(attached) == 1 else None
        if not declaration or not declaration.startswith(f"CREATE TABLE {_LOGS_DECLARATION[:-1]}"):
            return False
        field_types, discovered = self.field_types, self.discovered_fields
        declared = "".join(
            f", {_quote_identifier(col)} {field_types.get(discovered.get(col_lower, col), 'TEXT COLLATE NOCASE')}"
            for col_lower, col in missing.items())
        if placeholder is not None:
            declared += f"); INSERT INTO logs (row_id) VALUES ({placeholder:d}"  # noqa: S608 - a number
        try:
            cursor.executescript(f"BEGIN; DROP TABLE logs; {declaration[:-1]}{declared}); COMMIT;")
        except Exception as exc:
            with contextlib.suppress(sqlite3.Error):
                cursor.execute("ROLLBACK")
            self.logger.debug(f"Columns of the first batch are added one by one: {literal(exc)}")
            return False
        # The statements that set the database up stay in the connection's cache,
        # where they hold the small-allocation slots SQLite would otherwise use
        # to insert rows. Comments take their place: they compile to nothing.
        for blank in _BLANK_STATEMENTS:
            cursor.execute(blank)
        db_columns.update(missing)
        self._column_spellings.update(missing)
        return True

    def create_initial_table(self, db_connection):
        """Create the initial logs table with basic structure.

        If the table already exists (e.g. after ``DELETE FROM logs`` for
        worker-core reuse), the column cache is refreshed from the actual
        schema so that ``_ensure_columns_exist_cached`` works correctly.
        """
        cursor = db_connection.cursor()
        try:
            cursor.execute(_CREATE_LOGS_TABLE)
            if self.fulltext_capture:
                ensure_provenance(db_connection)
            db_connection.commit()
            # Refresh column cache from actual table state – handles both
            # freshly created tables and reused tables (DELETE FROM path).
            self._read_columns(cursor)
            self._last_insert_stmt = None
            self._last_insert_columns = None
            self._last_column_frozenset = frozenset()
            self._last_sorted_columns = ()
            self._last_spelled_frozenset = frozenset()
            self._spelled_groups = ()
            self._spelling_cache.clear()
            self._spelling_tables_ready = False
        except Exception as e:
            self.logger.error(f"[error]    [-] Error creating initial table: {literal(e)}[/]")
            raise
        finally:
            cursor.close()
