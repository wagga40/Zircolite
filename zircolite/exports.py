"""Row and SARIF exports of the shipped templates, rendered without Jinja.

The NDJSON, Splunk, ELK, Zinc, Timesketch and SARIF templates are rendered
where the matches are, as a result sink of every working database, process
workers included, so this module needs only the standard library and msgspec.
The main process then copies (or moves, for single-part row exports) the parts
into each destination, wrapping SARIF parts with the run header and rule
summaries; library callers render their results in one go.
"""

import os
import secrets
import shutil
import tempfile
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from ._json import JSONEncodeError, dumps, dumps_sorted

ROW_EXPORTS = frozenset({"ndjson", "splunk", "splunk-id", "elk", "zinc", "timesketch"})
SPOOLED_EXPORTS = ROW_EXPORTS | {"sarif"}
_RAW_EXPORTS = frozenset({"ndjson", "splunk", "splunk-id", "sarif"})
_FLAT_EXPORTS = frozenset({"elk", "zinc", "timesketch"})
# Timesketch derives its integer timestamp from datetime when timestamp is absent.
_TIMESKETCH_RESERVED = frozenset({"message", "datetime", "timestamp_desc", "timestamp",
                                  "title", "id", "description", "rule_level"})
_NESTED = (dict, list)
_HTML_ESCAPES = ((b"<", b"\\u003c"), (b">", b"\\u003e"), (b"&", b"\\u0026"), (b"'", b"\\u0027"))
_ZINC_ACTION = b'{ "index" : { "_index" : "zircolite" } } \n'
_SARIF_HEADER = (
    b'{\n'
    b'  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",\n'
    b'  "version": "2.1.0",\n'
    b'  "runs": [\n'
    b'    {\n'
    b'      "tool": {\n'
    b'        "driver": {\n'
    b'          "name": "Zircolite",\n'
    b'          "informationUri": "https://github.com/wagga40/Zircolite",\n'
    b'          "rules": ['
)
_SARIF_RULES_TO_RESULTS = b'\n          ]\n        }\n      },\n      "results": [\n'
_SARIF_FOOTER = b'\n      ]\n    }\n  ]\n}\n'
_SARIF_LOCATIONS = b'},"locations":[{"physicalLocation":{"artifactLocation":{"uri":""}}}],"properties":'
COPY_BYTES = 1 << 20
_SINK_ERRORS: tuple[type[Exception], ...] = (OSError, ValueError, *JSONEncodeError)


class ExportError(Exception):
    """A row export the user asked for cannot be written."""


def export_json(value: Any, *, presorted: bool = False) -> bytes:
    """``value`` as JSON with sorted keys, escaped for HTML like Jinja's ``tojson``.

    ``tojson`` also escapes non-ASCII text as ``\\u`` sequences; this writes
    UTF-8, which every JSON reader decodes to the same text. When ``presorted``
    is true for a dict, the caller guarantees its keys are already in sorted
    order and its values are flat scalars.
    """
    if not isinstance(value, _NESTED) or (presorted and isinstance(value, dict)):
        data = dumps(value)
    else:
        data = dumps_sorted(value)
    for raw, escaped in _HTML_ESCAPES:
        if raw in data:
            data = data.replace(raw, escaped)
    return data


def flat_json(value: Any) -> Any:
    """A nested value as JSON text, for targets that want one scalar per field.

    Elasticsearch maps every key of a nested object as a field of its own, so a
    correlation alert's evidence would add one field per event column and soon
    exceed the index's field limit; a flat table shows each value as text.
    """
    if isinstance(value, _NESTED):
        return dumps(value).decode()
    return value


def timesketch_event_fields(match: dict[str, Any]) -> dict[str, Any]:
    """Keep source fields alongside same-named Timesketch and rule metadata."""
    collisions = _TIMESKETCH_RESERVED.intersection(match)
    if not collisions:
        return match
    fields = match.copy()
    for key in sorted(collisions):
        name = f"source_{key}"
        while name in fields:
            name = f"source_{name}"
        fields[name] = fields.pop(key)
    return fields


def _metadata(kind: str, result: dict[str, Any]) -> bytes:
    """The rule's fields that open every row, without the closing brace."""
    metadata = {"title": result["title"], "description": result["description"]}
    if kind != "splunk":
        metadata["id"] = result["id"]
    if kind in ("ndjson", "timesketch"):
        metadata["rule_level"] = result["rule_level"]
    if kind == "timesketch":
        metadata.update(message=result["title"], timestamp_desc="Event time")
    return export_json(metadata)[:-1]


def _sarif_level(rule_level: Any) -> bytes:
    if rule_level in ("critical", "high"):
        return b'"error"'
    if rule_level == "medium":
        return b'"warning"'
    return b'"note"'


def _sarif_rule(result: dict[str, Any]) -> bytes:
    title = export_json(result["title"])
    return (
        b'\n            {\n              "id": ' + export_json(result["id"])
        + b',\n              "name": ' + title
        + b',\n              "shortDescription": {\n                "text": ' + title
        + b'\n              },\n              "fullDescription": {\n                "text": '
        + export_json(result["description"])
        + b'\n              },\n              "properties": {\n                "tags": '
        + export_json(result.get("tags", []))
        + b',\n                "level": ' + export_json(result["rule_level"])
        + b'\n              }\n            }'
    )


def _sarif_header(summaries: Iterable[dict[str, Any]]) -> bytes:
    rules = b",".join(_sarif_rule(elem) for elem in summaries)
    return _SARIF_HEADER + rules + _SARIF_RULES_TO_RESULTS


def _sarif_result_prefix(result: dict[str, Any]) -> bytes:
    return (
        b'{"ruleId":' + export_json(result["id"])
        + b',"level":' + _sarif_level(result["rule_level"])
        + b',"message":{"text":' + export_json(f"{result['title']} \u2014 {result['description']}")
        + _SARIF_LOCATIONS
    )


def export_sarif_results(result: dict[str, Any], *, presorted: bool = False) -> Iterator[bytes]:
    """Newline-delimited SARIF ``results`` entries for one rule's matches.

    When ``presorted`` is true, the caller guarantees non-correlation match
    dicts already have sorted keys and flat scalar values.
    """
    prefix = None
    row_presorted = presorted and result.get("result_type") != "correlation"
    for match in result.get("matches", ()):
        if prefix is None:
            prefix = _sarif_result_prefix(result)
        yield prefix + export_json(match, presorted=row_presorted) + b"}\n"


def export_sarif(results: Iterable[dict[str, Any]]) -> Iterator[bytes]:
    """The full SARIF 2.1.0 document for ``results``, streamed result by result."""
    items = results if isinstance(results, Sequence) else list(results)
    yield _sarif_header(items)
    first = True
    for result in items:
        prefix = None
        for match in result.get("matches", ()):
            if prefix is None:
                prefix = _sarif_result_prefix(result)
            entry = prefix + export_json(match) + b"}"
            yield entry if first else b",\n" + entry
            first = False
    yield _SARIF_FOOTER


def export_rows(
    kind: str,
    results: Iterable[dict[str, Any]],
    time_field: str,
    *,
    presorted: bool = False,
) -> Iterator[bytes]:
    """The lines ``kind`` prints for ``results``, one per match.

    When ``presorted`` is true, the caller guarantees non-correlation match
    dicts already have sorted keys and flat scalar values.
    """
    flatten = kind in _FLAT_EXPORTS
    for result in results:
        prefix = None
        row_presorted = presorted and result.get("result_type") != "correlation"
        for match in result.get("matches", ()):
            if prefix is None:
                prefix = _metadata(kind, result)
            row = timesketch_event_fields(match) if kind == "timesketch" else match
            if flatten and not row_presorted and any(isinstance(value, _NESTED) for value in row.values()):
                row = {key: flat_json(value) for key, value in row.items()}
            match_presorted = row_presorted and row is match
            # Keep the original ordering of repeated keys in the other shipped templates.
            fields = b"," + export_json(row, presorted=match_presorted)[1:] if row else b"}"
            if kind == "zinc":
                yield _ZINC_ACTION + prefix + fields + b"\n"
            elif kind == "timesketch":
                yield prefix + b',"datetime":' + export_json(match.get(time_field, "")) + fields + b"\n"
            else:
                yield prefix + fields + b"\n"


def _replace(target: Path, chunks: Iterable[bytes]) -> None:
    """Write a sibling temporary file, then rename it over ``target``."""
    target = target.resolve()
    temporary = target.parent / f".zircolite-{secrets.token_hex(8)}.tmp"
    try:
        with temporary.open("xb", buffering=COPY_BYTES) as handle:
            handle.writelines(chunks)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def write_export(destination: str, chunks: Iterable[bytes], append: bool) -> None:
    """Stage bounded chunks before touching the destination, even in append mode."""
    target = Path(destination)
    if append or target.exists():
        # Preserve normal open semantics for hard links, pipes, permissions,
        # and writable files in non-writable directories. Keep the original
        # path: resolving /dev/stdout can turn it into an unopenable pipe name.
        with tempfile.TemporaryFile(buffering=COPY_BYTES) as staged:
            staged.writelines(chunks)
            staged.seek(0)
            with target.open("ab" if append else "wb", buffering=COPY_BYTES) as output:
                shutil.copyfileobj(staged, output, COPY_BYTES)
        return
    _replace(target, chunks)


def _sarif_spooled_chunks(
    header: bytes,
    paths: list[str],
    total: int,
    progress: Callable[[int, int], None] | None,
) -> Iterator[bytes]:
    yield header
    done = 0
    pending_nl = False
    for path in paths:
        with open(path, "rb") as source:
            while block := source.read(COPY_BYTES):
                had_trailing_nl = block.endswith(b"\n")
                if had_trailing_nl:
                    block = block[:-1]
                if block:
                    if pending_nl:
                        yield b",\n"
                    yield block.replace(b"\n", b",\n")
                    pending_nl = had_trailing_nl
                elif had_trailing_nl:
                    # This chunk held only the newline closing the previous object.
                    pending_nl = True
                done += len(block) + (1 if had_trailing_nl else 0)
                if progress is not None:
                    progress(done, total)
    yield _SARIF_FOOTER


def _apply_umask_mode(path: str | Path) -> None:
    if os.name != "posix":
        return
    with suppress(OSError):
        # Briefly narrow rather than widen the process-wide mask while reading it.
        current = os.umask(0o077)
        os.umask(current)
        os.chmod(path, 0o666 & ~current)


def write_spooled(
    destination: str,
    files: Iterable[str],
    append: bool,
    progress: Callable[[int, int], None] | None = None,
    *,
    kind: str | None = None,
    summaries: Iterable[dict[str, Any]] | None = None,
    move: bool = False,
) -> None:
    """Copy finished part files into the destination, in order.

    The parts are complete before the destination is opened, so unlike
    ``write_export`` nothing needs staging first. When ``move`` is true for a
    single-part row export and the destination does not exist, rename the part
    straight into place (falling back to copying on cross-device or OS errors).
    """
    paths = list(files)
    total = sum(os.path.getsize(path) for path in paths)
    target = Path(destination)

    if kind == "sarif":
        header = _sarif_header(summaries or ())
        sarif_chunks = _sarif_spooled_chunks(header, paths, total, progress)
        if append or target.exists():
            with target.open("ab" if append else "wb", buffering=COPY_BYTES) as output:
                output.writelines(sarif_chunks)
            return
        _replace(target, sarif_chunks)
        return

    if move and len(paths) == 1 and not append and not target.exists():
        try:
            os.replace(paths[0], target)
            _apply_umask_mode(target)
            if progress is not None:
                progress(total, total)
            return
        except OSError:
            pass

    def chunks() -> Iterator[bytes]:
        done = 0
        for path in paths:
            with open(path, "rb") as source:
                while block := source.read(COPY_BYTES):
                    yield block
                    done += len(block)
                    if progress is not None:
                        progress(done, total)

    if append or target.exists():
        with target.open("ab" if append else "wb", buffering=0) as output:
            for block in chunks():
                output.write(block)
        return
    _replace(target, chunks())


@dataclass
class ExportPartRecord:
    """One working database's rendered rows, by export kind. Plain data, for process workers."""

    files: dict[str, str] = field(default_factory=dict)
    rows: int = 0


@dataclass
class ExportSpool:
    """Where the row exports of each working database are written, and how.

    It reaches process workers inside the ProcessingContext payload, so it
    holds plain data only.
    """

    directory: str
    kinds: tuple[str, ...]
    time_field: str

    def open_part(self, *, presorted: bool = False) -> "ExportPart":
        """Open a part writer.

        When ``presorted`` is true, the caller guarantees non-correlation match
        dicts already have sorted keys and flat scalar values.
        """
        return ExportPart(self, presorted=presorted)


class ExportPart:
    """One working database's rows for every row export of the run, written as rules report them."""

    def __init__(self, spool: ExportSpool, *, presorted: bool = False) -> None:
        self.spool = spool
        self.record = ExportPartRecord()
        self._handles: dict[str, BinaryIO] = {}
        self._error: str | None = None
        self._presorted = presorted

    def sink(self, result: dict[str, Any]) -> None:
        """A result sink for ``execute_ruleset``.

        A failure is kept rather than raised: an exception here would stop the
        rule loop and lose the detections output with it. After the first one
        nothing more is written, and ``finish`` raises it.
        """
        if self._error is not None or not result.get("matches"):
            return
        try:
            kinds = self.spool.kinds
            if len(kinds) == 1:
                kind = kinds[0]
                rows = (
                    export_sarif_results(result, presorted=self._presorted)
                    if kind == "sarif"
                    else export_rows(kind, (result,), self.spool.time_field, presorted=self._presorted)
                )
                self._handle(kind).writelines(rows)
                self.record.rows += len(result["matches"])
                return
            self.record.rows += self._write_multi(kinds, result)
        except _SINK_ERRORS as exc:
            self._error = str(exc)

    def _write_multi(self, kinds: tuple[str, ...], result: dict[str, Any]) -> int:
        time_field = self.spool.time_field
        needs_raw = any(kind in _RAW_EXPORTS for kind in kinds)
        needs_flat = any(kind in _FLAT_EXPORTS for kind in kinds)
        row_presorted = self._presorted and result.get("result_type") != "correlation"
        handles: dict[str, BinaryIO] | None = None
        prefixes: dict[str, bytes] | None = None
        row_count = 0

        for match in result["matches"]:
            if handles is None or prefixes is None:
                handles = {kind: self._handle(kind) for kind in kinds}
                prefixes = {
                    kind: _sarif_result_prefix(result) if kind == "sarif" else _metadata(kind, result)
                    for kind in kinds
                }
            row_count += 1
            has_nested = needs_flat and not row_presorted and any(
                isinstance(value, _NESTED) for value in match.values()
            )
            raw_bytes = export_json(match, presorted=row_presorted) if needs_raw else b""
            flat_bytes = b""
            if needs_flat:
                if has_nested:
                    flat_bytes = export_json({key: flat_json(value) for key, value in match.items()})
                else:
                    if not needs_raw:
                        raw_bytes = export_json(match, presorted=row_presorted)
                    flat_bytes = raw_bytes

            raw_fields: bytes | None = None
            flat_fields: bytes | None = None
            for kind in kinds:
                prefix = prefixes[kind]
                if kind == "sarif":
                    handles[kind].write(prefix + raw_bytes + b"}\n")
                elif kind == "timesketch":
                    ts_row = timesketch_event_fields(match)
                    if ts_row is match:
                        if flat_fields is None:
                            flat_fields = b"," + flat_bytes[1:] if match else b"}"
                        fields = flat_fields
                    else:
                        if has_nested:
                            ts_row = {key: flat_json(value) for key, value in ts_row.items()}
                        fields = b"," + export_json(ts_row, presorted=False)[1:] if ts_row else b"}"
                    handles[kind].write(
                        prefix + b',"datetime":' + export_json(match.get(time_field, "")) + fields + b"\n"
                    )
                elif kind == "elk":
                    if flat_fields is None:
                        flat_fields = b"," + flat_bytes[1:] if match else b"}"
                    handles[kind].write(prefix + flat_fields + b"\n")
                elif kind == "zinc":
                    if flat_fields is None:
                        flat_fields = b"," + flat_bytes[1:] if match else b"}"
                    handles[kind].write(_ZINC_ACTION + prefix + flat_fields + b"\n")
                else:
                    if raw_fields is None:
                        raw_fields = b"," + raw_bytes[1:] if match else b"}"
                    handles[kind].write(prefix + raw_fields + b"\n")
        return row_count

    def _handle(self, kind: str) -> BinaryIO:
        handle = self._handles.get(kind)
        if handle is None:
            fd, path = tempfile.mkstemp(dir=self.spool.directory, prefix=f"{kind}-", suffix=".part")
            self.record.files[kind] = path
            handle = self._handles[kind] = os.fdopen(fd, "wb", buffering=COPY_BYTES)
        return handle

    def _close(self) -> OSError | None:
        first: OSError | None = None
        for handle in self._handles.values():
            try:
                handle.close()
            except OSError as exc:
                first = first or exc
        self._handles.clear()
        return first

    def finish(self) -> ExportPartRecord:
        close_error = self._close()
        if self._error is None and close_error is not None:
            self._error = f"cannot write an export part: {close_error}"
        if self._error is not None:
            self.discard()
            raise ExportError(self._error)
        return self.record

    def discard(self) -> None:
        self._close()
        for path in self.record.files.values():
            Path(path).unlink(missing_ok=True)
