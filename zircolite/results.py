"""Temporary row storage and incremental serialization for detection output."""

import shutil
import tempfile
from collections import OrderedDict
from typing import Any, BinaryIO

from ._json import dumps, dumps_indented, encode_lines, loads

_MAX_IN_MEMORY_ROWS = 512
_MAX_IN_MEMORY_BYTES = 1 << 20
_SPOOL_BUFFER_BYTES = 262144
_CHUNK_ROWS = 64
_SPILL_CHUNK = 1024
_MAX_OPEN_SPOOLS = 64
_STREAM_BUFFER_BYTES = 1 << 20


def _estimate_row_bytes(row: dict[str, Any]) -> int:
    total = 64
    for key, value in row.items():
        total += len(key) if isinstance(key, (str, bytes)) else 16
        if isinstance(value, (str, bytes)):
            total += len(value)
        elif isinstance(value, (list, dict)):
            total += 64
        else:
            total += 16
    return total


class RowSpool:
    """A repeatable row iterator that buffers small rule hits in memory before spilling.

    Most rules match nothing or only a handful of events. Keeping up to 512
    rows (~1 MiB) in Python avoids creating a temporary file and paying an
    extra JSON round-trip per hit; crossing either bound spills transparently
    to an automatically removed binary file.
    """

    def __init__(self) -> None:
        self.file: Any = None
        self.count = 0
        self._rows: list[dict[str, Any]] | None = []
        self._bytes = 0
        self._pending_checkpoints: set[int] = set()
        self._spilled_offsets: dict[int, int] = {}

    def __len__(self) -> int:
        return self.count

    def _writable(self) -> Any:
        if self.file is None:
            self.file = tempfile.TemporaryFile(mode="w+b", buffering=_SPOOL_BUFFER_BYTES)  # noqa: SIM115 -- owned until close()
        return self.file

    def _spill(self) -> None:
        if self._rows is None:
            return
        rows = self._rows
        self._rows = None
        self._bytes = 0
        fh = self._writable()
        pending = self._pending_checkpoints
        if not pending:
            for start in range(0, len(rows), _SPILL_CHUNK):
                fh.write(encode_lines(rows[start:start + _SPILL_CHUNK]))
            return
        offset = 0
        for index, row in enumerate(rows):
            if index in pending:
                self._spilled_offsets[index] = offset
            encoded = dumps(row) + b"\n"
            fh.write(encoded)
            offset += len(encoded)
        if len(rows) in pending:
            self._spilled_offsets[len(rows)] = offset
        pending.clear()

    def append(self, row: dict[str, Any]) -> None:
        if self._rows is not None:
            estimated = _estimate_row_bytes(row)
            if len(self._rows) >= _MAX_IN_MEMORY_ROWS or self._bytes + estimated > _MAX_IN_MEMORY_BYTES:
                self._spill()
            else:
                self._rows.append(row)
                self._bytes += estimated
                self.count += 1
                return
        self._writable().write(dumps(row) + b"\n")
        self.count += 1

    def extend_serialized(self, source: Any, rows: int) -> None:
        """Append ``rows`` rows that ``source`` already holds one JSON line each."""
        if self._rows is not None:
            self._spill()
        shutil.copyfileobj(source, self._writable(), length=_STREAM_BUFFER_BYTES)
        self.count += rows

    def checkpoint(self):
        if self._rows is not None:
            self._pending_checkpoints.add(self.count)
            return self.count, None
        return self.count, 0 if self.file is None else self.file.tell()

    def rollback(self, checkpoint):
        count, position = checkpoint
        if self._rows is not None:
            if count < len(self._rows):
                removed = self._rows[count:]
                self._bytes = 0 if count == 0 else max(0, self._bytes - sum(_estimate_row_bytes(r) for r in removed))
                del self._rows[count:]
            self._pending_checkpoints = {cp for cp in self._pending_checkpoints if cp <= count}
            self.count = count
            return
        if position is None:
            if count not in self._spilled_offsets:
                raise ValueError(f"Unknown pre-spill checkpoint at row {count}")
            position = self._spilled_offsets[count]
        self._spilled_offsets = {cp: off for cp, off in self._spilled_offsets.items() if cp <= count}
        self.count = count
        if self.file is not None:
            self.file.seek(position)
            self.file.truncate()

    def __iter__(self):
        if self._rows is not None:
            yield from self._rows
            return
        if self.file is None:
            return
        self.file.flush()
        self.file.seek(0)
        for line in self.file:
            yield loads(line)

    def json_chunks(self):
        """Reuse serialized rows when writing JSON; keep each copy bounded."""
        if self._rows is not None:
            if not self._rows:
                return
            first = True
            for start in range(0, len(self._rows), _CHUNK_ROWS):
                block = encode_lines(self._rows[start:start + _CHUNK_ROWS])
                yield (b"\n" if first else b",\n") + block[:-1].replace(b"\n", b",\n") + b"\n"
                first = False
            return
        if self.file is None:
            return
        self.file.flush()
        self.file.seek(0)
        first = True
        while lines := self.file.readlines(65536):
            yield (b"\n" if first else b",\n") + b",".join(lines)
            first = False

    def close(self) -> None:
        self._rows = None
        self._bytes = 0
        self._pending_checkpoints.clear()
        self._spilled_offsets.clear()
        if self.file is not None:
            self.file.close()


def result_summary(result):
    return {k: v for k, v in result.items() if k != "matches"}


RESULT_TAIL = b"\n  ]\n}"


def result_head(metadata):
    """A result's JSON up to the opening of its matches array."""
    return dumps_indented(metadata)[:-1] + b',\n  "matches": ['


def write_result_json(write, result):
    """Write one result as bytes, without materializing its matches array.

    Returns the bytes written before the matches and the bytes of the matches,
    which the matches of other results can be joined to with a comma.
    """
    matches = result.get("matches", ())
    head = result_head(result_summary(result))
    write(head)
    body = 0
    if isinstance(matches, RowSpool):
        for chunk in matches.json_chunks():
            write(chunk)
            body += len(chunk)
    else:
        first = True
        for row in matches:
            chunk = (b"\n" if first else b",\n") + dumps(row)
            write(chunk)
            body += len(chunk)
            first = False
    write(RESULT_TAIL)
    return len(head), body


def merge_result_spools(
    parts,
    destination=None,
    *,
    stream: BinaryIO | None = None,
    first_item: bool = True,
):
    """Merge the result spools of a file's slices into one, rule by rule.

    ``parts`` lists ``(spool path or None, index)`` in slice order, where each
    index entry is ``(rule position, summary, matches offset, matches length)``
    as ``write_result_json`` laid it out. Each rule's matches are copied from
    every slice in order, without being parsed, under one summary whose count
    is the sum. Rules come in ruleset order, as one database writes them.
    Returns the merged summaries; with ``destination`` and ``stream`` both
    None, only those. When ``stream`` is given, rule objects are written
    directly into that open writable binary handle without surrounding array
    brackets, using ``first_item`` to decide whether to emit a leading comma.
    """
    by_rule: dict[int, list[tuple[Any, dict, int, int]]] = {}
    for path, index in parts:
        for position, summary, offset, length in index:
            by_rule.setdefault(position, []).append((path, summary, offset, length))
    ordered_positions = sorted(by_rule)
    summaries = []
    for position in ordered_positions:
        entries = by_rule[position]
        merged = dict(entries[0][1])
        merged["count"] = sum(summary.get("count", 0) for _, summary, _, _ in entries)
        summaries.append(merged)
    if destination is None and stream is None:
        return summaries
    sources: OrderedDict[Any, Any] = OrderedDict()

    def _write_merged(out: BinaryIO, *, framed: bool) -> None:
        if framed:
            out.write(b"[")
        for number, position in enumerate(ordered_positions):
            if number or (not framed and not first_item):
                out.write(b",\n")
            out.write(result_head(summaries[number]))
            joined = False
            for path, _, offset, length in by_rule[position]:
                if not length:
                    continue
                if joined:
                    out.write(b",")
                source = sources.get(path)
                if source is not None:
                    sources.move_to_end(path)
                else:
                    if len(sources) >= _MAX_OPEN_SPOOLS:
                        _, evicted = sources.popitem(last=False)
                        evicted.close()
                    source = open(path, "rb", buffering=_STREAM_BUFFER_BYTES)  # noqa: SIM115 -- closed on eviction/finally
                    sources[path] = source
                source.seek(offset)
                _copy_range(source, out, length)
                joined = True
            out.write(RESULT_TAIL)
        if framed:
            out.write(b"]")

    try:
        if stream is not None:
            _write_merged(stream, framed=False)
        else:
            with open(destination, "wb", buffering=_STREAM_BUFFER_BYTES) as out:
                _write_merged(out, framed=True)
    finally:
        for source in sources.values():
            source.close()
    return summaries


def _copy_range(source, out, length):
    while length:
        chunk = source.read(min(length, 1024 * 1024))
        if not chunk:
            raise OSError("result spool ended early")
        out.write(chunk)
        length -= len(chunk)
