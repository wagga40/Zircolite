"""Validated JSON-array iteration with bounded buffering and optional C parsing."""

import codecs
import json
from decimal import Decimal
from typing import Any

_UNLOADED = object()
ijson: Any = _UNLOADED


def _get_ijson() -> Any:
    """Import ijson on first use, preserving monkeypatched None or module values."""
    global ijson
    if ijson is _UNLOADED:
        try:
            import ijson as mod
        except ImportError:
            ijson = None
        else:
            ijson = mod
    return ijson

_CHUNK = 65536
_MAX_OBJECT = 64 * 1024 * 1024


class _PrefixedReader:
    def __init__(self, prefix, source):
        self.prefix = prefix
        self.source = source

    def read(self, size=-1):
        if size == 0:
            return b""
        if size < 0:
            data, self.prefix = self.prefix, b""
            return data + self.source.read()
        data, self.prefix = self.prefix[:size], self.prefix[size:]
        return data + self.source.read(size - len(data))


def _convert_decimals_inplace(root: dict[Any, Any]) -> dict[Any, Any]:
    """Convert Decimal values to float in place without copying containers."""
    stack: list[Any] = [root]
    while stack:
        container = stack.pop()
        if isinstance(container, dict):
            for key, value in container.items():
                if isinstance(value, Decimal):
                    container[key] = float(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)
        else:
            for idx, value in enumerate(container):
                if isinstance(value, Decimal):
                    container[idx] = float(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)
    return root


def _float_values(value):
    """ijson's Decimal default preserves large ints; SQLite expects floats."""
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, dict):
        return {k: _float_values(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_float_values(v) for v in value]
    return value


def iter_json_array(source):
    """Yield complete objects, raising on malformed syntax or an incomplete tail.

    Scalars in an otherwise valid array are ignored, matching the log reader's
    existing contract. At most one event plus a read buffer is materialized.
    """
    prefix = source.read(3)
    if prefix == b"\xef\xbb\xbf":
        prefix = b""
    reader = _PrefixedReader(prefix, source)
    while True:
        char = reader.read(1)
        if char not in (b" ", b"\t", b"\r", b"\n"):
            break
    if char != b"[":
        raise ValueError("Expected a JSON array")
    reader = _PrefixedReader(char, reader)
    parser = _get_ijson()
    if parser is not None:
        # Avoid use_float=True: some C backends then overflow on uint64 values.
        for item in parser.items(reader, "item", use_float=False):
            if isinstance(item, dict):
                yield _convert_decimals_inplace(item)
        return
    yield from _iter_stdlib(reader)


_WS = frozenset(" \t\r\n")


def _iter_stdlib(source):
    decoder = json.JSONDecoder(parse_constant=lambda value: _invalid(value))
    utf8 = codecs.getincrementaldecoder("utf-8")()
    buffer = ""
    pos = 0
    eof = False
    state = "start"
    ws = _WS
    while True:
        buf_len = len(buffer)
        while pos < buf_len and buffer[pos] in ws:
            pos += 1
        if state == "done":
            if pos < buf_len:
                raise ValueError("Trailing content after JSON array")
            if eof:
                return
        elif pos < buf_len:
            ch = buffer[pos]
            if state == "start":
                if ch != "[":
                    raise ValueError("Expected a JSON array")
                pos += 1
                state = "first"
                continue
            if state in ("first", "comma") and ch == "]":
                pos += 1
                state = "done"
                continue
            if state == "comma":
                if ch != ",":
                    raise ValueError("Expected comma between JSON array elements")
                pos += 1
                state = "value"
                continue
            try:
                item, end = decoder.raw_decode(buffer, pos)
            except json.JSONDecodeError:
                if eof:
                    raise
            else:
                # raw_decode accepts the integer prefix of "1." or "1e+"
                # even though the fraction/exponent may arrive next read.
                # Keep that prefix buffered until the number is complete.
                partial_number = (
                    isinstance(item, (int, float))
                    and end < buf_len
                    and buffer[end] in ".eE"
                )
                if eof or (end < buf_len and not partial_number):
                    pos = end
                    state = "comma"
                    if isinstance(item, dict):
                        yield item
                    continue
        if eof:
            raise ValueError("Incomplete JSON array")
        if pos:
            buffer = buffer[pos:]
            pos = 0
        if len(buffer) > _MAX_OBJECT:
            raise ValueError("JSON array element exceeds 64 MiB")
        chunk = source.read(_CHUNK)
        eof = not chunk
        buffer += utf8.decode(chunk, final=eof)


def _invalid(value):
    raise ValueError(f"Invalid JSON constant: {value}")
