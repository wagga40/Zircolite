"""Centralized JSON serialization and deserialization backend powered by msgspec."""

from typing import Any

import msgspec

_DECODER = msgspec.json.Decoder()
_ENCODER = msgspec.json.Encoder()
_SORTED_ENCODER = msgspec.json.Encoder(order="sorted")

loads = _DECODER.decode
decode_lines = _DECODER.decode_lines
dumps = _ENCODER.encode
dumps_sorted = _SORTED_ENCODER.encode
encode_lines = _ENCODER.encode_lines
encode_into = _ENCODER.encode_into

JSONDecodeError: type[Exception] = msgspec.DecodeError
JSONEncodeError: tuple[type[Exception], ...] = (
    msgspec.EncodeError,
    TypeError,
    UnicodeEncodeError,
)


def dumps_indented(obj: Any) -> bytes:
    """Serialize *obj* to UTF-8 JSON bytes formatted with 2-space indentation."""
    return msgspec.json.format(_ENCODER.encode(obj), indent=2)


__all__ = [
    "JSONDecodeError",
    "JSONEncodeError",
    "decode_lines",
    "dumps",
    "dumps_indented",
    "dumps_sorted",
    "encode_into",
    "encode_lines",
    "loads",
]
