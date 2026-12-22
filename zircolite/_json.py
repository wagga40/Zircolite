"""Centralized JSON serialization and deserialization backend powered by msgspec."""

from typing import Any

import msgspec


class _EvtxSystemFilter(msgspec.Struct, gc=False):
    Channel: Any = None
    EventID: Any = None


class _EvtxEventFilter(msgspec.Struct, gc=False):
    System: _EvtxSystemFilter | None = None


class _EvtxEnvelopeFilter(msgspec.Struct, gc=False):
    Event: _EvtxEventFilter | None = None


_DECODER = msgspec.json.Decoder()
_EVTX_FILTER_DECODER = msgspec.json.Decoder(_EvtxEnvelopeFilter)
_ENCODER = msgspec.json.Encoder()
_SORTED_ENCODER = msgspec.json.Encoder(order="sorted")

loads = _DECODER.decode
decode_evtx_filter = _EVTX_FILTER_DECODER.decode
decode_lines = _DECODER.decode_lines
dumps = _ENCODER.encode
dumps_sorted = _SORTED_ENCODER.encode
encode_lines = _ENCODER.encode_lines
encode_into = _ENCODER.encode_into

JSONDecodeError: type[Exception] = msgspec.DecodeError
JSONValidationError: type[Exception] = msgspec.ValidationError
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
    "JSONValidationError",
    "decode_evtx_filter",
    "decode_lines",
    "dumps",
    "dumps_indented",
    "dumps_sorted",
    "encode_into",
    "encode_lines",
    "loads",
]
