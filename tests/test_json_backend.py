import math

import pytest

from zircolite._json import (
    JSONDecodeError,
    JSONEncodeError,
    decode_lines,
    dumps,
    dumps_indented,
    dumps_sorted,
    encode_into,
    encode_lines,
    loads,
)


def test_compact_dumps_and_loads_roundtrip():
    obj = {"b": 1, "a": "héllo", "c": None, "d": [1, True, 2.5]}
    raw = dumps(obj)
    assert raw == b'{"b":1,"a":"h\xc3\xa9llo","c":null,"d":[1,true,2.5]}'
    assert loads(raw) == obj
    assert loads(raw.decode("utf-8")) == obj


def test_dumps_sorted_orders_keys_lexicographically():
    assert dumps_sorted({"z": 1, "A": 2, "a": 3}) == b'{"A":2,"a":3,"z":1}'


def test_dumps_indented_matches_orjson_opt_indent_2_format():
    meta = {"title": "R", "tags": ["a", "b"], "empty_list": [], "empty_dict": {}}
    raw = dumps_indented(meta)
    assert raw == (
        b"{\n"
        b'  "title": "R",\n'
        b'  "tags": [\n'
        b'    "a",\n'
        b'    "b"\n'
        b"  ],\n"
        b'  "empty_list": [],\n'
        b'  "empty_dict": {}\n'
        b"}"
    )
    assert raw.endswith(b"\n}")
    assert not raw.endswith(b"\n}\n")


def test_non_finite_floats_encode_as_null():
    for val in (math.nan, math.inf, -math.inf):
        assert dumps({"x": val}) == b'{"x":null}'


def test_decode_error_is_value_error():
    with pytest.raises(JSONDecodeError) as exc_info:
        loads(b"{bad")
    assert isinstance(exc_info.value, ValueError)


def test_encode_error_catches_unsupported_type_and_lone_surrogate():
    with pytest.raises(JSONEncodeError):
        dumps({"bad": object()})
    with pytest.raises(JSONEncodeError):
        dumps({"surrogate": "\ud800"})


def test_encode_lines_and_decode_lines():
    rows = [{"k": 1}, {"k": "line\nbreak"}, {"k": 3}]
    ndjson = encode_lines(rows)
    assert ndjson.endswith(b"\n")
    assert decode_lines(ndjson) == rows
    assert decode_lines(b'{"a":1}\r\n\r\n{"a":2}\r\n') == [{"a": 1}, {"a": 2}]


def test_encode_into_reuses_bytearray():
    buf = bytearray(b"prefix:")
    encode_into({"x": 42}, buf, len(buf))
    assert bytes(buf) == b'prefix:{"x":42}'
    buf.clear()
    encode_into({"y": "ok"}, buf)
    assert bytes(buf) == b'{"y":"ok"}'


def test_oversized_integer_roundtrip():
    big = 1 << 70
    raw = dumps({"big": big})
    assert loads(raw)["big"] == big


def test_write_performance_report_handles_non_str_keys_and_paths(tmp_path):
    from pathlib import Path

    from zircolite.performance import write_performance_report

    out = tmp_path / "perf.json"
    report = {
        "path": Path("/tmp/example"),  # noqa: S108
        "nested": {1: "int-key", None: "none-key", ("a", 2): "tuple-key"},
    }
    write_performance_report(out, report)
    text = out.read_text(encoding="utf-8")
    assert text.endswith("\n")
    parsed = loads(text)
    assert parsed["path"] == "/tmp/example"  # noqa: S108
    assert parsed["nested"]["1"] == "int-key"
    assert parsed["nested"]["null"] == "none-key"
    assert parsed["nested"]["('a', 2)"] == "tuple-key"
