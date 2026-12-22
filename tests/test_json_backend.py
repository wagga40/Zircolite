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


def test_row_spool_json_chunks_preserves_embedded_newlines_and_spills():
    from zircolite.results import RowSpool, write_result_json

    spool = RowSpool()
    try:
        rows = [{"idx": i, "cmd": f"line1\nline2\r\nval{i}"} for i in range(600)]
        for row in rows:
            spool.append(row)
        assert spool._rows is None  # spilled past _MAX_IN_MEMORY_ROWS
        assert list(spool) == rows

        # Also test in-memory json_chunks path with embedded newlines and byte parity with spilled path
        small = RowSpool()
        try:
            for row in rows[:5]:
                small.append(row)
            in_mem_chunks = b"".join(small.json_chunks())
            buf = bytearray()
            write_result_json(buf.extend, {"title": "T", "count": 5, "matches": small})
            parsed = loads(bytes(buf))
            assert parsed["matches"] == rows[:5]
            small._spill()
            assert in_mem_chunks == b"".join(small.json_chunks())
            assert b"\n," in in_mem_chunks
        finally:
            small.close()
    finally:
        spool.close()


def test_package_spool_lone_surrogate_raises_package_error(tmp_path):
    import sqlite3

    from zircolite.package_spool import PackageError, PackageSpool

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE logs (row_id INTEGER PRIMARY KEY, Message TEXT)")
    conn.execute("INSERT INTO logs (row_id, Message) VALUES (1, ?)", ("placeholder",))
    conn.commit()
    conn.text_factory = lambda b: "\ud800bad" if b == b"placeholder" else b.decode("utf-8")
    spool = PackageSpool(directory=str(tmp_path), time_field="SystemTime")
    writer = spool.open_part(0, ["input.evtx"])
    try:
        with pytest.raises(PackageError, match="event row 1 cannot be written"):
            writer.export_events(conn)
    finally:
        writer.discard()
        conn.close()


def test_row_spool_prespill_checkpoint_and_multichunk_spill():
    from zircolite.results import RowSpool

    spool = RowSpool()
    try:
        for i in range(10):
            spool.append({"i": i})
        cp = spool.checkpoint()
        assert cp == (10, None)
        for i in range(10, 1100):
            spool.append({"i": i})
        assert spool._rows is None
        assert len(spool) == 1100
        spool.rollback(cp)
        assert list(spool) == [{"i": i} for i in range(10)]
    finally:
        spool.close()


def test_spool_files_add_record_reuses_scratch_and_preserves_add(tmp_path):
    from zircolite.package_spool import _SpoolFiles

    files = _SpoolFiles(tmp_path / "part-0000000")
    try:
        files.add_record({"msg": "x" * 200, "n": 1})
        files.add_record({"msg": "short", "n": 2})
        files.add(b'{"msg":"raw","n":3}')
        with pytest.raises(JSONEncodeError):
            files.add_record({"msg": "\ud800bad"})
        files.close()
    except BaseException:
        files.abandon()
        raise
    assert files._rows == 3
    assert files.longest == len(dumps({"msg": "x" * 200, "n": 1}))
    assert len(files.paths) == 1
    path = tmp_path / files.paths[0]
    raw = path.read_bytes()
    if path.suffix == ".zst":
        from compression import zstd

        raw = zstd.decompress(raw)
    elif path.suffix == ".gz":
        import gzip

        raw = gzip.decompress(raw)
    assert decode_lines(raw) == [
        {"msg": "x" * 200, "n": 1},
        {"msg": "short", "n": 2},
        {"msg": "raw", "n": 3},
    ]


def test_part_writer_sink_catches_encode_error_in_alert(tmp_path):
    from zircolite.package_spool import PackageError, PackageSpool, rule_index

    rules = [{"id": "r1", "title": "Corr", "level": "high"}]
    spool = PackageSpool(directory=str(tmp_path), time_field="SystemTime", rule_keys=rule_index(rules))
    writer = spool.open_part(0, ["input.evtx"])
    try:
        writer.sink({
            "id": "r1",
            "title": "Corr",
            "rule_level": "high",
            "result_type": "correlation",
            "count": 1,
            "alert_count": 1,
            "event_count": 0,
            "matches": [{"alert_id": "\ud800bad", "event_ids": [], "evidence": []}],
        })
        with pytest.raises(PackageError):
            writer.finish()
    finally:
        writer.discard()
