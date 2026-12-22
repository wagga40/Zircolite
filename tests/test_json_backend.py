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


def test_dumps_indented_matches_two_space_compact_empty_format():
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
    from pathlib import Path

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
    path = Path(files.paths[0])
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


def test_export_presorted_matches_sorted_across_flat_correlation_and_timesketch(tmp_path):
    from pathlib import Path

    from zircolite.exports import ExportSpool, export_json, export_rows, export_sarif_results

    # Direct unsorted caller stays strictly sorted by default
    assert export_json({"z": 1, "a": 2}) == b'{"a":2,"z":1}'

    # Unsorted direct call to ExportSpool.open_part() stays sorted
    unsorted_result = {
        "title": "R", "id": "id-1", "description": "d", "rule_level": "high",
        "matches": [{"z": 1, "a": 2, "SystemTime": "2026-01-01T00:00:00Z"}],
    }
    def_dir = tmp_path / "def"
    def_dir.mkdir()
    spool_default = ExportSpool(directory=str(def_dir), kinds=("ndjson",), time_field="SystemTime")
    part_default = spool_default.open_part()
    part_default.sink(unsorted_result)
    rec = part_default.finish()
    assert Path(rec.files["ndjson"]).read_bytes() == b"".join(export_rows("ndjson", [unsorted_result], "SystemTime"))

    # Presorted flat row + non-colliding flat timesketch row + timesketch reserved-key collision ("message") + correlation alert
    presorted_flat = {
        "title": "R", "id": "id-1", "description": "d", "rule_level": "high",
        "matches": [{"A": 1, "SystemTime": "2026-01-01T00:00:00Z", "message": "collide", "z": "last"}],
    }
    presorted_ts_flat = {
        "title": "TS", "id": "id-ts", "description": "d", "rule_level": "medium",
        "matches": [{"Alpha": 1, "EventID": 4688, "SystemTime": "2026-01-01T00:00:00Z", "zeta": "ok"}],
    }
    corr_result = {
        "title": "C", "id": "id-2", "description": "d", "rule_level": "high",
        "result_type": "correlation",
        "matches": [{"result_type": "correlation", "group_keys": {"z": 1, "a": 2}, "evidence": [{"z": 1, "a": 2}]}],
    }
    dataset = (presorted_flat, presorted_ts_flat, corr_result)
    all_row_kinds = ("ndjson", "splunk", "splunk-id", "elk", "zinc", "timesketch")
    for kind in all_row_kinds:
        assert b"".join(
            export_rows(kind, dataset, "SystemTime", presorted=True)
        ) == b"".join(
            export_rows(kind, dataset, "SystemTime", presorted=False)
        )
    for res in dataset:
        assert b"".join(export_sarif_results(res, presorted=True)) == b"".join(
            export_sarif_results(res, presorted=False)
        )

    # Default presorted=False still flattens and sorts nested non-correlation rows
    nested_non_corr = {
        "title": "N", "id": "id-n", "description": "d", "rule_level": "low",
        "matches": [{"a": 1, "nested": {"z": 1, "a": 2}, "z": [3, {"y": 1, "b": 2}]}],
    }
    assert b'"nested":{"a":2,"z":1}' in b"".join(export_rows("ndjson", [nested_non_corr], "SystemTime"))
    assert b'"nested":"{\\"z\\":1,\\"a\\":2}"' in b"".join(export_rows("elk", [nested_non_corr], "SystemTime"))
    assert b'"nested":{"a":2,"z":1}' in b"".join(export_sarif_results(nested_non_corr))

    # Multi-kind spool with presorted=True matches single-kind unsorted exports byte-for-byte
    multi_dir = tmp_path / "multi"
    multi_dir.mkdir()
    all_kinds = (*all_row_kinds, "sarif")
    spool_multi = ExportSpool(directory=str(multi_dir), kinds=all_kinds, time_field="SystemTime")
    part_multi = spool_multi.open_part(presorted=True)
    for res in dataset:
        part_multi.sink(res)
    multi_rec = part_multi.finish()
    for kind in all_kinds:
        actual = Path(multi_rec.files[kind]).read_bytes()
        expected = (
            b"".join(
                b"".join(export_sarif_results(res, presorted=False))
                for res in dataset
            )
            if kind == "sarif"
            else b"".join(export_rows(kind, dataset, "SystemTime", presorted=False))
        )
        assert actual == expected


def test_export_presorted_does_not_scan_values_for_non_correlation_rows(tmp_path):
    from pathlib import Path

    from zircolite.exports import ExportSpool, export_rows, export_sarif_results

    class _NoValueScanDict(dict):
        def values(self):
            raise AssertionError("presorted=True must not scan row values on non-correlation rows")

    flat_row = _NoValueScanDict([
        ("Alpha", 1),
        ("EventID", 4688),
        ("SystemTime", "2026-01-01T00:00:00Z"),
        ("zeta", "ok"),
    ])
    plain_row = dict(flat_row)
    res_no_scan = {
        "title": "R", "id": "id-1", "description": "d", "rule_level": "high",
        "matches": [flat_row],
    }
    res_plain = {
        "title": "R", "id": "id-1", "description": "d", "rule_level": "high",
        "matches": [plain_row],
    }
    all_row_kinds = ("ndjson", "splunk", "splunk-id", "elk", "zinc", "timesketch")
    for kind in all_row_kinds:
        assert b"".join(
            export_rows(kind, [res_no_scan], "SystemTime", presorted=True)
        ) == b"".join(
            export_rows(kind, [res_plain], "SystemTime", presorted=False)
        )
    assert b"".join(export_sarif_results(res_no_scan, presorted=True)) == b"".join(
        export_sarif_results(res_plain, presorted=False)
    )

    multi_dir = tmp_path / "multi-noscan"
    multi_dir.mkdir()
    all_kinds = (*all_row_kinds, "sarif")
    spool = ExportSpool(directory=str(multi_dir), kinds=all_kinds, time_field="SystemTime")
    part = spool.open_part(presorted=True)
    part.sink(res_no_scan)
    rec = part.finish()
    for kind in all_kinds:
        actual = Path(rec.files[kind]).read_bytes()
        expected = (
            b"".join(export_sarif_results(res_plain, presorted=False))
            if kind == "sarif"
            else b"".join(export_rows(kind, [res_plain], "SystemTime", presorted=False))
        )
        assert actual == expected


def test_export_part_sink_catches_encode_error(tmp_path):
    from zircolite.exports import ExportError, ExportSpool

    for bad_val in ("\ud800bad", object()):
        sub = tmp_path / ("surrogate" if isinstance(bad_val, str) else "obj")
        sub.mkdir()
        spool = ExportSpool(directory=str(sub), kinds=("ndjson",), time_field="SystemTime")
        part = spool.open_part(presorted=True)
        part.sink({
            "title": "R", "id": "id-1", "description": "d", "rule_level": "high",
            "matches": [{"bad": bad_val}],
        })
        with pytest.raises(ExportError):
            part.finish()


def test_iter_select_query_keys_stay_sorted_after_field_spelling_rename():
    from zircolite.core import ZircoliteCore
    from zircolite.spellings import record_spellings

    core = ZircoliteCore(config="config/config.yaml")
    try:
        # SQLite column names are case-insensitive, so use distinct `Zeta` (ASCII 90, between 'P'=80 and 'p'=112).
        core.create_db("processid TEXT, Alpha TEXT, Zeta TEXT")
        cur = core.db_connection.cursor()
        cur.execute("INSERT INTO logs (row_id, processid, Alpha, Zeta) VALUES (1, '10', 'a', 'Z')")
        cur.execute("INSERT INTO logs (row_id, processid, Alpha, Zeta) VALUES (2, '20', 'a', 'Z')")
        # Row 2 renames 'processid' (after 'Zeta') to 'ProcessID' (between 'Alpha' and 'Zeta').
        record_spellings(cur, 2, [(0, ("ProcessID",))])
        core.db_connection.commit()
        rows = core.execute_select_query("SELECT * FROM logs ORDER BY row_id")
        assert list(rows[0].keys()) == ["Alpha", "Zeta", "processid", "row_id"]
        assert list(rows[1].keys()) == ["Alpha", "ProcessID", "Zeta", "row_id"]
    finally:
        core.close()


def test_stream_json_events_chunked_recovers_mid_chunk_errors_and_bom(tmp_path):
    import gzip

    from zircolite.config import ProcessingConfig
    from zircolite.streaming import StreamingEventProcessor

    # Build a >1.2 MiB JSONL file with a malformed line, a non-dict JSON line,
    # CRLF + blank lines, and a mid-chunk UTF-8 BOM line.
    pad = "x" * 1024
    lines = [b'\xef\xbb\xbf{"EventID":1,"Pad":"' + pad.encode() + b'"}\r\n']
    for i in range(2, 600):
        lines.append(f'{{"EventID":{i},"Pad":"{pad}"}}\n'.encode())
    lines.append(b"\n")
    lines.append(b"   \t  \n")
    lines.append(b"{corrupt json line\n")
    lines.append(b"[1, 2, 3]\n")  # valid JSON, non-dict -> skipped during flatten
    lines.append(b'\xef\xbb\xbf{"EventID":999,"Pad":"after-bom"}\n')
    for i in range(600, 1200):
        lines.append(f'{{"EventID":{i},"Pad":"{pad}"}}\n'.encode())

    plain_path = tmp_path / "big.jsonl"
    plain_path.write_bytes(b"".join(lines))
    gz_path = tmp_path / "big.jsonl.gz"
    gz_path.write_bytes(gzip.compress(b"".join(lines)))

    for path in (plain_path, gz_path):
        proc = StreamingEventProcessor(
            config_file="config/config.yaml",
            args_config=None,
            processing_config=ProcessingConfig(),
        )
        events = list(proc.stream_json_events(str(path)))
        assert len(events) == 1200  # 1 + 598 + 1 (999) + 600
        assert events[0]["EventID"] == 1
        assert any(e["EventID"] == 999 for e in events)
        assert events[-1]["EventID"] == 1199
        assert proc._skipped_records == 2
        assert proc.ingest_degraded is True


def test_stream_json_events_strips_leading_bom_on_fast_path(tmp_path):
    from zircolite.config import ProcessingConfig
    from zircolite.streaming import StreamingEventProcessor

    path = tmp_path / "bom.jsonl"
    path.write_bytes(b'\xef\xbb\xbf{"EventID":1,"Msg":"first"}\n{"EventID":2,"Msg":"second"}\n')
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
    )
    events = list(proc.stream_json_events(str(path)))
    assert [(e["EventID"], e["Msg"]) for e in events] == [(1, "first"), (2, "second")]
    assert proc._skipped_records == 0
    assert proc.ingest_degraded is False


def test_stream_json_events_records_oversized_int_in_rounded_fields(tmp_path):
    from zircolite.config import ProcessingConfig
    from zircolite.streaming import StreamingEventProcessor

    path = tmp_path / "huge.jsonl"
    path.write_bytes(b'{"EventID":1,"Huge":99999999999999999999999999999}\n')
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
    )
    events = list(proc.stream_json_events(str(path)))
    assert len(events) == 1
    assert isinstance(events[0]["Huge"], float)
    assert "Huge" in proc.rounded_integer_fields


def test_stream_json_events_chunked_edge_cases_and_progress(tmp_path):
    from zircolite.config import ProcessingConfig
    from zircolite.streaming import StreamingEventProcessor

    # Single line > 1 MiB, followed by a blank-only chunk (>1 MiB of newlines),
    # followed by an EOF line with no trailing newline.
    huge_pad = "y" * ((1 << 20) + 128)
    blank_chunk = b"\n" * ((1 << 20) + 16)
    content = (
        f'{{"EventID":1,"Pad":"{huge_pad}"}}\n'.encode()
        + blank_chunk
        + b'{"EventID":2,"Pad":"no-trailing-newline"}'
    )
    path = tmp_path / "edges.jsonl"
    path.write_bytes(content)

    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
    )
    gen = proc.stream_json_events(str(path))
    first = next(gen)
    done, total = proc.read_progress()
    assert first["EventID"] == 1
    assert len(first["Pad"]) == (1 << 20) + 128
    assert total == len(content)
    assert 0 < done <= total
    rest = list(gen)
    assert [e["EventID"] for e in rest] == [2]
    assert rest[0]["Pad"] == "no-trailing-newline"
    assert proc._skipped_records == 0
    assert proc.ingest_degraded is False
    assert proc.read_progress() == (total, total)


def test_evtx_struct_early_filter_skips_full_decode_and_matches_fail_open_semantics(monkeypatch, tmp_path):
    import zircolite.streaming as zstream
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor

    records = [
        # 1. Filtered OUT (wrong Channel) -> full loads must NOT run
        {"data": '{"Event":{"System":{"Channel":"Application","EventID":1},"EventData":{"Image":"skip.exe"}}}'},
        # 2. Kept (int EventID)
        {"data": '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1},"EventData":{"Image":"keep1.exe"}}}'},
        # 3. Kept (#text EventID dict)
        {"data": '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":{"#text":"1","#attributes":{"Qualifiers":"0"}}},"EventData":{"Image":"keep2.exe"}}}'},
        # 4. Unparsable EventID -> fail open (kept)
        {"data": '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":"not-an-int"},"EventData":{"Image":"keep3.exe"}}}'},
        # 5. Missing System -> fail open to full decode (kept)
        {"data": '{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Image":"keep4.exe"}'},
        # 6. Malformed JSON -> skipped record (non-strict)
        {"data": "{malformed"},
    ]

    class FakeParser:
        def __init__(self, *_a, **_kw):
            pass
        def records_json(self):
            return iter(records)

    full_loads_calls = []
    real_loads = zstream.loads
    def spy_loads(raw):
        full_loads_calls.append(raw)
        return real_loads(raw)

    monkeypatch.setattr(zstream, "loads", spy_loads)
    monkeypatch.setattr(zstream, "PyEvtxParser", FakeParser, raising=False)

    ev_filter = EventFilter([{
        "title": "Sysmon Process Create",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
        event_filter=ev_filter,
    )
    assert proc._evtx_struct_filter_eligible is True
    out = list(proc.stream_evtx_events(str(tmp_path / "fake.evtx")))
    assert len(out) == 4
    assert proc.events_filtered_count == 1
    assert proc._skipped_records == 1
    assert proc.ingest_degraded is True
    # Record #1 was dropped before full decode; Record #6 failed in struct decode
    assert len(full_loads_calls) == 4
    assert not any("skip.exe" in call for call in full_loads_calls)


def test_evtx_struct_early_filter_disabled_for_custom_event_path():
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor
    from zircolite.utils import load_field_mappings

    cfg = load_field_mappings("config/config.yaml")
    cfg["event_filter"]["channel_fields"] = ["Event.System.Channel", "Event.EventData.Channel"]
    ev_filter = EventFilter([{
        "title": "Sysmon",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
        event_filter=ev_filter,
        _raw_config=cfg,
    )
    assert proc._evtx_struct_filter_eligible is False


def test_evtx_struct_early_filter_respects_strict_evtx(monkeypatch, tmp_path):
    import zircolite.streaming as zstream
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor, StrictParseError

    class FakeParser:
        def __init__(self, *_a, **_kw):
            pass
        def records_json(self):
            return iter([{"data": "{malformed"}])

    monkeypatch.setattr(zstream, "PyEvtxParser", FakeParser, raising=False)
    ev_filter = EventFilter([{
        "title": "Sysmon",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(strict_evtx=True),
        event_filter=ev_filter,
    )
    with pytest.raises(StrictParseError):
        list(proc.stream_evtx_events(str(tmp_path / "fake.evtx")))


def test_evtx_struct_early_filter_validation_fallback_and_text_only_parity(monkeypatch, tmp_path):
    import zircolite.streaming as zstream
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor
    from zircolite.utils import load_field_mappings

    ev_filter = EventFilter([{
        "title": "Sysmon Process Create",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])

    # Non-EVTX JSON shapes must fall back to full loads + should_process (not skipped as malformed)
    fallback_records = [
        {"data": '{"Event":"scalar"}'},
        {"data": '{"Event":{"System":[]}}'},
        {"data": '{"Channel":"Application","EventID":1,"Image":"skip-top.exe"}'},
        # Wrong channel wrapped in #text dict -> dropped before full loads
        {"data": '{"Event":{"System":{"Channel":{"#text":"Application"},"EventID":1},"EventData":{"Image":"skip-dict.exe"}}}'},
        # Wrong int EventID on matching channel -> dropped before full loads
        {"data": '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":2},"EventData":{"Image":"skip-eid.exe"}}}'},
        # Empty EventID -> fail open (kept)
        {"data": '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":""},"EventData":{"Image":"keep-empty.exe"}}}'},
    ]

    class FakeParser:
        def __init__(self, *_a, **_kw):
            pass

        def records_json(self):
            return iter(fallback_records)

    full_loads_calls = []
    real_loads = zstream.loads

    def spy_loads(raw):
        full_loads_calls.append(raw)
        return real_loads(raw)

    monkeypatch.setattr(zstream, "loads", spy_loads)
    monkeypatch.setattr(zstream, "PyEvtxParser", FakeParser, raising=False)

    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(strict_evtx=True),
        event_filter=ev_filter,
    )
    out = list(proc.stream_evtx_events(str(tmp_path / "fake.evtx")))
    # {"Event":"scalar"}, {"Event":{"System":[]}}, and empty EventID are kept;
    # top-level Application is dropped after fallback full decode; #text Application and EventID=2 are dropped early.
    assert len(out) == 3
    assert proc.events_filtered_count == 3
    assert proc._skipped_records == 0
    assert len(full_loads_calls) == 4
    assert not any("skip-dict.exe" in call or "skip-eid.exe" in call for call in full_loads_calls)
    assert any("skip-top.exe" in call for call in full_loads_calls)

    # EventID.#text-only config: raw int EventID yields None (fail open), #text dict is parsed
    cfg = load_field_mappings("config/config.yaml")
    cfg["event_filter"]["eventid_fields"] = ["Event.System.EventID.#text"]
    proc_text = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
        event_filter=ev_filter,
        _raw_config=cfg,
    )
    assert proc_text._evtx_struct_filter_eligible is True
    assert proc_text._evtx_eventid_text_only is True
    assert proc_text._evtx_early_filter_allows(
        '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":2}}}'
    ) is True
    assert proc_text._evtx_early_filter_allows(
        '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":{"#text":"2"}}}}'
    ) is False
    assert proc_text._evtx_early_filter_allows(
        '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":{"#text":"1"}}}}'
    ) is True
    assert proc_text.events_filtered_count == 1


def test_evtx_struct_early_filter_disables_after_probe_on_low_drop_rate(monkeypatch, tmp_path):
    import zircolite.streaming as zstream
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor

    probe = zstream._EVTX_FILTER_PROBE_RECORDS
    keep_rec = '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1},"EventData":{"Image":"keep.exe"}}}'
    drop_rec = '{"Event":{"System":{"Channel":"Application","EventID":1},"EventData":{"Image":"drop.exe"}}}'
    # 5% drop rate in probe window (well below cutoff) + dropped records after probe window
    records = []
    expected_dropped_in_probe = 0
    expected_dropped_after = 0
    for i in range(probe + 200):
        if i % 20 == 0:
            records.append({"data": drop_rec})
            if i < probe:
                expected_dropped_in_probe += 1
            else:
                expected_dropped_after += 1
        else:
            records.append({"data": keep_rec})

    class FakeParser:
        def __init__(self, *_a, **_kw):
            pass

        def records_json(self):
            return iter(records)

    struct_calls = 0
    loads_calls = 0
    real_decode = zstream.decode_evtx_filter
    real_loads = zstream.loads

    def spy_decode(raw):
        nonlocal struct_calls
        struct_calls += 1
        return real_decode(raw)

    def spy_loads(raw):
        nonlocal loads_calls
        loads_calls += 1
        return real_loads(raw)

    monkeypatch.setattr(zstream, "decode_evtx_filter", spy_decode)
    monkeypatch.setattr(zstream, "loads", spy_loads)
    monkeypatch.setattr(zstream, "PyEvtxParser", FakeParser, raising=False)

    ev_filter = EventFilter([{
        "title": "Sysmon Process Create",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
        event_filter=ev_filter,
    )
    out = list(proc.stream_evtx_events(str(tmp_path / "low_drop.evtx")))
    total_dropped = expected_dropped_in_probe + expected_dropped_after
    assert len(out) == len(records) - total_dropped
    assert proc.events_filtered_count == total_dropped
    # Struct pre-filter ran only during the probe window, then turned off for the rest of the file
    assert struct_calls == probe
    # Dropped records during probe skipped full loads; all post-probe records ran single-pass full loads
    assert loads_calls == (probe - expected_dropped_in_probe) + 200


def test_evtx_struct_early_filter_stays_active_on_high_drop_rate(monkeypatch, tmp_path):
    import zircolite.streaming as zstream
    from zircolite.config import ProcessingConfig
    from zircolite.event_filter import EventFilter
    from zircolite.streaming import StreamingEventProcessor

    probe = zstream._EVTX_FILTER_PROBE_RECORDS
    keep_rec = '{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1},"EventData":{"Image":"keep.exe"}}}'
    drop_rec = '{"Event":{"System":{"Channel":"Application","EventID":1},"EventData":{"Image":"drop.exe"}}}'
    # 80% drop rate throughout (well above cutoff)
    records = [
        {"data": keep_rec if i % 5 == 0 else drop_rec}
        for i in range(probe + 200)
    ]
    expected_kept = sum(1 for i in range(probe + 200) if i % 5 == 0)
    expected_dropped = len(records) - expected_kept

    class FakeParser:
        def __init__(self, *_a, **_kw):
            pass

        def records_json(self):
            return iter(records)

    struct_calls = 0
    loads_calls = 0
    real_decode = zstream.decode_evtx_filter
    real_loads = zstream.loads

    def spy_decode(raw):
        nonlocal struct_calls
        struct_calls += 1
        return real_decode(raw)

    def spy_loads(raw):
        nonlocal loads_calls
        loads_calls += 1
        return real_loads(raw)

    monkeypatch.setattr(zstream, "decode_evtx_filter", spy_decode)
    monkeypatch.setattr(zstream, "loads", spy_loads)
    monkeypatch.setattr(zstream, "PyEvtxParser", FakeParser, raising=False)

    ev_filter = EventFilter([{
        "title": "Sysmon Process Create",
        "channel": ["Microsoft-Windows-Sysmon/Operational"],
        "rule": ["SELECT * FROM logs WHERE Channel = 'Microsoft-Windows-Sysmon/Operational' AND EventID = 1"],
    }])
    proc = StreamingEventProcessor(
        config_file="config/config.yaml",
        args_config=None,
        processing_config=ProcessingConfig(),
        event_filter=ev_filter,
    )
    out = list(proc.stream_evtx_events(str(tmp_path / "high_drop.evtx")))
    assert len(out) == expected_kept
    assert proc.events_filtered_count == expected_dropped
    assert struct_calls == len(records)
    assert loads_calls == expected_kept
