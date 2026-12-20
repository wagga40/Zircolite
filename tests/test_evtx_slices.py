"""Big EVTX files split into slices, each read as a working database of its own."""

import json
import logging
import pickle
import sqlite3
import struct
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest
from evtx import PyEvtxParser

from zircolite import processing
from zircolite.config import ProcessingConfig
from zircolite.evtx_slices import (
    AUTO_MIN_CHUNKS,
    CHUNK_SIZE,
    HEADER_SIZE,
    MAX_CHUNK_RECORDS,
    SLICE_CHUNKS,
    EvtxSlice,
    SliceReader,
    auto_chunks,
    plan_files,
    plan_slices,
    slice_header,
    slot_counts,
)
from zircolite.package_spool import rule_index
from zircolite.processing import ProcessingContext, process_parallel_streaming
from zircolite.results import RowSpool, merge_result_spools, write_result_json
from zircolite.sqlscan import is_per_row
from zircolite.streaming import StreamingEventProcessor
from zircolite.timeline import TimelineSpool, all_scope_columns, build_timeline, load_presentation
from zircolite.utils import MemoryTracker

FIXTURE = Path(__file__).parent / "fixtures" / "sample_bitsadmin.evtx"


def _evtx(path, ranges):
    """The fixture's one chunk repeated, each chunk header claiming ``ranges[i]``.

    ``None`` keeps the record range the fixture has; ``"insane"`` writes one no
    chunk can hold. Only planning reads these numbers: the parser reads the
    records themselves.
    """
    data = FIXTURE.read_bytes()
    chunk = data[HEADER_SIZE:HEADER_SIZE + CHUNK_SIZE]
    body = bytearray()
    for numbers in ranges:
        piece = bytearray(chunk)
        if numbers == "insane":
            struct.pack_into("<QQ", piece, 8, 10, 10 + MAX_CHUNK_RECORDS + 5)
        elif numbers is not None:
            struct.pack_into("<QQ", piece, 8, *numbers)
        body += piece
    path.write_bytes(slice_header(data[:HEADER_SIZE], len(ranges)) + bytes(body))
    return path


MIB = 1024 * 1024


class TestAutoSize:
    """Left to itself, a run cuts small enough that every core has a slice to read."""

    def test_input_that_fills_every_core_keeps_the_standard_slice(self):
        assert auto_chunks(13 * 1024 * MIB, cpus=10) == SLICE_CHUNKS
        assert auto_chunks(10 * 128 * MIB, cpus=10) == SLICE_CHUNKS
        assert auto_chunks(4 * 128 * MIB, cpus=4) == SLICE_CHUNKS

    @pytest.mark.parametrize("total_mib, cpus, expected_mib", [
        (1279, 10, 64), (640, 10, 64), (639, 10, 32), (320, 10, 32), (319, 10, 16),
        (600, 4, 128), (500, 4, 64), (2048, 32, 64),
    ])
    def test_a_slice_is_halved_until_it_is_no_more_than_one_core_s_share(self, total_mib, cpus, expected_mib):
        assert auto_chunks(total_mib * MIB, cpus) * CHUNK_SIZE == expected_mib * MIB

    def test_a_slice_never_goes_under_the_floor(self):
        assert auto_chunks(157 * MIB, cpus=10) == AUTO_MIN_CHUNKS
        assert auto_chunks(157 * MIB, cpus=64) == AUTO_MIN_CHUNKS
        assert auto_chunks(0, cpus=8) == AUTO_MIN_CHUNKS

    def test_one_core_or_none_reported_has_nothing_to_share(self):
        assert auto_chunks(256 * MIB, cpus=1) == SLICE_CHUNKS
        assert auto_chunks(256 * MIB, cpus=0) == SLICE_CHUNKS

    def test_every_size_it_gives_is_a_whole_number_of_mebibytes(self):
        sizes = {auto_chunks(total * MIB, cpus) for total in range(0, 4096, 37) for cpus in (1, 2, 4, 8, 10, 32, 128)}
        assert sizes <= {SLICE_CHUNKS >> shift for shift in range(8)}
        assert all(size >= AUTO_MIN_CHUNKS and size % (MIB // CHUNK_SIZE) == 0 for size in sizes)


@pytest.fixture(params=["one segment", "two-slot segments", "threads", "threads, seek and read"])
def scan_layout(request, monkeypatch):
    """Plans must not depend on how the scan is cut up or run, nor on os.pread, which Windows lacks.

    Cached test files read fast, so the thread layouts count every read as slow.
    """
    from zircolite import evtx_slices

    if request.param != "one segment":
        monkeypatch.setattr(evtx_slices, "SCAN_SEGMENT", 2)
    if request.param.startswith("threads"):
        monkeypatch.setattr(evtx_slices, "SLOW_READ_SECONDS", 0)
    if request.param.endswith("seek and read"):
        monkeypatch.setattr(evtx_slices, "_pread", None)
    return request.param


@pytest.mark.usefixtures("scan_layout")
class TestPlan:
    def test_small_foreign_and_missing_files_are_read_whole(self, tmp_path):
        text = tmp_path / "events.evtx"
        text.write_text("not an event log")
        assert plan_slices(FIXTURE) == []
        assert plan_slices(text) == []
        assert plan_slices(tmp_path / "missing.evtx") == []
        assert plan_slices(_evtx(tmp_path / "three.evtx", [(1, 2), (3, 4), (5, 6)]), records=4) == []

    def test_slices_follow_the_order_the_parser_reads(self, tmp_path):
        """A circular log keeps its oldest records mid-file; the parser starts there and wraps."""
        path = _evtx(tmp_path / "wrapped.evtx", [(7, 8), (9, 10), (1, 2), (3, 4), (5, 6)])
        slices = plan_slices(path, records=4)
        assert [s.chunks for s in slices] == [(2, 3), (4, 0), (1,)]
        assert [(s.row_id_base, s.records) for s in slices] == [(0, 4), (4, 4), (8, 2)]
        assert {(s.index, s.count) for s in slices} == {(0, 3), (1, 3), (2, 3)}

    def test_an_untrusted_chunk_header_is_given_room_for_a_full_chunk(self, tmp_path):
        """Its records still count toward the row IDs, never toward the slice size."""
        path = _evtx(tmp_path / "odd.evtx", [(1, 2), (3, 4), "insane", (5, 6), (7, 8)])
        slices = plan_slices(path, records=4)
        assert [s.chunks for s in slices] == [(0, 1), (2, 3, 4)]
        assert [(s.row_id_base, s.records) for s in slices] == [(0, 4), (4, MAX_CHUNK_RECORDS + 4)]

    def test_a_gap_before_the_last_chunk_keeps_the_file_whole(self, tmp_path):
        """The parser skips an empty slot and stops at a garbled one; a plan copies neither."""
        path = _evtx(tmp_path / "gap.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])
        data = bytearray(path.read_bytes())
        empty = bytes(data)
        start = HEADER_SIZE + 3 * CHUNK_SIZE
        path.write_bytes(empty[:start] + bytes(CHUNK_SIZE) + empty[start + CHUNK_SIZE:])
        assert plan_slices(path, records=2) == []
        data[start:start + 8] = b"garbage!"
        path.write_bytes(bytes(data))
        assert plan_slices(path, records=2) == []

    def test_preallocated_space_and_a_cut_chunk_are_not_planned(self, tmp_path):
        path = _evtx(tmp_path / "tail.evtx", [(1, 2), (3, 4), (5, 6)])
        data = path.read_bytes()
        path.write_bytes(data + bytes(2 * CHUNK_SIZE))
        assert [s.chunks for s in plan_slices(path, records=2)] == [(0,), (1,), (2,)]
        path.write_bytes(data + data[HEADER_SIZE:HEADER_SIZE + 4000])
        assert [s.chunks for s in plan_slices(path, records=2)] == [(0,), (1,), (2,)]

    def test_one_pool_plans_every_file_as_it_would_alone(self, tmp_path):
        """Segments of many files finish in any order; each file still gets its own plan."""
        text = tmp_path / "events.evtx"
        text.write_text("not an event log")
        gap = _evtx(tmp_path / "gap.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])
        data = gap.read_bytes()
        start = HEADER_SIZE + 3 * CHUNK_SIZE
        gap.write_bytes(data[:start] + bytes(CHUNK_SIZE) + data[start + CHUNK_SIZE:])
        paths = [
            _evtx(tmp_path / "wrapped.evtx", [(7, 8), (9, 10), (1, 2), (3, 4), (5, 6)]),
            text,
            _evtx(tmp_path / "odd.evtx", [(1, 2), (3, 4), "insane", (5, 6), (7, 8)]),
            tmp_path / "missing.evtx",
            gap,
            FIXTURE,
            _evtx(tmp_path / "plain.evtx", [(1, 2), (3, 4), (5, 6), (7, 8)]),
        ]
        assert plan_files(paths, records=4) == [plan_slices(path, records=4) for path in paths]
        assert [bool(plan) for plan in plan_files(paths, records=4)] == [True, False, True, False, False, False, True]

    def test_planning_reports_the_bytes_it_has_scanned(self, tmp_path):
        """Reading every chunk header of a big corpus takes a while; the caller shows how far it is."""
        five = _evtx(tmp_path / "five.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])
        three = _evtx(tmp_path / "three.evtx", [(1, 2), (3, 4), (5, 6)])
        text = tmp_path / "events.evtx"
        text.write_text("not an event log")
        reports: list[tuple[int, int, int]] = []

        plan_files([five, text, three], records=2, progress=lambda *values: reports.append(values))

        total = 8 * CHUNK_SIZE
        assert all(size == total for _, size, _ in reports)
        assert [done for done, _, _ in reports] == sorted(done for done, _, _ in reports)
        assert reports[-1] == (total, total, 3), "the file that is not an event log counts as done"

    def test_a_file_that_fails_mid_scan_is_read_whole(self, tmp_path, monkeypatch):
        from zircolite import evtx_slices

        broken = _evtx(tmp_path / "broken.evtx", [(1, 2), (3, 4), (5, 6), (7, 8)])
        fine = _evtx(tmp_path / "fine.evtx", [(1, 2), (3, 4), (5, 6), (7, 8)])
        read = evtx_slices._read_heads

        def failing(path, first, stop):
            if Path(path) == broken and first > 0:
                raise OSError("device went away")
            return read(path, first, stop)

        monkeypatch.setattr(evtx_slices, "_read_heads", failing)
        monkeypatch.setattr(evtx_slices, "SCAN_SEGMENT", 2)
        broken_plan, fine_plan = plan_files([broken, fine], records=2)
        assert broken_plan == []
        assert [s.chunks for s in fine_plan] == [(0,), (1,), (2,), (3,)]

    def test_threads_start_only_once_reads_turn_slow(self, tmp_path, monkeypatch):
        """On cached files threads only add GIL handoffs; on slow reads they overlap the waits."""
        from zircolite import evtx_slices

        pools = []
        real_pool = evtx_slices.ThreadPoolExecutor

        def counting_pool(*args, **kwargs):
            pools.append(args)
            return real_pool(*args, **kwargs)

        monkeypatch.setattr(evtx_slices, "ThreadPoolExecutor", counting_pool)
        monkeypatch.setattr(evtx_slices, "SCAN_SEGMENT", 2)
        path = _evtx(tmp_path / "five.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])
        monkeypatch.setattr(evtx_slices, "SLOW_READ_SECONDS", 3600)
        fast = plan_files([path], records=2)
        assert pools == []
        monkeypatch.setattr(evtx_slices, "SLOW_READ_SECONDS", 0)
        assert plan_files([path], records=2) == fast
        assert len(pools) == 1

    def test_opening_a_file_is_not_counted_as_a_slow_read(self, tmp_path, monkeypatch):
        """Opening a file is a fixed cost per segment; a short segment must not hand cached reads to threads."""
        from zircolite import evtx_slices

        pools = []
        real_pool = evtx_slices.ThreadPoolExecutor

        def counting_pool(*args, **kwargs):
            pools.append(args)
            return real_pool(*args, **kwargs)

        def slow_open(*args, **kwargs):
            time.sleep(0.05)
            return open(*args, **kwargs)

        monkeypatch.setattr(evtx_slices, "ThreadPoolExecutor", counting_pool)
        monkeypatch.setattr(evtx_slices, "open", slow_open, raising=False)
        monkeypatch.setattr(evtx_slices, "SCAN_SEGMENT", 2)
        monkeypatch.setattr(evtx_slices, "SLOW_READ_SECONDS", 0.005)
        path = _evtx(tmp_path / "five.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])

        assert [s.chunks for s in plan_files([path], records=2)[0]] == [(0,), (1,), (2,), (3,), (4,)]
        assert pools == []

    def test_a_file_too_small_for_two_slices_is_not_scanned(self, tmp_path, monkeypatch):
        """At most MAX_CHUNK_RECORDS records fit a chunk, so the slot count alone rules a short file out."""
        from zircolite import evtx_slices

        read = evtx_slices._read_heads
        scanned = []

        def recording(path, first, stop):
            scanned.append(Path(path).name)
            return read(path, first, stop)

        monkeypatch.setattr(evtx_slices, "_read_heads", recording)
        short = _evtx(tmp_path / "short.evtx", [(1, 2), (3, 4), (5, 6)])
        roomy = _evtx(tmp_path / "roomy.evtx", [(1, 2), (3, 4), (5, 6), (7, 8)])
        records = (3 * MAX_CHUNK_RECORDS) // 2 + 1

        assert plan_files([short, roomy], records=records) == [[], []]
        assert set(scanned) == {"roomy.evtx"}

    def test_a_slice_closes_on_its_size_before_its_record_count(self, tmp_path):
        """Bulky records fill a database long before 65,536 of them are read."""
        path = _evtx(tmp_path / "bulky.evtx", [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)])
        slices = plan_slices(path, records=100, chunks=2)
        assert [s.chunks for s in slices] == [(0, 1), (2, 3), (4,)]
        assert [(s.row_id_base, s.records) for s in slices] == [(0, 2), (2, 2), (4, 1)]

    def test_whichever_bound_comes_first_closes_the_slice(self, tmp_path):
        path = _evtx(tmp_path / "mixed.evtx", [(1, 4), (5, 5), (6, 6), (7, 7), (8, 11), (12, 12)])
        assert [s.chunks for s in plan_slices(path, records=4, chunks=2)] == [(0,), (1, 2), (3, 4), (5,)]
        # Past the records every chunk holds, the size bound changes nothing.
        assert plan_slices(path, records=4, chunks=6) == plan_slices(path, records=4)

    def test_a_file_under_two_slices_of_either_kind_is_read_whole(self, tmp_path):
        path = _evtx(tmp_path / "three.evtx", [(1, 1), (2, 2), (3, 3)])
        assert plan_slices(path, records=100, chunks=2) == []
        assert [s.chunks for s in plan_slices(path, records=100, chunks=1)] == [(0,), (1,), (2,)]

    def test_a_file_without_one_trustworthy_chunk_header_is_read_whole(self, tmp_path):
        """Nothing says where the parser starts, however many chunks there are."""
        path = _evtx(tmp_path / "untrusted.evtx", ["insane"] * 5)
        assert plan_slices(path, records=100, chunks=2) == []
        assert plan_slices(path, records=2, chunks=2) == []

    def test_a_file_big_enough_for_two_slices_by_size_is_scanned(self, tmp_path):
        short = _evtx(tmp_path / "short.evtx", [(1, 2), (3, 4), (5, 6)])
        roomy = _evtx(tmp_path / "roomy.evtx", [(1, 2), (3, 4), (5, 6), (7, 8)])
        records = 10 * MAX_CHUNK_RECORDS
        assert slot_counts([short, roomy], records) == [0, 0]
        assert slot_counts([short, roomy], records, chunks=2) == [0, 4]

    def test_a_stop_leaves_every_file_whole(self, tmp_path, monkeypatch):
        from zircolite import evtx_slices

        monkeypatch.setattr(evtx_slices, "is_shutdown_requested", lambda: True)
        path = _evtx(tmp_path / "five.evtx", [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)])
        assert plan_files([path], records=2) == [[]]

    def test_a_slice_pickles_and_names_its_place(self, tmp_path):
        evtx_slice = EvtxSlice(str(tmp_path / "a.evtx"), 1, 3, (4, 5), 10, 20)
        # Process workers receive their work pickled; this round-trips our own object.
        assert pickle.loads(pickle.dumps(evtx_slice)) == evtx_slice  # noqa: S301
        assert Path(evtx_slice) == tmp_path / "a.evtx"
        assert str(evtx_slice) == f"{tmp_path / 'a.evtx'} [2/3]"
        assert evtx_slice.name == "a.evtx [2/3]"
        assert evtx_slice.input_size == HEADER_SIZE + 2 * CHUNK_SIZE


class TestReader:
    def test_the_slices_together_give_every_record_once(self, tmp_path):
        path = _evtx(tmp_path / "seven.evtx", [None] * 7)
        whole = [record["data"] for record in PyEvtxParser(str(path)).records_json()]
        sliced = []
        slices = plan_slices(path, records=2)
        assert len(slices) == 4
        for evtx_slice in slices:
            with SliceReader(evtx_slice) as reader:
                sliced += [record["data"] for record in PyEvtxParser(reader).records_json()]
        assert len(whole) == 7
        assert sliced == whole

    def test_a_slice_reads_as_its_header_then_its_chunks(self, tmp_path):
        path = _evtx(tmp_path / "three.evtx", [(1, 1), (2, 2), (3, 3)])
        data = path.read_bytes()
        evtx_slice = EvtxSlice(str(path), 0, 1, (2, 0), 2, 0)
        expected = (slice_header(data[:HEADER_SIZE], 2)
                    + data[HEADER_SIZE + 2 * CHUNK_SIZE:HEADER_SIZE + 3 * CHUNK_SIZE]
                    + data[HEADER_SIZE:HEADER_SIZE + CHUNK_SIZE])
        with SliceReader(evtx_slice) as reader:
            assert reader.read() == expected
            reader.seek(HEADER_SIZE + CHUNK_SIZE - 3)
            assert reader.read(6) == expected[HEADER_SIZE + CHUNK_SIZE - 3:HEADER_SIZE + CHUNK_SIZE + 3]
            assert reader.tell() == HEADER_SIZE + CHUNK_SIZE + 3
            assert reader.seek(-4, 2) == len(expected) - 4
            assert reader.read(10) == expected[-4:]


def _spool(path, results):
    """A worker's result spool and its index, as process_single_file_worker writes them."""
    index = []
    with open(path, "wb") as out:
        out.write(b"[")
        for number, (position, title, rows) in enumerate(results):
            if number:
                out.write(b",\n")
            matches = RowSpool()
            for row in rows:
                matches.append(row)
            result = {"title": title, "id": title, "count": len(rows), "matches": matches}
            start = out.tell()
            head, body = write_result_json(out.write, result)
            index.append((position, {k: v for k, v in result.items() if k != "matches"}, start + head, body))
            matches.close()
        out.write(b"]")
    return str(path), index


class TestMerge:
    def test_each_rule_takes_every_slice_matches_in_order(self, tmp_path):
        first = _spool(tmp_path / "a.json", [(2, "two", [{"row_id": 1}, {"row_id": 2}]), (5, "five", [{"row_id": 2}])])
        second = _spool(tmp_path / "b.json", [(1, "one", [{"row_id": 9}]), (2, "two", [{"row_id": 7}])])
        destination = tmp_path / "merged.json"
        summaries = merge_result_spools([first, second], destination)
        merged = json.loads(destination.read_bytes())
        assert [(r["title"], r["count"], [m["row_id"] for m in r["matches"]]) for r in merged] == [
            ("one", 1, [9]), ("two", 3, [1, 2, 7]), ("five", 1, [2]),
        ]
        assert summaries == [{k: v for k, v in r.items() if k != "matches"} for r in merged]

    def test_without_spools_only_the_summaries_merge(self):
        index = [(3, {"title": "t", "count": 2}, 0, 0)]
        assert merge_result_spools([(None, index), (None, index)], None) == [{"title": "t", "count": 4}]


class TestShortFile:
    def test_a_short_read_stops_where_the_file_ends(self, tmp_path):
        """Bytes past a short read must never be filled from the next chunk."""
        path = _evtx(tmp_path / "two.evtx", [(1, 1), (2, 2)])
        data = path.read_bytes()
        path.write_bytes(data[:HEADER_SIZE + CHUNK_SIZE + 4000])
        with SliceReader(EvtxSlice(str(path), 0, 1, (1, 0), 2, 0)) as reader:
            read = reader.read(HEADER_SIZE + 2 * CHUNK_SIZE)
            assert len(read) == HEADER_SIZE + 4000
            assert reader.tell() == HEADER_SIZE + 4000
            assert read[HEADER_SIZE:] == data[HEADER_SIZE + CHUNK_SIZE:HEADER_SIZE + CHUNK_SIZE + 4000]


class TestRowIds:
    def test_a_slice_numbers_its_rows_after_the_slices_before_it(self, field_mappings_file, test_logger,
                                                                   default_args_config, tmp_path):
        path = _evtx(tmp_path / "four.evtx", [None] * 4)
        slices = plan_slices(path, records=2)
        processor = StreamingEventProcessor(config_file=field_mappings_file, args_config=default_args_config,
                                            processing_config=ProcessingConfig(disable_progress=True),
                                            logger=test_logger)
        conn = sqlite3.connect(":memory:", isolation_level=None)
        processor.create_initial_table(conn)
        assert processor.process_file_streaming(conn, slices[1], input_type="evtx") == 2
        assert [row[0] for row in conn.execute("SELECT row_id FROM logs ORDER BY row_id")] == [3, 4]
        assert {row[0] for row in conn.execute("SELECT OriginalLogfile FROM logs")} == {"four.evtx"}
        conn.close()

    def test_a_slice_holding_more_than_its_bound_is_flagged(self, field_mappings_file, test_logger,
                                                             default_args_config, tmp_path):
        """Reading on would number rows the next slice numbers too."""
        path = _evtx(tmp_path / "two.evtx", [None, None])
        processor = StreamingEventProcessor(config_file=field_mappings_file, args_config=default_args_config,
                                            processing_config=ProcessingConfig(disable_progress=True),
                                            logger=test_logger)
        conn = sqlite3.connect(":memory:", isolation_level=None)
        processor.create_initial_table(conn)
        evtx_slice = EvtxSlice(str(path), 0, 2, (0, 1), 1, 0)
        assert processor.process_file_streaming(conn, evtx_slice, input_type="evtx") == 1
        assert processor.ingest_degraded
        assert [row[0] for row in conn.execute("SELECT row_id FROM logs")] == [1]
        conn.close()


RULES = [
    {"title": "Every event", "id": "all", "level": "low", "tags": [], "filename": "all.yml",
     "description": "", "rule": ["SELECT * FROM logs WHERE 1 = 1"]},
    {"title": "Bitsadmin", "id": "bits", "level": "high", "tags": [], "filename": "bits.yml",
     "description": "", "rule": ["SELECT * FROM logs WHERE OriginalLogfile LIKE '%.evtx'"]},
]


def _run(tmp_path, field_mappings_file, test_logger, default_args_config, files, executor, name, *, all_events=False,
         work_list=None):
    outfile = tmp_path / f"{name}.json"
    ctx = ProcessingContext(
        config=field_mappings_file, logger=test_logger, no_output=False,
        events_after=time.strptime("1970-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
        events_before=time.strptime("9999-12-12T23:59:59", "%Y-%m-%dT%H:%M:%S"),
        limit=-1, csv_mode=False, time_field="SystemTime", db_location=":memory:", delimiter=";",
        rulesets=RULES, outfile=str(outfile), ready_for_templating=False, package=False,
        dbfile=None, keepflat=False, memory_tracker=MemoryTracker(logger=test_logger),
        retain_results=False,
    )
    default_args_config.parallel_workers = 2
    default_args_config.executor = executor
    if all_events:
        presentation = load_presentation(Path(__file__).resolve().parents[1] / "config/timeline.yaml")
        columns = all_scope_columns(presentation.profiles["standard"], "standard", "jsonl")
        ctx.timeline_spool = TimelineSpool(str(tmp_path), columns, presentation, fmt="jsonl", scope="all",
                                         rule_keys=rule_index(RULES))
    extra = {} if work_list is None else {"work_list": work_list}
    process_parallel_streaming(ctx, files, "evtx", None, default_args_config, recommended_workers=2, **extra)
    if all_events:
        assert not ctx.timeline_errors
        stats = build_timeline(ctx.timeline_spool, ctx.timeline_parts, str(tmp_path / f"{name}.jsonl"))
        assert stats.events == stats.matched_events == 8
        assert stats.direct_matches == 16
    return json.loads(outfile.read_text())


@pytest.mark.parametrize("executor", ["thread", "process"])
def test_a_sliced_file_reports_as_one(tmp_path, monkeypatch, field_mappings_file, test_logger,
                                      default_args_config, executor):
    """One entry per rule per file, the counts of an unsliced run, and row IDs unique per file."""
    # A bare SELECT * FROM logs is not per-row to the scanner, and would keep every file whole.
    assert all(is_per_row(sql) for rule in RULES for sql in rule["rule"])
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    small = tmp_path / "small.evtx"
    small.write_bytes(FIXTURE.read_bytes())
    files = [big, small]

    monkeypatch.setattr(processing, "plan_files", lambda paths, **_: [[] for _ in paths])
    whole = _run(tmp_path, field_mappings_file, test_logger, default_args_config, files, executor, "whole", all_events=True)
    planned = []

    def recording_plan(paths, **options):
        planned.extend(plan_files(paths, **options))
        return planned[-len(paths):]

    monkeypatch.setattr(processing, "plan_files", recording_plan)
    monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
    sliced = _run(tmp_path, field_mappings_file, test_logger, default_args_config, files, executor, "sliced", all_events=True)
    assert len(planned[0]) > 1, "the sliced run must cut the big file"
    assert (tmp_path / "sliced.jsonl").read_bytes() == (tmp_path / "whole.jsonl").read_bytes()
    timeline = [json.loads(line) for line in (tmp_path / "sliced.jsonl").read_text().splitlines()]
    assert len({row["EventRef"] for row in timeline}) == 8

    def entries(results):
        return Counter((r["title"], r["matches"][0]["OriginalLogfile"], r["count"]) for r in results)

    assert entries(sliced) == entries(whole) == Counter({
        ("Every event", "big.evtx", 7): 1, ("Bitsadmin", "big.evtx", 7): 1,
        ("Every event", "small.evtx", 1): 1, ("Bitsadmin", "small.evtx", 1): 1,
    })
    for result in sliced:
        row_ids = [match["row_id"] for match in result["matches"]]
        assert len(row_ids) == len(set(row_ids)) == result["count"]
        assert row_ids == sorted(row_ids)
        assert all({k: v for k, v in match.items() if k != "row_id"}
                   == {k: v for k, v in result["matches"][0].items() if k != "row_id"}
                   for match in result["matches"])


@pytest.mark.parametrize("executor", ["thread", "process"])
def test_a_single_file_is_sliced_like_one_of_many(tmp_path, monkeypatch, field_mappings_file, test_logger,
                                                  default_args_config, executor):
    """One input is no reason to read a big file on one core."""
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    monkeypatch.setattr(processing, "plan_files", lambda paths, **_: [[] for _ in paths])
    whole = _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big], executor, "whole")
    planned = []

    def recording_plan(paths, **options):
        planned.extend(plan_files(paths, **options))
        return planned[-len(paths):]

    monkeypatch.setattr(processing, "plan_files", recording_plan)
    monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
    sliced = _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big], executor, "sliced")
    assert planned and len(planned[0]) > 1, "the single file must be cut"

    def entries(results):
        return Counter((r["title"], r["matches"][0]["OriginalLogfile"], r["count"]) for r in results)

    assert entries(sliced) == entries(whole) == Counter({("Every event", "big.evtx", 7): 1,
                                                         ("Bitsadmin", "big.evtx", 7): 1})
    for result in sliced:
        row_ids = [match["row_id"] for match in result["matches"]]
        assert row_ids == sorted(set(row_ids)) and len(row_ids) == result["count"]


def test_a_work_list_the_caller_planned_is_not_planned_again(tmp_path, monkeypatch, field_mappings_file,
                                                             test_logger, default_args_config):
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    work_list = plan_slices(big, records=2)
    assert len(work_list) > 1

    def never(paths, **_):
        raise AssertionError("the chunk headers were read a second time")

    monkeypatch.setattr(processing, "plan_files", never)
    monkeypatch.setattr(processing, "slot_counts", never)
    results = _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big], "thread", "given",
                   work_list=work_list)
    assert sorted((r["title"], r["count"]) for r in results) == [("Bitsadmin", 7), ("Every event", 7)]


def test_the_run_says_how_many_workers_and_slices_it_starts(tmp_path, monkeypatch, field_mappings_file,
                                                            test_logger, default_args_config):
    """The mode banner counts whole files before the ruleset allows slices."""
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    small = tmp_path / "small.evtx"
    small.write_bytes(FIXTURE.read_bytes())
    lines: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())
    test_logger.addHandler(handler)
    try:
        monkeypatch.setattr(processing, "plan_files", lambda paths, **_: [[] for _ in paths])
        _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big, small], "thread", "whole")
        assert not [line for line in lines if "Workers:" in line], "nothing to add to the banner's count"

        monkeypatch.setattr(processing, "plan_files", plan_files)
        monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
        _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big, small], "thread", "sliced")
    finally:
        test_logger.removeHandler(handler)
    slices = len(plan_slices(big, records=2))
    assert slices > 1
    assert [line for line in lines if "Workers:" in line] == [
        f"[+] [cyan]Workers:[/] [yellow]2[/] (1 EVTX file(s) cut into {slices} slices of up to 128 MiB)"
    ]


class _Recorder:
    def __init__(self):
        self.reports = []
        self.source = None

    def __call__(self, phase, done=0, total=0, *, events=None, item=None):
        self.reports.append((phase, done, total, item))

    def clear(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


def _planning_context(field_mappings_file, test_logger, **changes):
    return replace(ProcessingContext(
        config=field_mappings_file, logger=test_logger, no_output=True,
        events_after=time.strptime("1970-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
        events_before=time.strptime("9999-12-12T23:59:59", "%Y-%m-%dT%H:%M:%S"),
        limit=-1, csv_mode=False, time_field="SystemTime", db_location=":memory:", delimiter=";",
        rulesets=[], outfile="unused.json", ready_for_templating=False, package=False, dbfile=None,
        keepflat=False, memory_tracker=MemoryTracker(logger=test_logger), retain_results=False,
    ), **changes)


def test_planning_slices_reports_the_files_and_bytes_scanned(tmp_path, monkeypatch, field_mappings_file,
                                                             test_logger):
    from zircolite import evtx_slices

    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    small = tmp_path / "small.evtx"
    small.write_bytes(FIXTURE.read_bytes())
    monkeypatch.setattr(evtx_slices, "SCAN_SEGMENT", 2)
    monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
    report = _Recorder()

    items = processing._work_items(_planning_context(field_mappings_file, test_logger), "evtx", [big, small], report)

    assert len(items) > 2
    total = (7 + (FIXTURE.stat().st_size - HEADER_SIZE) // CHUNK_SIZE) * CHUNK_SIZE
    assert report.reports[0] == ("slicing", 0, 0, None), "the line shows before the first segment is read"
    measured = report.reports[1:]
    assert {phase for phase, *_ in measured} == {"slicing"}
    assert all(size == total for _, _, size, _ in measured)
    assert [done for _, done, _, _ in measured] == sorted(done for _, done, _, _ in measured)
    assert measured[-1] == ("slicing", total, total, "2/2 files")
    assert {item for *_, item in measured} <= {"0/2 files", "1/2 files", "2/2 files"}


def _no_scan(*_args, **_kwargs):
    raise AssertionError("chunk headers were read for a run that cannot slice")


@pytest.mark.parametrize("change", [
    {"csv_mode": True},
    {"rulesets": [{"title": "aggregate", "rule": ["SELECT User, count(*) AS n FROM logs GROUP BY User"]}]},
], ids=["csv", "aggregate rule"])
def test_a_run_that_cannot_slice_reads_no_chunk_header_and_shows_no_planning(
        tmp_path, monkeypatch, field_mappings_file, test_logger, change):
    monkeypatch.setattr(processing, "plan_files", _no_scan)
    monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
    report = _Recorder()
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    ctx = _planning_context(field_mappings_file, test_logger, **change)

    assert processing._work_items(ctx, "evtx", [big], report) == [big]
    assert report.reports == []


def test_inputs_too_small_to_slice_skip_the_rule_scan_and_show_no_planning(
        tmp_path, monkeypatch, field_mappings_file, test_logger):
    """A file needs room for two slices of records; below that, nothing is planned or shown."""
    monkeypatch.setattr(processing, "plan_files", _no_scan)
    monkeypatch.setattr(processing, "is_per_row", _no_scan)
    report = _Recorder()
    small = _evtx(tmp_path / "small.evtx", [None] * 7)
    other = tmp_path / "other.evtx"
    other.write_bytes(FIXTURE.read_bytes())
    ctx = _planning_context(field_mappings_file, test_logger)

    assert processing._work_items(ctx, "evtx", [small, other], report) == [small, other]
    assert processing._work_items(ctx, "json", [small, other], report) == [small, other]
    assert report.reports == []


def test_the_run_sets_how_much_of_a_file_a_slice_spans(tmp_path, field_mappings_file, test_logger):
    """--slice-size reaches the planner as a chunk count; the default leaves this file whole."""
    bulky = _evtx(tmp_path / "bulky.evtx", [None] * 40)
    default = _planning_context(field_mappings_file, test_logger)
    assert default.slice_chunks == SLICE_CHUNKS
    assert processing._work_items(default, "evtx", [bulky]) == [bulky]

    smaller = _planning_context(field_mappings_file, test_logger, slice_chunks=16)
    assert [len(item.chunks) for item in processing._work_items(smaller, "evtx", [bulky])] == [16, 16, 8]


@pytest.mark.parametrize("records", [2, None], ids=["sliced", "too small to slice"])
def test_the_parallel_run_shows_slice_planning_only_when_it_plans(tmp_path, monkeypatch, field_mappings_file,
                                                                  test_logger, default_args_config, records):
    lines = []
    monkeypatch.setattr(processing, "Steps", lambda **_: _StepsSpy(lines))
    if records is not None:
        monkeypatch.setattr(processing, "SLICE_RECORDS", records)
    big = _evtx(tmp_path / "big.evtx", [None] * 7)
    small = tmp_path / "small.evtx"
    small.write_bytes(FIXTURE.read_bytes())

    _run(tmp_path, field_mappings_file, test_logger, default_args_config, [big, small], "thread", "shown")

    assert ("slicing" in lines) == (records is not None)


class _StepsSpy(_Recorder):
    def __init__(self, phases):
        super().__init__()
        self.phases = phases

    def __call__(self, phase, done=0, total=0, *, events=None, item=None):
        self.phases.append(phase)


def test_slicing_stays_off_where_a_database_boundary_shows(field_mappings_file, test_logger):
    ctx = ProcessingContext(
        config=field_mappings_file, logger=test_logger, no_output=True,
        events_after=time.strptime("1970-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
        events_before=time.strptime("9999-12-12T23:59:59", "%Y-%m-%dT%H:%M:%S"),
        limit=-1, csv_mode=False, time_field="SystemTime", db_location=":memory:", delimiter=";",
        rulesets=[], outfile="unused.json", ready_for_templating=False, package=False, dbfile=None,
        keepflat=False, memory_tracker=MemoryTracker(logger=test_logger), retain_results=False,
    )
    assert processing._slicing_allowed(ctx, "evtx")
    assert not processing._slicing_allowed(ctx, "json")
    for change in ({"limit": 10}, {"csv_mode": True}, {"dbfile": "x.db"}, {"keepflat": True},
                   {"retain_results": True}):
        assert not processing._slicing_allowed(replace(ctx, **change), "evtx"), change
    # A rule over several rows at once would see each slice apart.
    plain = {"title": "plain", "rule": ["SELECT * FROM logs WHERE EventID=1 AND x LIKE '%group by%'"]}
    assert processing._slicing_allowed(replace(ctx, rulesets=[plain]), "evtx")
    for rule in (
        {"title": "aggregate", "rule": ["SELECT User, count(*) AS n FROM logs GROUP BY User HAVING n > 5"]},
        {"title": "grouped rows", "rule": ["SELECT * FROM logs WHERE EventID=4625 GROUP BY User HAVING count(*) > 9"]},
        {"title": "subquery", "rule": ["SELECT * FROM logs WHERE row_id = (SELECT min(row_id) FROM logs)"]},
        {"title": "limit", "rule": ["SELECT * FROM logs WHERE EventID=1 LIMIT 5"]},
        {"title": "legacy", "correlation": {"type": "event_count"}, "rule": ["SELECT * FROM logs"]},
        {"title": "plan", "correlation_plan": {}, "rule": ["SELECT * FROM logs"]},
    ):
        assert not processing._slicing_allowed(replace(ctx, rulesets=[plain, rule]), "evtx"), rule["title"]


@pytest.mark.parametrize("scope", ["all", "detections"])
def test_an_all_events_timeline_with_a_time_range_keeps_files_whole(tmp_path, field_mappings_file, test_logger, scope):
    """A slice numbers its rows after the records the chunk headers count.

    A record the time range drops would shift every EventRef after it in a
    sliced run and in no other, so the all-events timeline reads files whole.
    """
    presentation = load_presentation(Path(__file__).resolve().parents[1] / "config/timeline.yaml")
    spool = TimelineSpool(str(tmp_path), all_scope_columns(presentation.profiles["standard"], "standard", "jsonl"),
                          presentation, fmt="jsonl", scope=scope, rule_keys=rule_index(RULES))
    ctx = _planning_context(field_mappings_file, test_logger, rulesets=RULES, timeline_spool=spool)
    assert processing._slicing_allowed(ctx, "evtx")
    for bound in ({"events_after": time.strptime("2020-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S")},
                  {"events_before": time.strptime("2030-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S")}):
        assert processing._slicing_allowed(replace(ctx, **bound), "evtx") == (scope == "detections"), bound


class TestRowSpool:
    def test_in_memory_fast_path_creates_no_temp_file(self):
        spool = RowSpool()
        for i in range(10):
            spool.append({"row_id": i, "msg": f"event {i}"})
        assert len(spool) == 10
        assert spool.file is None
        assert list(spool) == [{"row_id": i, "msg": f"event {i}"} for i in range(10)]
        chunks = b"".join(spool.json_chunks())
        assert json.loads(b"[" + chunks + b"]") == list(spool)
        spool.close()

    def test_spill_transition_preserves_rows_and_json_chunks(self):
        spool = RowSpool()
        expected = [{"row_id": i, "val": f"v{i}"} for i in range(600)]
        for row in expected:
            spool.append(row)
        assert spool.file is not None
        assert spool._rows is None
        assert len(spool) == 600
        assert list(spool) == expected
        chunks = b"".join(spool.json_chunks())
        assert json.loads(b"[" + chunks + b"]") == expected
        spool.close()

    def test_checkpoint_before_spill_and_rollback_after_spill(self):
        spool = RowSpool()
        for i in range(50):
            spool.append({"row_id": i})
        cp = spool.checkpoint()
        assert spool.file is None
        for i in range(50, 600):
            spool.append({"row_id": i, "extra": "x" * 20})
        assert spool.file is not None
        spool.rollback(cp)
        assert len(spool) == 50
        assert list(spool) == [{"row_id": i} for i in range(50)]
        spool.close()

    def test_extend_serialized_flushes_in_memory_rows_first(self):
        import io

        spool = RowSpool()
        spool.append({"row_id": 1})
        spool.append({"row_id": 2})
        cp = spool.checkpoint()
        raw = io.BytesIO(b'{"row_id":3}\n{"row_id":4}\n')
        spool.extend_serialized(raw, 2)
        assert spool.file is not None
        assert len(spool) == 4
        assert list(spool) == [{"row_id": 1}, {"row_id": 2}, {"row_id": 3}, {"row_id": 4}]
        spool.rollback(cp)
        assert len(spool) == 2
        assert list(spool) == [{"row_id": 1}, {"row_id": 2}]
        spool.close()


class TestMergeLargeAndStream:
    def test_merge_over_70_slices_evicts_lru_and_matches_direct_stream(self, tmp_path):
        import io

        parts = [
            _spool(tmp_path / f"s{i:03d}.json", [(0, "rule0", [{"row_id": i}])])
            for i in range(75)
        ]
        destination = tmp_path / "merged.json"
        file_summaries = merge_result_spools(parts, destination)
        stream = io.BytesIO()
        stream.write(b"[")
        stream_summaries = merge_result_spools(parts, None, stream=stream, first_item=True)
        stream.write(b"]")
        assert stream.getvalue() == destination.read_bytes()
        assert stream_summaries == file_summaries
        merged = json.loads(stream.getvalue())
        assert merged[0]["count"] == 75
        assert [m["row_id"] for m in merged[0]["matches"]] == list(range(75))

    def test_merge_direct_stream_honors_first_item_false(self, tmp_path):
        import io

        part = _spool(tmp_path / "one.json", [(0, "r0", [{"row_id": 1}])])
        stream = io.BytesIO()
        stream.write(b'[{"existing": true}')
        merge_result_spools([part], None, stream=stream, first_item=False)
        stream.write(b"]")
        parsed = json.loads(stream.getvalue())
        assert len(parsed) == 2
        assert parsed[0] == {"existing": True}
        assert parsed[1]["title"] == "r0"


class TestSliceReaderFastPath:
    def test_single_chunk_and_coalesced_reads_and_closed_value_error(self, tmp_path):
        path = _evtx(tmp_path / "four.evtx", [(1, 1), (2, 2), (3, 3), (4, 4)])
        data = path.read_bytes()
        evtx_slice = EvtxSlice(str(path), 0, 1, (0, 1, 2, 3), 4, 0)
        with SliceReader(evtx_slice) as reader:
            reader.seek(HEADER_SIZE + 16)
            assert reader.read(8192) == data[HEADER_SIZE + 16:HEADER_SIZE + 16 + 8192]
            reader.seek(HEADER_SIZE)
            pieces = list(reader._pieces(3 * CHUNK_SIZE))
            assert pieces == [(HEADER_SIZE, 3 * CHUNK_SIZE)]
            assert reader.read(3 * CHUNK_SIZE) == data[HEADER_SIZE:HEADER_SIZE + 3 * CHUNK_SIZE]
            # Read to EOF via negative size
            reader.seek(HEADER_SIZE + 3 * CHUNK_SIZE)
            assert reader.read(-1) == data[HEADER_SIZE + 3 * CHUNK_SIZE:HEADER_SIZE + 4 * CHUNK_SIZE]
        with pytest.raises(ValueError):
            reader.read(8)
        with pytest.raises(ValueError):
            reader.readinto(bytearray(8))

    def test_single_chunk_read_advances_position_by_actual_short_read(self, tmp_path):
        path = _evtx(tmp_path / "short_single.evtx", [(1, 1)])
        data = path.read_bytes()
        truncated = data[:HEADER_SIZE + 500]
        path.write_bytes(truncated)
        with SliceReader(EvtxSlice(str(path), 0, 1, (0,), 1, 0)) as reader:
            reader.seek(HEADER_SIZE + 100)
            chunk = reader.read(8192)
            assert chunk == truncated[HEADER_SIZE + 100:]
            assert len(chunk) == 400
            assert reader.tell() == HEADER_SIZE + 500
            assert reader.read(8192) == b""
            assert reader.tell() == HEADER_SIZE + 500
