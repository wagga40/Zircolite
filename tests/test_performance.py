"""Acceleration parity, observable activation, and bounded performance reports."""

import json
import re
import sqlite3
import subprocess
import sys
import threading
from collections import Counter
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest

from zircolite.parallel import select_executor
from zircolite.performance import FileMetrics, aggregate_stages
from zircolite.prefilter import LiteralPrefilter
from zircolite.utils import MemoryTracker

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("csv_mode", [False, True])
def test_detection_writer_time_belongs_to_output(tmp_path, monkeypatch, csv_mode):
    from zircolite.config import ProcessingConfig
    from zircolite.core import ZircoliteCore

    with closing(ZircoliteCore(str(ROOT / "config/config.yaml"),
                              ProcessingConfig(disable_progress=True, csv_mode=csv_mode))) as core:
        core.create_db('"EventID" INTEGER')
        core.insert_data_to_db([{"EventID": 1}])
        core.load_ruleset_from_var([{"title": "t", "level": "high", "rule": ["SELECT * FROM logs"]}])
        core.metrics = FileMetrics()
        clock = [0.0]
        monkeypatch.setattr("zircolite.performance.perf_counter", lambda: clock[0])
        original = ZircoliteCore._write_result_to_output

        def write(*args):
            clock[0] += 7.0
            return original(*args)

        monkeypatch.setattr(ZircoliteCore, "_write_result_to_output", write)
        path = tmp_path / "out.txt"
        core.execute_ruleset(str(path), last_ruleset=True, show_table=False)
        assert "t" in path.read_text()
        assert core.metrics.data["seconds"]["output"] == 7.0
        assert core.metrics.data["seconds"]["detection"] == 0.0


def test_template_time_belongs_to_output(tmp_path, monkeypatch):
    from zircolite import cli

    events = tmp_path / "events.json"
    events.write_text('{"EventID":1}\n')
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"title": "t", "rule": ["SELECT * FROM logs"]}]))
    template = tmp_path / "custom.tmpl"
    template.write_text("{{ data | length }}")
    report = tmp_path / "performance.json"
    output = tmp_path / "custom.txt"
    clock = [0.0]
    monkeypatch.setattr("zircolite.performance.perf_counter", lambda: clock[0])
    original = cli.handle_templating

    def render(*args):
        clock[0] += 7.0
        return original(*args)

    monkeypatch.setattr(cli, "handle_templating", render)
    monkeypatch.setattr(sys, "argv", ["zircolite.py", "-e", str(events), "-j", "-r", str(rules),
        "--no-auto-mode", "--no-parallel", "--nolog", "-q", "-t", str(template), "-T", str(output),
        "--performance-json", str(report)])
    cli.main()
    data = json.loads(report.read_text())
    assert output.read_text() == "1"
    assert data["stage_seconds"]["output"] == 7.0
    assert data["stage_seconds"]["finalization"] < 7.0


def test_nested_stage_timings_are_exclusive_even_on_error(monkeypatch):
    ticks = iter([0.0, 1.0, 3.0, 5.0])
    monkeypatch.setattr("zircolite.performance.perf_counter", lambda: next(ticks))
    metrics = FileMetrics()
    with pytest.raises(ValueError), metrics.stage("ingestion"), metrics.stage("indexes"):
        raise ValueError("interrupted")
    assert metrics.data["seconds"]["ingestion"] == 3
    assert metrics.data["seconds"]["indexes"] == 2
    # Parallel work totals can exceed the elapsed wall time, without a percent.
    assert sum(aggregate_stages([metrics.data, metrics.data]).values()) == 10


def test_sparse_null_fields_do_not_exhaust_literal_budget():
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT)")
        conn.executemany("INSERT INTO logs(text) VALUES (?)", ((None,) for _ in range(64000)))
        conn.execute("INSERT INTO logs(text) VALUES ('needle00')")
        rules = [{"rule": [f"SELECT * FROM logs WHERE text LIKE '%needle{i:02d}%'"]} for i in range(32)]
        with closing(LiteralPrefilter(conn, rules, automatic=True, max_postings=10)) as prefilter:
            assert prefilter.reason is None
            assert len(prefilter.plans) == 32
            for rule in rules:
                query = rule["rule"][0]
                assert conn.execute(prefilter.rewrite(query)).fetchall() == conn.execute(query).fetchall()
            assert prefilter.stats()["applied_queries"] == 32
            assert prefilter.stats()["postings"] == 1
        assert not conn.execute("SELECT name FROM sqlite_temp_master").fetchall()


def test_budget_overflow_keeps_other_columns_and_boolean_semantics():
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, broad TEXT, rare TEXT)")
        conn.executemany("INSERT INTO logs(broad,rare) VALUES (?,?)",
                         (("common", "needle" if i == 499 else None) for i in range(500)))
        atoms = ["broad LIKE '%common%'", "rare LIKE '%needle%'"]
        queries = ["SELECT * FROM logs WHERE " + expression for expression in (
            atoms[0], atoms[1], f"{atoms[0]} AND {atoms[1]}", f"{atoms[0]} OR {atoms[1]}",
            f"NOT ({atoms[0]}) OR {atoms[1]}", f"NOT ({atoms[0]}) AND {atoms[1]}",
        )]
        with closing(LiteralPrefilter(conn, [{"rule": queries}], max_postings=20)) as prefilter:
            assert prefilter.skipped_columns == {"broad": "literal posting budget exceeded"}
            assert prefilter.reason is None
            assert prefilter.stats()["postings"] == 1
            for query in queries:
                assert Counter(conn.execute(prefilter.rewrite(query))) == Counter(conn.execute(query)), query
            assert prefilter.accelerated > 0


def test_nontext_candidates_are_shared_without_losing_sqlite_matches():
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, value)")
        conn.executemany("INSERT INTO logs(value) VALUES (?)", [(12345,), (b"12345",)] + [(None,)] * 50)
        queries = [f"SELECT * FROM logs WHERE value LIKE '%{n}%'" for n in (123, 234, 345)]
        with closing(LiteralPrefilter(conn, [{"rule": queries}], max_postings=2)) as prefilter:
            assert prefilter.reason is None
            assert prefilter.stats()["postings"] == 2
            for query in queries:
                assert list(conn.execute(prefilter.rewrite(query))) == list(conn.execute(query))


def test_memory_average_uses_all_samples_with_bounded_storage(monkeypatch):
    tracker = MemoryTracker()
    samples = iter([1000.0] + [1.0] * 999)
    monkeypatch.setattr(tracker, "get_memory_usage", lambda: next(samples))
    for _ in range(1000):
        tracker.sample()
    assert len(tracker.memory_samples) == 128
    assert tracker.get_stats() == (1000.0, 1.999)


def test_sampler_observes_peak_between_phase_boundaries(monkeypatch):
    tracker = MemoryTracker()
    seen = threading.Event()
    calls = 0

    def memory():
        nonlocal calls
        calls += 1
        if calls == 2:
            seen.set()
            return 500.0
        return 10.0

    monkeypatch.setattr(tracker, "get_memory_usage", memory)
    tracker.start()
    try:
        assert seen.wait(3)
    finally:
        tracker.stop()
    assert tracker.get_stats()[0] == 500
    assert tracker._sampling_thread is None


def test_memory_reports_incomplete_tree_and_includes_known_workers(monkeypatch):
    tracker = MemoryTracker()
    tracker.process = Mock()
    tracker.process.memory_info.return_value.rss = 10 * 1024**2
    tracker.process.children.side_effect = psutil.AccessDenied()
    monkeypatch.setattr("zircolite.utils.multiprocessing.active_children", lambda: [SimpleNamespace(pid=123)])
    worker = Mock()
    worker.memory_info.return_value.rss = 100 * 1024**2
    monkeypatch.setattr("zircolite.utils.psutil.Process", lambda pid: worker)
    assert tracker.get_memory_usage() == 110
    assert not tracker.complete_scope


def test_memory_skips_the_process_table_without_worker_processes(monkeypatch):
    # psutil walks every PID on the system to find children: about 8 ms per
    # sample on macOS, for nothing when no worker process exists.
    tracker = MemoryTracker()
    tracker.process = Mock()
    tracker.process.memory_info.return_value.rss = 10 * 1024**2
    tracker.process.children.side_effect = AssertionError("walked the process table")
    monkeypatch.setattr("zircolite.utils.multiprocessing.active_children", list)
    assert tracker.get_memory_usage() == 10
    assert tracker.complete_scope


def test_memory_walks_the_process_table_only_when_the_workers_may_have_changed(monkeypatch):
    """Ten samples a second each walked every PID; the descendants found are reused."""
    tracker = MemoryTracker()
    tracker.process = Mock()
    tracker.process.memory_info.return_value.rss = 10 * 1024**2
    worker = Mock()
    worker.memory_info.return_value.rss = 100 * 1024**2
    tracker.process.children.return_value = [worker]
    active = [SimpleNamespace(pid=1)]
    monkeypatch.setattr("zircolite.utils.multiprocessing.active_children", lambda: active)
    clock = [100.0]
    monkeypatch.setattr("zircolite.utils.time.monotonic", lambda: clock[0])

    assert tracker.get_memory_usage() == 110
    assert tracker.get_memory_usage() == 110
    assert tracker.process.children.call_count == 1

    active = [SimpleNamespace(pid=1), SimpleNamespace(pid=2)]
    assert tracker.get_memory_usage() == 110
    assert tracker.process.children.call_count == 2

    clock[0] += 2.5
    assert tracker.get_memory_usage() == 110
    assert tracker.process.children.call_count == 3

    worker.memory_info.side_effect = psutil.NoSuchProcess(1)
    assert tracker.get_memory_usage() == 10
    worker.memory_info.side_effect = None
    assert tracker.get_memory_usage() == 110
    assert tracker.process.children.call_count == 4
    assert tracker.complete_scope


def test_nested_sampling_leaves_the_outer_sampler_running():
    tracker = MemoryTracker()
    tracker.start()
    try:
        with tracker.sampling():
            pass
        assert tracker._sampling_thread is not None
    finally:
        tracker.stop()
    with tracker.sampling():
        assert tracker._sampling_thread is not None
    assert tracker._sampling_thread is None


@pytest.mark.parametrize("report", [True, False])
def test_continuous_sampling_runs_only_for_a_report(corpus, tmp_path, monkeypatch, report):
    from zircolite import cli

    seen = []

    def processing(*args, **kwargs):
        seen.append(any(thread.name == "zircolite-rss" for thread in threading.enumerate()))
        raise RuntimeError("stop here")

    argv = ["zircolite.py", "-e", str(corpus[0]), "-r", str(corpus[1]), "--nolog", "--quiet"]
    if report:
        argv += ["--performance-json", str(tmp_path / "metrics.json")]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(cli, "_run_processing", processing)
    try:
        with pytest.raises(RuntimeError, match="stop here"):
            cli.main()
    finally:
        cli.set_quiet_mode(False)
    assert seen == [report]


@pytest.mark.parametrize("requested,average,count,ram,cpus,auto,maximum,expected", [
    ("auto", 50, 2, 4096, 2, True, None, "process"),
    # Total input decides, not the average: process start-up only pays off
    # once the job holds about 32 MiB.
    ("auto", 16, 2, 4096, 2, True, None, "process"),
    ("auto", 15, 2, 4096, 2, True, None, "thread"),
    ("auto", 1, 40, 4096, 8, True, None, "process"),
    ("auto", 100, 1, 4096, 8, True, None, "thread"),
    ("auto", 100, 4, 512, 8, True, None, "thread"),
    # Two interpreters at 128 MB plus 3.5x of a 100 MiB file each overrun 85% of 1 GiB.
    ("auto", 100, 4, 1024, 8, True, None, "thread"),
    ("auto", 100, 4, 4096, 1, True, None, "thread"),
    ("auto", 100, 4, 4096, 8, False, None, "thread"),
    ("auto", 100, 4, 4096, 8, True, 1, "thread"),
    ("thread", 100, 4, 4096, 8, True, None, "thread"),
    ("process", 1, 2, 512, 1, False, None, "process"),
])
def test_executor_selection(requested, average, count, ram, cpus, auto, maximum, expected):
    selected, reason = select_executor(requested, [average * 1024**2] * count, ram, cpus,
                                       auto_mode=auto, max_workers=maximum)
    assert selected == expected
    assert reason


@pytest.fixture
def corpus(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for name in ("first", "second"):
        rows = [{"CommandLine": "needle00" if i % 100 == 0 else None} for i in range(1100)]
        (inputs / f"{name}.jsonl").write_text("\n".join(json.dumps(row) for row in rows))
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"title": f"Rule {i}", "id": str(i), "level": "high",
                                 "rule": [f"SELECT * FROM logs WHERE CommandLine LIKE '%needle{i:02d}%'"]}
                                for i in range(32)]))
    return inputs, rules


def run_cli(corpus, tmp_path, *flags):
    inputs, rules = corpus
    return subprocess.run([sys.executable, str(ROOT / "zircolite.py"), "-e", str(inputs),
                           "-r", str(rules), *([] if "-D" in flags else ["--json-input"]), "--quiet", "--flatten-backend", "python",
                           "-o", str(tmp_path / "matches.json"), "--logfile", str(tmp_path / "run.log"),
                           *flags], cwd=ROOT, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("mode", ["sequential", "thread", "process"])
def test_cli_reports_actual_activation_and_per_file_metrics(corpus, tmp_path, mode):
    report = tmp_path / "metrics.json"
    flags = ["--no-parallel"] if mode == "sequential" else ["--executor", mode, "--parallel-workers", "2"]
    result = run_cli(corpus, tmp_path, "--performance-json", str(report), *flags)
    assert result.returncode == 0, result.stderr + result.stdout
    data = json.loads(report.read_text())
    assert data["schema_version"] == 1 and data["status"] == "complete"
    assert data["settings"]["executor_selected"] == mode
    assert data["events"] == 2200
    assert len(data["files"]) == 2
    for record in data["files"]:
        assert record["flattening"]["selected"] == "python"
        assert record["events"] == 1100
        assert record["prefilter"][0]["applied_queries"] == 32
        assert record["prefilter"][0]["postings"] == 11
        assert record["seconds"]["ingestion"] > 0
    assert sum(r["count"] for r in json.loads((tmp_path / "matches.json").read_text())) == 22
    assert "Literal filter" in result.stdout and "Stage times" in result.stdout
    assert data["memory"]["sampled_peak_rss_mib"] > 0


def test_explicit_report_is_written_with_nolog_and_cli_overrides_yaml(corpus, tmp_path):
    report = tmp_path / "metrics.json"
    unused = tmp_path / "unused.json"
    config = tmp_path / "run.yaml"
    config.write_text(f"output:\n  performance_json: {unused}\nparallel:\n  executor: thread\n")
    result = run_cli(corpus, tmp_path, "--nolog", "--yaml-config", str(config), "--performance-json", str(report))
    assert result.returncode == 0, result.stderr + result.stdout
    assert report.exists() and not unused.exists()
    assert not (tmp_path / "matches.json").exists()


def test_report_cannot_overwrite_detection_output(corpus, tmp_path):
    output = tmp_path / "matches.json"
    output.write_text("preserve this")
    result = run_cli(corpus, tmp_path, "--performance-json", str(output))
    assert result.returncode == 2, result.stderr + result.stdout
    assert output.read_text() == "preserve this"


@pytest.mark.parametrize("target", ["input_file", "ruleset", "logfile", "template_output",
                                    "inside_input_dir", "missing_dir", "directory"])
def test_report_path_conflict_exits_2(corpus, tmp_path, target):
    inputs, rules = corpus
    template_output = tmp_path / "splunk.json"
    report = {
        "input_file": inputs / "first.jsonl",
        "ruleset": rules,
        "logfile": tmp_path / "run.log",
        "template_output": template_output,
        "inside_input_dir": inputs / "metrics.json",
        "missing_dir": tmp_path / "nowhere" / "metrics.json",
        "directory": tmp_path,
    }[target]
    result = run_cli(corpus, tmp_path, "--performance-json", str(report),
                     "--template", str(ROOT / "templates" / "exportForSplunk.tmpl"),
                     "--templateOutput", str(template_output))
    assert result.returncode == 2, result.stderr + result.stdout
    assert "Invalid Output Path" in result.stdout + result.stderr


def test_empty_report_path_is_refused_without_a_traceback(corpus, tmp_path):
    result = run_cli(corpus, tmp_path, "--performance-json", "")
    output = result.stdout + result.stderr
    assert result.returncode == 2, output
    assert "Invalid Output Path" in output and "Traceback" not in output


def test_report_naming_an_events_file_is_refused(tmp_path):
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"CommandLine": "needle00"}) + "\n")
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
    before = events.read_bytes()
    result = subprocess.run([sys.executable, str(ROOT / "zircolite.py"), "-e", str(events), "-r", str(rules),
                             "--json-input", "--quiet", "-o", str(tmp_path / "matches.json"),
                             "--logfile", str(tmp_path / "run.log"), "--performance-json", str(events)],
                            cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 2, result.stderr + result.stdout
    assert events.read_bytes() == before


def test_report_naming_a_template_leaves_it_untouched(corpus, tmp_path):
    template = tmp_path / "export.tmpl"
    template.write_bytes((ROOT / "templates" / "exportForSplunk.tmpl").read_bytes())
    before = template.read_bytes()
    result = run_cli(corpus, tmp_path, "--performance-json", str(template),
                     "--template", str(template), "--templateOutput", str(tmp_path / "splunk.json"))
    assert result.returncode == 2, result.stderr + result.stdout
    assert template.read_bytes() == before


def test_report_naming_the_ruleset_leaves_it_untouched(corpus, tmp_path):
    _, rules = corpus
    before = rules.read_bytes()
    result = run_cli(corpus, tmp_path, "--performance-json", str(rules))
    assert result.returncode == 2, result.stderr + result.stdout
    assert rules.read_bytes() == before


def test_partial_ingestion_is_recorded(corpus, tmp_path):
    inputs, _ = corpus
    with (inputs / "first.jsonl").open("a") as source:
        source.write('\n{"broken":\n')
    report = tmp_path / "metrics.json"
    result = run_cli(corpus, tmp_path, "--no-parallel", "--performance-json", str(report))
    assert result.returncode == 0, result.stderr + result.stdout
    data = json.loads(report.read_text())
    assert data["status"] == "partial"
    by_source = {Path(record["sources"][0]).name: record for record in data["files"]}
    assert by_source["first.jsonl"]["status"] == "partial"
    assert by_source["second.jsonl"]["status"] == "complete"


def test_database_input_reports_flattening_unused(corpus, tmp_path):
    db = tmp_path / "events.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, CommandLine TEXT)")
        conn.execute("INSERT INTO logs(CommandLine) VALUES ('needle00')")
        conn.commit()
    report = tmp_path / "metrics.json"
    result = run_cli((db, corpus[1]), tmp_path, "-D", "--performance-json", str(report))
    assert result.returncode == 0, result.stderr + result.stdout
    data = json.loads(report.read_text())
    assert data["events"] == 1
    assert data["files"][0]["flattening"]["selected"] == "unused"


def test_small_databases_do_not_prepare_literal_plans(monkeypatch):
    from zircolite.prefilter import clear_prepared_rules, prepare_rules

    clear_prepared_rules()
    queries = tuple(f"SELECT * FROM logs WHERE text LIKE '%literal{i}%'" for i in range(32))
    prepared = prepare_rules(queries)
    monkeypatch.setattr("zircolite.prefilter._parse_literal_plan", Mock(side_effect=AssertionError("unnecessary planning")))
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT)")
        conn.execute("INSERT INTO logs(text) VALUES ('literal0')")
        with closing(LiteralPrefilter(conn, [{"rule": queries}], automatic=True, prepared=prepared)) as prefilter:
            assert prefilter.reason == "too few events for automatic filtering"


def test_preparation_preserves_skipping_malformed_rule_values():
    from zircolite import ProcessingConfig, ZircoliteCore

    query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
    rules = [{"rule": None}, {"rule": query}, {"title": "valid", "rule": [query]}]
    core = ZircoliteCore(str(ROOT / "config/config.yaml"), ProcessingConfig(no_output=True))
    try:
        core.create_db("text TEXT")
        core.insert_data_to_db({"text": "needle"})
        core.load_ruleset_from_var(rules, None)
        assert core.execute_rule(rules[0]) == {}
        assert core.execute_rule(rules[1]) == {}
        assert core.execute_rule(rules[2])["count"] == 1
        with closing(LiteralPrefilter(core.db_connection, rules)) as prefilter:
            assert prefilter.reason is None
            assert len(prefilter.plans) == 1
    finally:
        core.close()


def test_pattern_budget_drops_only_the_oversized_column():
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, large TEXT, small TEXT)")
        conn.executemany("INSERT INTO logs(large,small) VALUES (?,?)", [("abcdefghijk", "yes")] + [(None, None)] * 10)
        queries = ["SELECT * FROM logs WHERE large LIKE '%abcdefghijk%' AND small LIKE '%yes%'",
                   "SELECT * FROM logs WHERE large LIKE '%abcdefghijk%' OR small LIKE '%yes%'"]
        with closing(LiteralPrefilter(conn, [{"rule": queries}], max_pattern_chars=5)) as prefilter:
            assert prefilter.skipped_columns == {"large": "literal pattern budget exceeded"}
            assert len(prefilter.plans) == 1
            for query in queries:
                assert list(conn.execute(prefilter.rewrite(query))) == list(conn.execute(query))


# MemoryError() and KeyError() have an empty message, so a failure recorded by
# its text alone would read as a clean run.
@pytest.mark.parametrize("error", [RuntimeError("injected failure"), MemoryError()])
def test_failed_run_still_writes_report_and_stops_sampler(corpus, tmp_path, monkeypatch, error):
    from zircolite import cli

    report = tmp_path / "metrics.json"
    monkeypatch.setattr(sys, "argv", ["zircolite.py", "-e", str(corpus[0]), "-r", str(corpus[1]),
                                    "--nolog", "--quiet", "--performance-json", str(report)])
    monkeypatch.setattr(cli, "_run_processing", Mock(side_effect=error))
    try:
        with pytest.raises(type(error)):
            cli.main()
    finally:
        cli.set_quiet_mode(False)
    assert json.loads(report.read_text())["status"] == "failed"
    assert not any(thread.name == "zircolite-rss" for thread in threading.enumerate())


def test_interrupt_writes_report_and_stops_sampler(corpus, tmp_path, monkeypatch):
    from zircolite import cli
    from zircolite.shutdown import reset_shutdown_state

    report = tmp_path / "interrupted.json"
    monkeypatch.setattr(sys, "argv", ["zircolite.py", "-e", str(corpus[0]), "-r", str(corpus[1]),
                                    "--nolog", "--quiet", "--performance-json", str(report)])
    monkeypatch.setattr(cli, "_run_processing", Mock(side_effect=KeyboardInterrupt()))
    try:
        with pytest.raises(SystemExit) as interrupted:
            cli.main()
        assert interrupted.value.code == 130
    finally:
        reset_shutdown_state()
        cli.set_quiet_mode(False)
    assert json.loads(report.read_text())["status"] == "interrupted"
    assert not any(thread.name == "zircolite-rss" for thread in threading.enumerate())


@pytest.mark.parametrize("layout", [
    "sparse", "no_index", "edited", "callback_edit", "external_edit", "edit_during_scan", "imported", "ambiguous",
    "case_variants", "no_source_keys", "lowercase_source_keys",
])
def test_evtx_sparse_prefilter_projection(tmp_path, field_mappings_file, monkeypatch, layout):
    from zircolite.config import ProcessingConfig
    from zircolite.core import ZircoliteCore
    from zircolite.streaming import StreamingEventProcessor

    source = tmp_path / "capture.evtx"
    source.write_bytes(b"fixture")
    rows = [
        {"Channel": "Sysmon", "EventID": 1, "Image": "needle"},
        {"Channel": "Security", "EventID": "2", "Account": "needle"},
        {"Channel": None, "EventID": None, "Other": "needle"},
        {"Channel": "SYSMON", "EventID": "1", "Late": "needle"},
    ]
    if layout == "ambiguous":
        rows[1]["EventID"] = "02"
    if layout == "case_variants":
        # Windows events carry System ProcessID beside EventData ProcessId; the batch merges spellings.
        rows[0]["ProcessID"] = 4
        rows[1]["ProcessId"] = 1234
        rows[1]["image"] = "needle"
    if layout == "no_source_keys":
        rows[2] = {"Other": "needle"}
    if layout == "lowercase_source_keys":
        rows[2] = {"channel": None, "eventid": None, "Other": "needle"}
        rows[3] = {"channel": "SYSMON", "eventid": "1", "Late": "needle"}
    monkeypatch.setattr(StreamingEventProcessor, "stream_evtx_events", lambda self, path: iter(rows))
    proc = ProcessingConfig(rule_prefilter="literal", batch_size=2, disable_progress=True,
                            working_db="disk" if layout in {"external_edit", "edit_during_scan"} else "memory",
                            remove_index=["idx_channel_eventid"] if layout == "no_index" else [])
    with closing(ZircoliteCore(field_mappings_file, proc)) as core:
        update = "UPDATE logs SET Account='needle' WHERE row_id=1"
        db = core.db_connection.execute("PRAGMA database_list").fetchone()[2]

        def edit_on_source_end(_source, _last_row):
            core.db_connection.execute(update)

        def external_edit():
            with closing(sqlite3.connect(db, isolation_level=None)) as editor:
                editor.execute(update)

        on_end = edit_on_source_end if layout == "callback_edit" else None
        assert core.run_streaming([source], source_end=on_end) == 4
        if layout == "edited":
            core.db_connection.execute(update)
        if layout == "external_edit":
            external_edit()
        if layout == "imported":
            saved = tmp_path / "events.db"
            core.save_db_to_disk(str(saved))
            core.load_db_in_memory(str(saved))
        rules = [{"title": col, "rule": [f"SELECT * FROM logs WHERE {col} LIKE '%needle%'"]}
                 for col in ("Image", "Account", "Other", "Late")]
        core.load_ruleset_from_var(rules)
        sql = []

        def trace(query):
            sql.append(query)
            if layout == "edit_during_scan" and query.startswith("SELECT row_id, ") and " WHERE " in query:
                external_edit()
                core.db_connection.set_trace_callback(sql.append)

        core.db_connection.set_trace_callback(trace)
        out = tmp_path / "results.json"
        core.execute_ruleset(str(out), last_ruleset=True, show_table=False)
        matches = {r["title"]: [e["row_id"] for e in r["matches"]] for r in json.loads(out.read_bytes())}
        edited = layout in {"edited", "callback_edit", "external_edit", "edit_during_scan"}
        assert matches == {"Image": [1, 2] if layout == "case_variants" else [1],
                           "Account": [1, 2] if edited else [2], "Other": [3], "Late": [4]}
        scans = [q for q in sql if q.startswith('SELECT row_id, ') and re.search(" FROM logs(?: |$)", q)]
        assert scans, sql
        if layout in {"sparse", "edit_during_scan", "case_variants", "no_source_keys", "lowercase_source_keys"}:
            assert len(scans) == 3
            assert all(len(q.split(" FROM logs")[0].split(",")) <= 3 for q in scans)
        else:
            assert len(scans) == 1 and " WHERE " not in scans[0]


def test_sparse_prefilter_counts_groups_with_no_indexed_fields():
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Channel TEXT COLLATE NOCASE,"
                     " EventID INTEGER, msg TEXT)")
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        conn.executemany("INSERT INTO logs VALUES(?,?,?,?)", [
            (1, "A", 1, "needle"), (2, "B", 2, None), (3, "B", 2, None)])
        query = "SELECT * FROM logs WHERE msg LIKE '%needle%'"
        progress = []
        sql = []
        conn.set_trace_callback(sql.append)
        with closing(LiteralPrefilter(conn, [{"rule": [query]}],
                                      sources_by_shape={frozenset({"msg"}): {("A", 1)}, frozenset(): {("B", 2)}},
                                      census={("a", 1): 1, ("b", 2): 2},
                                      progress=lambda done, total: progress.append((done, total)))) as prefilter:
            assert conn.execute(prefilter.rewrite(query)).fetchall() == [(1, "A", 1, "needle")]
            assert progress == [(1, 3), (3, 3)]
            assert len([q for q in sql if q.startswith('SELECT row_id, ')]) == 1


@pytest.mark.parametrize("layout", ["fresh", "edited", "disk", "csv", "selective", "schema_change"])
def test_evtx_results_skip_only_proven_null_columns(tmp_path, field_mappings_file, monkeypatch, layout):
    from zircolite.config import ProcessingConfig
    from zircolite.core import ZircoliteCore
    from zircolite.streaming import StreamingEventProcessor

    source = tmp_path / "wide.evtx"
    source.write_bytes(b"fixture")
    rows = [{"Channel": "Alpha", "EventID": 1, "Image": "needle", 'quoted"key': "keep"} for _ in range(40)]
    rows[-1]["Late"] = 42
    if layout == "selective":
        rows.extend({"Channel": "Alpha", "EventID": 1, "Image": "quiet"} for _ in range(60))
    rows.extend({"Channel": "Beta", "EventID": 2, **{f"Extra{i}": "noise" for i in range(30)}} for _ in range(120))
    monkeypatch.setattr(StreamingEventProcessor, "stream_evtx_events", lambda self, path: iter(rows))
    proc = ProcessingConfig(rule_prefilter="literal", no_output=True, disable_progress=True, csv_mode=layout == "csv",
                            working_db="disk" if layout == "disk" else "memory")
    with closing(ZircoliteCore(field_mappings_file, proc)) as core:
        assert core.run_streaming([source]) == len(rows)
        conn = core.db_connection
        if layout == "edited":
            conn.execute("UPDATE logs SET Extra0='new' WHERE row_id=1")
        query = "SELECT * FROM logs WHERE Channel='Alpha' AND Image LIKE '%needle%'"
        core.load_ruleset_from_var([{"title": "first", "rule": [query]}])
        expected = core.execute_select_query(query)
        trace = []
        conn.set_trace_callback(trace.append)

        def on_progress(done, total):
            if done == 0:
                # DDL can add a non-NULL value without incrementing total_changes.
                conn.execute("ALTER TABLE logs ADD COLUMN NewField TEXT DEFAULT 'new'")
                expected[:] = [dict(sorted({**row, "NewField": "new"}.items())) for row in expected]

        core.execute_ruleset("", keep_results=True, show_table=False,
                             progress_callback=on_progress if layout == "schema_change" else None)
        result = core.full_results[0]
        assert result["sigma"] == [query]
        assert result["matches"] == expected
        assert list(result["matches"][-1]) == list(expected[-1])
        assert result["matches"][-1]["Late"] == "42"
        assert result["matches"][0]['quoted"key'] == "keep"
        selects = [q for q in trace if q.startswith("SELECT ") and "Image LIKE" in q]
        assert selects
        if layout == "edited":
            assert result["matches"][0]["Extra0"] == "new"
        if layout in {"fresh", "selective", "disk"}:
            assert all("*" not in q and "Extra0" not in q for q in selects)
            assert ("json_each" in selects[-1]) == (layout == "selective")
        else:
            assert all("*" in q for q in selects)


def test_write_performance_report_handles_paths_non_str_keys_and_unicode(tmp_path):
    from zircolite.performance import write_performance_report

    report_path = tmp_path / "perf.json"
    write_performance_report(report_path, {"path": tmp_path / "a.evtx", "note": "café", 1: "one"})
    raw = report_path.read_text(encoding="utf-8")
    assert raw.endswith("\n")
    assert "café" in raw
    assert json.loads(raw) == {"path": str(tmp_path / "a.evtx"), "note": "café", "1": "one"}
    assert [p.name for p in tmp_path.iterdir()] == ["perf.json"]
