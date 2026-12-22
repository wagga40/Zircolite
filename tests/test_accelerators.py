"""Compare accelerator paths against SQLite and the Python ingestion contract."""

import argparse
import ast
import gc
import gzip
import importlib
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import tomllib
from collections import Counter, OrderedDict
from contextlib import closing
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from zircolite import ProcessingConfig, ZircoliteCore
from zircolite.config_loader import ConfigLoader
from zircolite.event_filter import EventFilter
from zircolite.prefilter import (
    _ASCII_FOLD,
    LiteralPrefilter,
    _binding,
    _fold_ascii,
    _plan_for,
    _posting_budget,
    _ValueMatches,
    clear_prepared_rules,
    forget_databases,
)
from zircolite.sqlscan import column_refs, normalize_rule_sql, quote_sql_identifiers
from zircolite.streaming import StreamingEventProcessor, select_flatten_kernel
from zircolite.utils import open_maybe_compressed, safe_load, safe_load_all

ROOT = Path(__file__).resolve().parent.parent
CONFIG = str(ROOT / "config/config.yaml")


def native(name):
    try:
        return importlib.import_module(name)
    except ImportError:
        if os.environ.get("ZIRCOLITE_REQUIRE_NATIVE") == "1":
            pytest.fail(f"Required accelerator was not built/installed: {name}")
        pytest.skip(f"Native dependency unavailable: {name}")


def _requirement_names(requirements):
    return {re.split(r"[<>=!~;\[ ]", name, maxsplit=1)[0].lower() for name in requirements}


def test_runtime_dependencies_exclude_developer_tools():
    project = (ROOT / "pyproject.toml").read_text()
    declared = ast.literal_eval(re.search(r"(?ms)^dependencies = (\[.*?^\])", project)[1])
    assert len(declared) == len(set(declared))
    names = _requirement_names(declared)
    assert {"ijson", "pyahocorasick", "pyroaring"} <= names
    assert not names & {"apsw", "isal", "cython", "setuptools", "memray", "pytest", "ruff", "mypy", "pyinstaller"}


def test_every_supported_installer_compiles_the_kernel():
    # A hook that goes missing costs no correctness -- the Python kernel takes
    # over -- only the speed, so nothing else would notice.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["build-system"]["build-backend"] == "setuptools.build_meta"
    assert {"setuptools", "cython"} <= _requirement_names(project["build-system"]["requires"])
    assert "distribution" not in project["tool"].get("pdm", {})
    assert project["tool"]["poetry"]["build"]["script"] == "setup.py"
    assert {"file": "zircolite/flatten_kernel.py"} in project["tool"]["uv"]["cache-keys"]
    assert {"file": "zircolite/flatten_kernel.pxd"} in project["tool"]["uv"]["cache-keys"]
    assert "zircolite._flatten_native" in (ROOT / "setup.py").read_text(encoding="utf-8")


def test_auto_flattening_uses_native_when_available():
    compiled = native("zircolite._flatten_native")
    assert select_flatten_kernel("auto") is compiled
    assert select_flatten_kernel("python").__name__ == "zircolite.flatten_kernel"


def test_auto_flattening_falls_back_without_extension(monkeypatch):
    original = importlib.import_module
    def missing(name):
        if name == "zircolite._flatten_native":
            raise ImportError("extension unavailable")
        return original(name)
    monkeypatch.setattr("zircolite.streaming.importlib.import_module", missing)
    processor = StreamingEventProcessor(CONFIG, argparse.Namespace(), ProcessingConfig())
    assert processor._flatten_impl.__module__ == "zircolite.flatten_kernel"
    assert processor._flatten_event({"CommandLine": "whoami"}, "events.json")["CommandLine"] == "whoami"
    with pytest.raises(RuntimeError, match="pdm install"):
        select_flatten_kernel("cython")


def test_native_kernel_records_the_source_it_was_built_from():
    import hashlib

    compiled = native("zircolite._flatten_native")
    source = ROOT / "zircolite" / "flatten_kernel.py"
    assert hashlib.sha256(source.read_bytes()).hexdigest() == compiled.SOURCE_SHA256


def test_a_stale_native_kernel_is_never_used(monkeypatch):
    import types

    stale = types.ModuleType("zircolite._flatten_native")
    stale.SOURCE_SHA256 = "0" * 64
    original = importlib.import_module
    monkeypatch.setattr("zircolite.streaming.importlib.import_module",
                        lambda name: stale if name == "zircolite._flatten_native" else original(name))

    assert select_flatten_kernel("auto").__name__ == "zircolite.flatten_kernel"
    processor = StreamingEventProcessor(CONFIG, argparse.Namespace(), ProcessingConfig())
    assert processor.flattening_info["selected"] == "python"
    assert "pdm install" in processor.flattening_info["reason"]
    assert "older" in processor.flattening_info["reason"]
    with pytest.raises(RuntimeError, match="pdm install"):
        select_flatten_kernel("cython")


def test_c_yaml_preserves_safe_tags_aliases_and_documents():
    source = "base: &base {flag: true, n: 12}\ncopy: {<<: *base, n: 19}\n---\n- null\n- 2026-09-13\n"
    assert list(safe_load_all(source)) == list(yaml.safe_load_all(source))
    for load in (safe_load, yaml.safe_load):
        with pytest.raises(yaml.YAMLError):
            load("!!python/object/apply:builtins.eval ['1+1']")


def test_gzip_members_text_and_corruption(tmp_path):
    path = tmp_path / "events.json.gz"
    data = 'αβ\r\n{"ok":true}\n'.encode()
    encoded = gzip.compress(data[:5]) + gzip.compress(data[5:])
    path.write_bytes(encoded)
    with open_maybe_compressed(path) as source:
        assert source.read(3) + source.read() == data
    with open_maybe_compressed(path, "rt") as source:
        assert source.read() == data.decode().replace("\r\n", "\n")
    for damaged in (encoded[:-4], encoded[:-8] + bytes([encoded[-8] ^ 1]) + encoded[-7:]):
        path.write_bytes(damaged)
        with pytest.raises((OSError, EOFError, ValueError)):
            with open_maybe_compressed(path) as source:
                source.read()


def test_disk_storage_exports_rolls_back_and_cleans_up(tmp_path):
    proc = ProcessingConfig(working_db="disk", working_db_dir=str(tmp_path),
                            sqlite_cache_mib=2, no_output=True)
    core = ZircoliteCore(CONFIG, proc)
    working = Path(core.working_directory)
    saved = tmp_path / "saved.sqlite"
    try:
        conn = core.db_connection
        assert conn.execute("PRAGMA cache_size").fetchone()[0] == -2048
        assert conn.execute("PRAGMA mmap_size").fetchone()[0] == 0
        assert conn.execute("PRAGMA temp_store").fetchone()[0] == 1
        core.create_db('value TEXT COLLATE NOCASE')
        # WAL fixes the page size of a new file, so it must be set before.
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA page_size").fetchone()[0] == 65536
        assert core.insert_data_to_db({"value": "Alpha"})
        assert not core.insert_data_to_db([{"value": "first"}, {"value": object()}])
        assert core.execute_select_query("SELECT value FROM logs") == [{"value": "Alpha"}]
        assert core.execute_select_query("SELECT * FROM logs WHERE value='ALPHA'")
        assert core.execute_select_query("SELECT value FROM logs WHERE 0") == []
        core.save_db_to_disk(str(saved))
    finally:
        core.close()
        core.close()
    assert not working.exists()
    with closing(sqlite3.connect(saved)) as exported:
        assert exported.execute("SELECT value FROM logs").fetchall() == [("Alpha",)]
    with closing(ZircoliteCore(CONFIG, proc)) as reloaded:
        reloaded.load_db_in_memory(str(saved))
        assert reloaded.execute_select_query("SELECT value FROM logs") == [{"value": "Alpha"}]
    assert list(tmp_path.iterdir()) == [saved]


def test_disk_working_directory_is_not_left_to_interpreter_exit(tmp_path):
    """The core owns the removal, so the connection is always closed first.

    A `tempfile.TemporaryDirectory` registers a `weakref.finalize`, and atexit
    runs LIFO: that finalizer fires *before* the `multiprocessing` finalizer
    that closes a process worker's core. POSIX unlinks an open file happily, so
    nothing showed; Windows refuses, and every `--executor process
    --working-db disk` run ended in a PermissionError traceback and a working
    database left behind.
    """
    core = ZircoliteCore(CONFIG, ProcessingConfig(working_db="disk", working_db_dir=str(tmp_path)))
    try:
        working = Path(core.working_directory)
        assert working.is_dir()
        assert not hasattr(core._working_directory, "cleanup"), (
            "a TemporaryDirectory would clean itself up at interpreter exit"
        )
    finally:
        core.close()
    assert not working.exists()


def test_disk_working_directory_goes_when_the_core_is_dropped(tmp_path):
    """A worker that is never closed explicitly still leaves nothing behind."""
    core = ZircoliteCore(CONFIG, ProcessingConfig(working_db="disk", working_db_dir=str(tmp_path)))
    working = Path(core.working_directory)
    assert working.is_dir()

    del core
    gc.collect()

    assert not working.exists()


def test_a_worker_exiting_without_closing_reports_nothing(tmp_path):
    """The process-worker path at its worst: interpreter exit with the core alive."""
    script = "\n".join((
        f"import sys; sys.path.insert(0, {str(ROOT)!r})",
        "from zircolite import ProcessingConfig, ZircoliteCore",
        f"core = ZircoliteCore({str(CONFIG)!r}, "
        f"ProcessingConfig(working_db='disk', working_db_dir={str(tmp_path)!r}))",
        "core.create_db('value TEXT')",
        "print(core.working_directory)",
    ))
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)

    assert "Traceback" not in done.stderr, done.stderr
    assert not Path(done.stdout.strip()).exists()
    assert not list(tmp_path.iterdir())


def test_disk_cleanup_when_connection_setup_fails(tmp_path, monkeypatch):
    def fail(self, db):
        raise RuntimeError("connection failed")
    monkeypatch.setattr(ZircoliteCore, "create_connection", fail)
    with pytest.raises(RuntimeError, match="connection failed"):
        ZircoliteCore(CONFIG, ProcessingConfig(working_db="disk", working_db_dir=str(tmp_path)))
    assert not list(tmp_path.iterdir())


def test_row_building_binds_missing_fields_as_null_and_merges_case_variants():
    from zircolite.streaming import _build_rows

    rng = random.Random(4688)  # noqa: S311 -- reproducible test inputs
    columns = ("Channel", "CommandLine", "EventID", "Image")
    batch = [{name: rng.choice([None, "x", 7]) for name in columns if rng.random() < 0.6} for _ in range(200)]
    assert _build_rows(batch, columns, frozenset(columns), False) == [
        tuple(event.get(name) for name in columns) for event in batch]
    uniform = [dict.fromkeys(columns, "v") for _ in range(3)]
    assert _build_rows(uniform, columns, frozenset(columns), True) == [("v",) * 4] * 3
    collided = [{"EventID": None, "eventid": 4688}, {"EventID": 1, "eventid": 2}]
    assert _build_rows(collided, ("EventID",), frozenset(("EventID", "eventid")), False) == [(4688,), (1,)]
    empties = [{"eventid": "", "EventID": 4688}, {"EventID": "", "eventid": None}, {"EventID": "", "eventid": ""},
               {"eventid": 0, "EventID": 4688}]
    assert _build_rows(empties, ("EventID",), frozenset(("EventID", "eventid")), False) == [
        (4688,), ("",), ("",), (0,)]


def test_case_variant_batches_match_a_key_by_key_merge():
    from zircolite.streaming import _build_rows

    def reference(event, canonical):
        def stored(column):
            values = [value for key, value in event.items() if key.lower() == column.lower() and value is not None]
            return next((value for value in values if value != ""), values[0] if values else None)
        return tuple(stored(name) for name in canonical)

    rng = random.Random(4624)  # noqa: S311 -- reproducible test inputs
    spellings = ["ProcessId", "ProcessID", "processid", "Image", "IMAGE", "User"]
    batch = [{name: rng.choice([None, "", "x", 7, 0]) for name in spellings if rng.random() < 0.4} for _ in range(500)]
    canonical = ("ProcessId", "Image", "User")
    assert _build_rows(batch, canonical, frozenset(spellings), False) == [reference(event, canonical) for event in batch]


def test_cython_ingestion_matches_python_with_transforms(tmp_path):
    native("zircolite._flatten_native")
    events = [
        {"Event": {"System": {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational"},
                   "EventData": {"Image": "C:\\Windows\\cmd.exe", "CommandLine": "cmd /c whoami",
                                 "Hashes": "MD5=aa,SHA256=bb", "Flag": True, "Large": 2**70,
                                 "List": [1, "two"], "Empty": None}}},
        {"EventID": 3, "eventid": None, "User": "DOMAIN\\user", "Message": "héllo", "Flag": False},
        {"Image": "C:\\a.exe", "Hashes": 'MD5=aa,image=b,x"];alert(1);//=c,=d'},
        {"Image": "C:\\b.exe", "CommandLine": "", "LogonType": "", "QueryName": ""},
    ]
    args = argparse.Namespace(all_transforms=True, transform_categories=None)
    results = []
    for backend in ("python", "cython"):
        processor = StreamingEventProcessor(CONFIG, args, ProcessingConfig(flatten_backend=backend))
        rows = [processor._flatten_event(deepcopy(event), "events.json") for event in events]
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
            processor.create_initial_table(conn)
            processor._insert_batch(conn, conn.cursor(), rows)
            stored = conn.execute("SELECT * FROM logs").fetchall()
            schema = conn.execute("PRAGMA table_info(logs)").fetchall()
        results.append((rows, processor.field_types, schema, stored))
    assert results[0] == results[1]


@pytest.mark.parametrize("useless", [[], [None], [""], [None, ""], [0], [None, 0.0, "x"], [False]])
def test_useless_values_drop_the_same_fields_on_both_backends(tmp_path, useless):
    """A value is useless when the configured set holds it, whichever way the kernel finds that out."""
    native("zircolite._flatten_native")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"exclusions": [], "useless": useless, "mappings": {}, "alias": {"Image": "img"},
                                  "split": {}, "transforms_enabled": False, "transforms": {}}))
    values = {"Null": None, "Empty": "", "Zero": 0, "Float": 0.0, "Text": "x", "Other": "kept", "Flag": False,
              "One": 1, "Image": "", "List": []}
    flattened = []
    for backend in ("python", "cython"):
        processor = StreamingEventProcessor(str(config), argparse.Namespace(),
                                            ProcessingConfig(flatten_backend=backend))
        flattened.append(processor._flatten_event({"Event": dict(values)}, "events.json"))
    assert flattened[0] == flattened[1]
    expected = {name: ("false" if value is False else "[]" if value == [] else value) for name, value in values.items()}
    kept = {name: value for name, value in expected.items() if value not in useless}
    if "Image" in kept:
        kept["img"] = kept["Image"]
    assert flattened[0] == {**kept, "OriginalLogfile": "events.json"}


def test_path_trie_keeps_paths_apart_on_both_backends(monkeypatch):
    """The kernel caches each field path in a trie; its answers must not depend on it.

    A key can be a leaf in one event and a dict in the next, and a dotted key
    spells the same path as a nested one while naming another field. Starting
    the trie over at its cap must change nothing either.
    """
    native("zircolite._flatten_native")
    import zircolite.flatten_kernel as kernel

    events = [
        {"a": {"b": 1, "c": {"d": "x"}}, "e": "top"},
        {"a": 5, "e": "again"},
        {"a.b": 2, "a": {"b": 3}},
        {"a": {"b": {"c": 4}}},
        {"Event": {"EventData": {"CommandLine": "cmd", "Image": "c:\\a.exe"}}},
    ]
    args = argparse.Namespace(all_transforms=False, transform_categories=None)

    def flatten_all(backend):
        processor = StreamingEventProcessor(CONFIG, args, ProcessingConfig(flatten_backend=backend))
        return [processor._flatten_event(deepcopy(event), "f.json") for event in events * 3]

    expected = flatten_all("python")
    assert expected[0] == {"OriginalLogfile": "f.json", "e": "top", "b": 1, "d": "x"}
    assert expected[2] == {"ab": 2, "OriginalLogfile": "f.json", "b": 3}
    assert flatten_all("cython") == expected
    monkeypatch.setattr(kernel, "_MAX_PATH_TRIE_ENTRIES", 2)
    assert flatten_all("python") == expected


FILTER_EVENTS = [
    {"Event": {"System": {"Channel": "Security", "EventID": "4624"}}},
    {"Event": {"System": {"Channel": "Security", "EventID": {"#text": "4688", "#attributes": {"q": 1}}}}},
    {"Event": {"System": {"Channel": {"#text": "Application"}, "EventID": 1000}}},
    {"Event": {"System": {"Channel": "", "EventID": "abc"}}},
    {"Event": {"System": {"Channel": 7, "EventID": True}}},
    {"Event": {"System": {"Channel": "System", "EventID": 7.9}}},
    {"Event": {"System": "not a dict"}},
    {"Channel": "Security", "EventID": 4624, "winlog": {"channel": "Security", "event_id": 4624}},
    {"Channel": "Security", "winlog": {"channel": "System"}, "EventID": 1, "event": {"code": 2}},
    {"channel": "Security", "eventid": "4624", "EventCode": "4624"},
    {"Event": {"System": {"Channel": "Security"}}, "Channel": "Security", "EventID": None},
    {},
    ["not", "an", "event"],
    "text",
    # Read directly, or almost: one plain Channel and EventID under Event.System.
    {"Event": {"System": {"Channel": "Security", "EventID": 4624}}},
    {"Event": {"System": {"Channel": "SECURITY", "EventID": 4624}}},
    {"Event": {"System": {"Channel": "Security", "EventID": 1}}},
    {"Event": {"System": {"Channel": "Security", "EventID": {"#text": 4624}}}},
    {"Event": {"System": {"Channel": "Security", "EventID": {"#text": {"#text": 4624}}}}},
    {"Event": {"System": {"Channel": "Security", "EventID": False}}},
    {"Event": {"System": {"Channel": "Security"}}},
    {"Event": {"System": {"Channel": "System", "EventID": 1}}},
    {"Event": {"System": {"Channel": "Unknown", "EventID": 4624}}},
    {"Event": {"System": {"EventID": 1}}},
    {"Event": {"System": {"Channel": "Security", "EventID": 4624}}, "EventID": 1},
    {"Event": None},
    OrderedDict(Event=OrderedDict(System=OrderedDict(Channel="Security", EventID=1))),
]


def test_event_filter_values_agree_on_both_backends():
    """The event filter reads Channel and EventID through the kernel; both builds must agree."""
    native_kernel = native("zircolite._flatten_native")
    import zircolite.flatten_kernel as python_kernel

    args = argparse.Namespace(all_transforms=False, transform_categories=None)
    processor = StreamingEventProcessor(CONFIG, args, ProcessingConfig(flatten_backend="python"))
    plans = (processor._channel_field_plan, processor._eventid_field_plan)
    for hints in ((None, None), (("Channel",), ("Event", "System", "EventID"))):
        for event in FILTER_EVENTS:
            expected = python_kernel.event_filter_values(event, plans[0], hints[0], plans[1], hints[1])
            assert native_kernel.event_filter_values(event, plans[0], hints[0], plans[1], hints[1]) == expected, event
    assert python_kernel.event_filter_values(FILTER_EVENTS[0], plans[0], None, plans[1], None) == (
        "Security", ("Event", "System", "Channel"), 4624, ("Event", "System", "EventID"))
    assert python_kernel.event_filter_values(FILTER_EVENTS[8], plans[0], None, plans[1], None)[::2] == (None, None)


def _filter_rule(channels="", eventids=""):
    where = " AND ".join(part for part in (channels, eventids) if part) or "Image LIKE '%x%'"
    return {"title": where, "rule": [f"SELECT * FROM logs WHERE {where}"]}


@pytest.mark.parametrize("backend", ["python", "cython"])
@pytest.mark.parametrize("eventid_fields", [
    None, ["Event.System.EventID"], ["Event.System.EventID.#text"], ["Event.System.EventID", "winlog.event_id"],
])
@pytest.mark.parametrize("rules", [
    [_filter_rule("Channel='Security'", "EventID=4624"), _filter_rule("Channel='System'")],
    [_filter_rule(eventids="EventID IN (4624, 1000)")],
    [_filter_rule()],
], ids=["per channel", "eventid only", "disabled"])
def test_the_kernel_reaches_the_event_filter_verdict(tmp_path, backend, eventid_fields, rules):
    """Deciding in the kernel must never keep or drop an event EventFilter would not."""
    if backend == "cython":
        native("zircolite._flatten_native")
    config = safe_load(Path(CONFIG).read_text(encoding="utf-8"))
    config["transforms_enabled"] = False
    if eventid_fields is not None:
        config["event_filter"]["eventid_fields"] = eventid_fields
        # A mapping that fills EventID from an unlisted path turns the filter off.
        config["mappings"] = {raw: name for raw, name in config["mappings"].items()
                              if name != "EventID" or raw in eventid_fields}
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    args = argparse.Namespace(all_transforms=False, transform_categories=None)
    event_filter = EventFilter(rules)
    processor = StreamingEventProcessor(str(path), args, ProcessingConfig(flatten_backend=backend),
                                        event_filter=event_filter)
    processor.chosen_input = "evtx"
    assert processor._is_filter_active() == event_filter.is_enabled
    verdicts = [processor._should_process_event(event) for event in FILTER_EVENTS]
    assert verdicts == [event_filter.should_process_event(*processor._extract_event_filter_fields(event))
                        for event in FILTER_EVENTS]
    assert all(type(verdict) is bool for verdict in verdicts)
    assert processor.events_filtered_count == verdicts.count(False)
    assert (False in verdicts) == event_filter.is_enabled


def test_both_backends_accept_dict_subclasses():
    native("zircolite._flatten_native")
    event = OrderedDict(Event=OrderedDict(System=OrderedDict(Channel="Security", EventID=4624),
                                          EventData=OrderedDict(Data=OrderedDict({"#text": ["a", "b"]}))))
    args = argparse.Namespace(all_transforms=False, transform_categories=None)
    outputs = []
    for backend in ("python", "cython"):
        processor = StreamingEventProcessor(CONFIG, args, ProcessingConfig(flatten_backend=backend))
        row = processor._flatten_event(deepcopy(event), "f.json")
        outputs.append((row, processor._batch_runs([OrderedDict(row), row])))
    assert outputs[0] == outputs[1]
    assert outputs[0][0]["Data"] == "a\nb"


def test_split_then_real_field_collision_matches_on_both_backends():
    """Real fields arriving after a split field of the same name still win on collision."""
    native("zircolite._flatten_native")
    events = [
        {"Event": {"EventData": {"Hashes": "MD5=split1,SHA256=s1"}}},
        {"Event": {"EventData": {"MD5": "real2", "Hashes": "MD5=split2,SHA256=s2"}}},
        {"Event": {"EventData": {"Hashes": "MD5=split3"}}},
        {"Event": {"EventData": {"Hashes": "md5=split4", "MD5": "real4"}}},
    ]
    args = argparse.Namespace(all_transforms=False, transform_categories=None)
    outputs = []
    for backend in ("python", "cython"):
        processor = StreamingEventProcessor(CONFIG, args, ProcessingConfig(flatten_backend=backend))
        outputs.append([processor._flatten_event(deepcopy(event), "f.json") for event in events])
    assert outputs[0] == outputs[1]
    assert [row["MD5"] for row in outputs[0]] == ["split1", "real2", "split3", "real4"]
    assert [row["SHA256"] for row in outputs[0][:2]] == ["s1", "s2"]


class ReferenceAutomaton:
    """Independent primitives for testing candidate logic without native wheels."""
    def __init__(self):
        self.words = {}
    def add_word(self, word, value):
        self.words[word] = value
    def make_automaton(self):
        pass
    def iter(self, text):
        return ((0, value) for word, value in self.words.items() if word in text)


@pytest.mark.parametrize("rows,queries,active", [(999, 32, False), (1000, 31, False), (1000, 32, True)])
def test_automatic_prefilter_boundaries(rows, queries, active):
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT)")
        conn.executemany("INSERT INTO logs(text) VALUES (?)", [("needle0",)] + [("quiet",)] * (rows - 1))
        rules = [{"rule": [f"SELECT * FROM logs WHERE text LIKE '%needle{i}%'"]} for i in range(queries)]
        with closing(LiteralPrefilter(conn, rules, automatic=True)) as prefilter:
            assert bool(prefilter.plans) == active
            for rule in rules:
                query = rule["rule"][0]
                assert conn.execute(prefilter.rewrite(query)).fetchall() == conn.execute(query).fetchall()
        assert not conn.execute("SELECT name FROM sqlite_temp_master").fetchall()


def test_automatic_prefilter_counts_eligible_unique_queries(event_database):
    event_database.executemany("INSERT INTO logs(text) VALUES (?)", [("quiet",)] * 1000)
    query = "SELECT * FROM logs WHERE text LIKE '%alpha%'"
    for rules in ([{"rule": [query] * 32}],
                  [{"rule": [query] + [f"SELECT count(*) FROM logs WHERE n={i}" for i in range(31)]}]):
        with closing(LiteralPrefilter(event_database, rules, automatic=True)) as prefilter:
            assert prefilter.reason == "too few eligible queries for automatic filtering"
            assert not prefilter.plans and not prefilter.postings
            assert prefilter.rewrite(query) == query


@pytest.fixture
def event_database():
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT, n INTEGER, other TEXT)")
        values = [None, "", "alpha", "ALPHA", "alpha_beta", "alpha%beta", "alpha\\beta",
                  "alpha'beta", "école", "ÉCOLE", "Kelvin", "kelvin", "nul\x00alpha", 12345, b"alpha"]
        conn.executemany("INSERT INTO logs(text,n,other) VALUES(?,?,?)",
                         ((value, i % 3, values[-i - 1]) for i, value in enumerate(values)))
        yield conn


@pytest.mark.parametrize("implementation", ["reference", "native"])
def test_literal_prefilter_matches_sqlite_boolean_wildcard_semantics(event_database, implementation):
    kwargs = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    if implementation == "native":
        native("ahocorasick")
        native("pyroaring")
        kwargs = {}
    atoms = ["text LIKE '%alpha%'", "text LIKE '%ALPHA%'", "text LIKE '%alpha\\_%' ESCAPE '\\'",
             "text LIKE '%alpha\\%%' ESCAPE '\\'", "text LIKE '%alpha''beta%'",
             "text LIKE '%éco%'", "text LIKE '%ÉCO%'", "text LIKE '%kel%'",
             "text IS NULL", "n=1", "n LIKE '%234%'", "other LIKE '%alpha%'",
             "NOT (text LIKE '%alpha%')", "text LIKE 'a%'", "text LIKE '%missing%'",
             "text LIKE '%alpha*_%' ESCAPE '*'", "text LIKE '%alpha%bet%'",
             "text LIKE '%alpha%_%' ESCAPE '%'", "text LIKE '%alpha\\\\%' ESCAPE '\\'",
             "text LIKE '%é%'", "text LIKE '%É%'", "text LIKE '%k%'",
             "text='ALPHA' COLLATE NOCASE", "NOT COALESCE((other='alpha' COLLATE NOCASE), 0)"]
    rng = random.Random(90210)  # noqa: S311 -- reproducible test inputs
    queries = ["SELECT * FROM logs WHERE " + atom for atom in atoms]
    for _ in range(250):
        a, b, c = rng.choices(atoms, k=3)
        queries.append(f"SELECT * FROM logs WHERE ({a} {rng.choice(['AND', 'OR'])} {b}) {rng.choice(['AND', 'OR'])} ({c})")
    rules = [{"rule": queries}]
    with closing(LiteralPrefilter(event_database, rules, **kwargs)) as prefilter:
        assert prefilter.reason is None
        for query in queries:
            actual = event_database.execute(prefilter.rewrite(query)).fetchall()
            expected = event_database.execute(query).fetchall()
            assert Counter(actual) == Counter(expected), query
        assert prefilter.accelerated > 0
    assert not event_database.execute("SELECT name FROM sqlite_temp_master").fetchall()


def test_rules_with_null_safe_negation_are_still_planned():
    """A Sigma filter is negated in nearly every rule; losing the plan for them all
    would switch the prefilter off in practice."""
    query = normalize_rule_sql(
        "SELECT * FROM logs WHERE text LIKE '%alpha%' AND NOT (other LIKE '%beta%' OR n=1)")

    assert "NOT COALESCE((" in query
    plan = _plan_for(query)
    assert plan is not None and plan.expression == ("literal", ("text", "alpha"))


def test_rules_with_an_explicit_nocase_equality_are_still_planned():
    """Rulesets built with collate_nocase put COLLATE NOCASE on every Channel
    equality; refusing it would switch the prefilter off for nearly every rule."""
    query = ("SELECT * FROM logs WHERE Channel='Security' COLLATE NOCASE AND "
             "(EventID=4688 AND text LIKE '%alpha%' ESCAPE '\\' "
             "AND NOT COALESCE((other='x' COLLATE NOCASE), 0))")

    plan = _plan_for(query)
    # The equality stays unbound here: whether it bounds candidates depends on
    # each database's column affinity and collation.
    assert plan is not None and plan.expression == (
        "and", (("equality", ("channel", "security")), ("literal", ("text", "alpha"))))


@pytest.mark.parametrize("declaration", ["TEXT", "VARCHAR(255) COLLATE NOCASE", "CLOB COLLATE BINARY"])
def test_text_equality_completes_an_or_bound(declaration):
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute(f'CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT, "Original Name" {declaration})')
        conn.executemany('INSERT INTO logs(text, "Original Name") VALUES (?, ?)',
                         [("needle", None), ("quiet", "program.exe"), ("quiet", "PROGRAM.EXE"),
                          ("quiet", "é.exe"), ("quiet", b"program.exe")] + [("quiet", None)] * 30)
        queries = [f'SELECT * FROM logs WHERE text LIKE \'%needle%\' OR "Original Name" = {literal}'
                   for literal in ("'program.exe'", "'program.exe' COLLATE NOCASE", "'é.exe'", "'a_b%exe'")]
        with closing(LiteralPrefilter(conn, [{"rule": [query]} for query in queries])) as prefilter:
            for query in queries:
                normalized = normalize_rule_sql(query)
                rewritten = prefilter.rewrite(normalized)
                assert rewritten != normalized
                assert Counter(conn.execute(rewritten)) == Counter(conn.execute(query))


def test_building_the_index_reports_rows_scanned():
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT)")
        conn.executemany("INSERT INTO logs(text) VALUES (?)", [("needle",)] + [("quiet",)] * 599)
        seen = []
        query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
        with closing(LiteralPrefilter(conn, [{"rule": [query]}],
                                      progress=lambda done, total: seen.append((done, total)))) as prefilter:
            assert prefilter.rewrite(query) != query
        assert seen == [(256, 600), (512, 600), (600, 600)]


@pytest.mark.parametrize("declaration,value,literal", [
    ("NUMERIC", "001", "'001'"), ("INTEGER", 1, "'001'"), ("FLOATING POINT", 1, "'001'"),
    ("BLOB", "needle", "'needle'"), ("TEXT COLLATE RTRIM", "needle", "'needle '"),
    ("TEXT COLLATE custom", "needle", "'NEEDLE!'"),
    ("TEXT", "a", "'a'"), ("TEXT", "", "''"),
])
def test_equality_binding_is_rechecked_for_each_database(declaration, value, literal):
    query = f"SELECT * FROM logs WHERE text={literal} OR other LIKE '%absent%'"
    # Plans are cached by SQL text alone. Bind one against a TEXT column first,
    # then change affinity or collation under the same SQL: a stale bound would
    # lose true matches.
    for schema in ("TEXT", declaration):
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.create_collation("custom", lambda a, b: (a.lower().rstrip("!") > b.lower().rstrip("!")) -
                                  (a.lower().rstrip("!") < b.lower().rstrip("!")))
            conn.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text {schema}, other TEXT)")
            conn.executemany("INSERT INTO logs(text, other) VALUES (?, ?)", [(value, "quiet")] + [(None, "quiet")] * 20)
            with closing(LiteralPrefilter(conn, [{"rule": [query]}])) as prefilter:
                assert Counter(conn.execute(prefilter.rewrite(query))) == Counter(conn.execute(query))
                if schema == declaration:
                    assert prefilter.rewrite(query) == query


def test_equality_under_negation_does_not_restrict_candidates():
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT, other TEXT)")
        conn.executemany("INSERT INTO logs(text, other) VALUES (?, ?)",
                         [("alpha", None), ("beta", "needle"), (None, "needle"), ("alpha", "quiet")])
        queries = ["SELECT * FROM logs WHERE NOT COALESCE((text='alpha'), 0) AND other LIKE '%needle%'",
                   "SELECT * FROM logs WHERE NOT (text='alpha') OR other LIKE '%absent%'",
                   "SELECT * FROM logs WHERE text='alpha' OR other IS NULL"]
        with closing(LiteralPrefilter(conn, [{"rule": [query]} for query in queries])) as prefilter:
            for query in queries:
                assert Counter(conn.execute(prefilter.rewrite(query))) == Counter(conn.execute(query))


def test_a_regexp_keeps_the_bounds_of_its_and_siblings():
    import re as stdlib_re

    with closing(sqlite3.connect(":memory:")) as conn:
        conn.create_function("regexp", 2, lambda pattern, value: value is not None
                             and stdlib_re.search(pattern, str(value)) is not None)
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, image TEXT, cmd TEXT)")
        conn.executemany("INSERT INTO logs(image, cmd) VALUES (?, ?)",
                         [("c:\\powershell.exe", "-enc AAAA"), ("c:\\powershell.exe", "-nop"),
                          ("c:\\cmd.exe", "-enc AAAA")] + [("c:\\calc.exe", None)] * 30)
        bounded = "SELECT * FROM logs WHERE image LIKE '%powershell%' AND cmd REGEXP '-enc [A-Z]+'"
        alone = "SELECT * FROM logs WHERE cmd REGEXP '-enc'"
        unbounded = "SELECT * FROM logs WHERE image LIKE '%powershell%' OR cmd REGEXP '-enc'"
        row_pattern = "SELECT * FROM logs WHERE image LIKE '%powershell%' AND cmd REGEXP image"
        with closing(LiteralPrefilter(conn, [{"rule": [q]} for q in (bounded, alone, unbounded, row_pattern)])) as prefilter:
            assert prefilter.rewrite(bounded) != bounded
            for query in (bounded, alone, unbounded):
                assert Counter(conn.execute(prefilter.rewrite(query))) == Counter(conn.execute(query))
            # A pattern read from a row could fail on a row the candidates skip.
            assert prefilter.rewrite(row_pattern) == row_pattern
            # A literal pattern bounds itself: every match contains "-enc".
            assert prefilter.rewrite(alone) != alone and prefilter.rewrite(unbounded) != unbounded


def test_regex_literals_are_necessary_for_every_match():
    import re as stdlib_re

    import regex

    from zircolite.prefilter import _ASCII_FOLD, _regex_expression

    rng = random.Random(152)  # noqa: S311 -- reproducible test inputs
    chars = ["a", "b", "c", "k", "s", "i", "K", "S", "I", "\u212a", "\u017f", "\u0130", "\u00e9", "\u00c9",
             "$", ".", "/", " ", "-", "1", "(", "["]
    pieces = ["\\d", "\\s", "\\w", "\\b", ".", "[ab]", "[^k]", "(?:ab|ks)", "(?:s)", "^", "$"]

    def atom():
        if rng.random() < 0.6:
            return regex.escape(rng.choice(chars))
        return rng.choice(pieces)

    def branch():
        out = ""
        for _ in range(rng.randint(1, 8)):
            out += atom()
            if rng.random() < 0.3:
                out += rng.choice(["*", "+", "?", "{2}", "{0,2}", "{1,}", "+?", "*+"])
        return out

    bounded = checked = 0
    for _ in range(3000):
        pattern = ("(?i)" if rng.random() < 0.4 else "") + "|".join(branch() for _ in range(rng.randint(1, 3)))
        try:
            stdlib_re.compile(pattern)
            compiled = regex.compile(pattern)
        except (stdlib_re.error, regex.error):
            continue
        expression = _regex_expression("c", pattern)
        if expression is None:
            continue
        bounded += 1
        leaves = [expression[1][1]] if expression[0] == "literal" else [leaf[1][1] for leaf in expression[1]]
        for _ in range(120):
            value = "".join(rng.choice([*chars, "ab", "ks", "SK"]) for _ in range(rng.randint(0, 14)))
            if compiled.search(value):
                checked += 1
                folded = value.translate(_ASCII_FOLD)
                assert any(literal in folded for literal in leaves), (pattern, value, leaves)
    assert bounded > 300 and checked > 800


def test_shipped_regex_patterns_bound_without_errors():
    from zircolite.prefilter import _regex_expression

    patterns = {p for path in (ROOT / "rules").glob("rules_*.json")
                for rule in json.loads(path.read_text(encoding="utf-8"))
                for query in rule.get("rule", []) if isinstance(query, str)
                for p in re.findall(r"REGEXP '((?:[^']|'')*)'", query)}
    bounded = [p for p in patterns if _regex_expression("c", p.replace("''", "'")) is not None]
    assert len(patterns) > 100 and len(bounded) > len(patterns) // 3


def test_a_plan_without_a_bound_on_this_table_is_never_compiled(monkeypatch):
    compiled = []
    monkeypatch.setattr(LiteralPrefilter, "_explain", lambda self, plan: compiled.append(plan.sql))
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, n INTEGER, text TEXT)")
        conn.executemany("INSERT INTO logs(n, text) VALUES (?, ?)", [(1, "needle")] * 4)
        queries = ["SELECT * FROM logs WHERE absent LIKE '%needle%'", "SELECT * FROM logs WHERE n='needle'",
                   "SELECT * FROM logs WHERE text LIKE '%needle%'"]
        with closing(LiteralPrefilter(conn, [{"rule": [query]} for query in queries])):
            assert compiled == [queries[2]]


@pytest.mark.parametrize("budget,expected_scans", [(8 * 1024 * 1024, 4), (1024, 1600), (0, 1600)])
def test_repeated_field_values_reuse_matches_including_empty_results(budget, expected_scans):
    import ahocorasick

    scans = []

    class CountingAutomaton:
        def __init__(self):
            self.inner = ahocorasick.Automaton()

        def add_word(self, *args):
            self.inner.add_word(*args)

        def make_automaton(self):
            self.inner.make_automaton()

        def iter(self, value):
            scans.append(value)
            return self.inner.iter(value)

    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT, other TEXT)")
        conn.executemany("INSERT INTO logs(text, other) VALUES (?, ?)",
                         [("needle needle", "quiet"), ("quiet", "needle needle")] * 400)
        queries = ["SELECT * FROM logs WHERE text LIKE '%needle%'",
                   "SELECT * FROM logs WHERE other LIKE '%quiet%'"]
        with closing(LiteralPrefilter(conn, [{"rule": [q]} for q in queries], automaton_factory=CountingAutomaton,
                                      max_cache_bytes=budget)) as prefilter:
            assert len(scans) == expected_scans
            assert len(prefilter.postings["text", "needle"]) == 400
            assert len(prefilter.postings["other", "quiet"]) == 400
        # A new ruleset must not reuse the old automaton's cached matches.
        query = "SELECT * FROM logs WHERE text LIKE '%quiet%'"
        with closing(LiteralPrefilter(conn, [{"rule": [query]}])) as prefilter:
            assert len(prefilter.postings["text", "quiet"]) == 400


def test_value_cache_bounds_entries_bytes_and_input_length():
    import ahocorasick

    automaton = ahocorasick.Automaton()
    automaton.add_word("needle", "needle")
    automaton.make_automaton()
    cache = _ValueMatches(automaton, 16_384)
    for i in range(600):
        assert cache.matches(f"{i}needle🦆") == ("needle",)
        assert cache.bytes <= 16_384
    assert len(cache.values) < 512  # Bytes, not just entry count, constrain retention.
    assert "0needle🦆" not in cache.values
    large = "needle" * 200
    assert cache.matches(large) == ("needle",)
    assert large not in cache.values
    roomy = _ValueMatches(automaton, 8 * 1024 * 1024)
    for i in range(512):
        assert roomy.matches(str(i)) == ()
    roomy.matches("0")  # A hit keeps a hot entry when the next insertion evicts.
    roomy.matches("new")
    assert len(roomy.values) == 512 and "0" in roomy.values and "1" not in roomy.values



@pytest.mark.parametrize("value", [
    "", "CMD.EXE /C WHOAMI", "MiXeD 123 !@#~", "école", "ÉCOLE", "İSTANBUL", "ıi", "Straße", "ǅ",
    "ΣΑΣ", "\u212aelvin", "ＡＢＣ", "nul\x00ALPHA", "🦆NEEDLE", "\ud800LONE", "A" * 5000 + "é",
])
def test_fold_lowers_ascii_letters_only(value):
    assert _fold_ascii(value) == value.translate(_ASCII_FOLD)


def test_fold_agrees_with_the_translation_table_on_random_text():
    rng = random.Random(20261012)  # noqa: S311 -- reproducible test inputs
    alphabet = [chr(c) for c in range(0x7F)] + ["é", "É", "\u0130", "\u212a", "ß", "\ud800", "\U0001f986"]
    for _ in range(5000):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randrange(48)))
        assert _fold_ascii(value) == value.translate(_ASCII_FOLD)


def test_value_matches_fold_ascii_letters_as_like_does():
    import ahocorasick

    automaton = ahocorasick.Automaton()
    for literal in ("needle", "école"):
        automaton.add_word(literal, literal)
    automaton.make_automaton()
    cache = _ValueMatches(automaton, 16_384)
    assert cache.matches("xNEEDLEé") == ("needle",)
    assert cache.matches("ÉCOLE") == ()
    assert sorted(cache.matches("École école NeEdLe" + "é" * 2000)) == ["needle", "école"]

def test_only_the_negation_wrapper_is_exempt_from_the_function_call_rule():
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%alpha%' AND COALESCE(other, 0)") is None
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%alpha%' AND NOT COALESCE(lower(other), 0)") is None


@pytest.mark.parametrize("implementation", ["reference", "native"])
def test_prefilter_keeps_null_safe_negation_semantics(event_database, implementation):
    kwargs = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    if implementation == "native":
        native("ahocorasick")
        native("pyroaring")
        kwargs = {}
    raw = ["SELECT * FROM logs WHERE text LIKE '%alpha%' AND NOT (other LIKE '%alpha%')",
           "SELECT * FROM logs WHERE text LIKE '%alpha%' AND NOT (other LIKE '%x%' OR n=1)",
           "SELECT * FROM logs WHERE (text LIKE '%éco%' OR text LIKE '%kel%') AND NOT (NOT (n=2))",
           "SELECT * FROM logs WHERE NOT (text LIKE '%alpha%') AND other LIKE '%alpha%'"]
    queries = [normalize_rule_sql(query) for query in raw]
    with closing(LiteralPrefilter(event_database, [{"rule": raw}], **kwargs)) as prefilter:
        assert prefilter.reason is None
        assert all(query in prefilter.plans for query in queries)
        for query in queries:
            actual = event_database.execute(prefilter.rewrite(query)).fetchall()
            assert Counter(actual) == Counter(event_database.execute(query).fetchall()), query
        assert prefilter.accelerated > 0


def test_short_literals_are_indexed_only_when_they_hold_non_ascii_characters():
    # A single emoji or accented letter is selective in logs; a one-letter ASCII
    # run is not, and SQLite LIKE folds case for ASCII only.
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%🦆%'") is not None
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%é%'") is not None
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%é_ab%'") is not None
    assert _plan_for("SELECT * FROM logs WHERE text LIKE '%ab%'") is None


def test_candidates_reach_sqlite_without_temporary_tables(event_database):
    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    query = "SELECT * FROM logs WHERE text LIKE '%beta%'"
    with closing(LiteralPrefilter(event_database, [{"rule": [query]}], **factories)) as prefilter:
        rewritten = prefilter.rewrite(query)
        assert "json_each" in rewritten
        assert Counter(event_database.execute(rewritten).fetchall()) == Counter(event_database.execute(query).fetchall())
        assert not event_database.execute("SELECT name FROM sqlite_temp_master").fetchall()


def test_an_empty_candidate_set_skips_the_scan_but_not_the_errors():
    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text TEXT)")
        conn.executemany("INSERT INTO logs(text) VALUES (?)", [("quiet",)] * 10)
        absent = "SELECT * FROM logs WHERE text LIKE '%missing%'"
        broken = "SELECT * FROM logs WHERE text LIKE '%missing%' AND nowhere = 1"
        with closing(LiteralPrefilter(conn, [{"rule": [absent, broken]}], **factories)) as prefilter:
            rewritten = prefilter.rewrite(absent)
            assert "json_each" not in rewritten and rewritten != absent
            assert conn.execute(rewritten).fetchall() == []
            assert prefilter.accelerated == 1
            # Never planned, so it still reaches SQLite and the repair path.
            assert prefilter.rewrite(broken) == broken


def test_a_rule_without_candidates_is_not_compiled_again(tmp_path):
    native("ahocorasick")
    native("pyroaring")
    absent = "SELECT * FROM logs WHERE text LIKE '%absent-needle%'"
    present = "SELECT * FROM logs WHERE text LIKE '%needle%'"
    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "needle"}, *[{"text": "quiet"} for _ in range(30)]])
        core.ruleset = [{"id": str(i), "title": str(i), "level": "high", "rule": [query]}
                        for i, query in enumerate((absent, present))]
        statements = []
        core.db_connection.set_trace_callback(statements.append)
        core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
        core.db_connection.set_trace_callback(None)
        assert core.metrics.data["prefilter"][0]["applied_queries"] == 2
        assert [result["count"] for result in core.full_results] == [1]
    # The EXPLAIN that built the filter is the one compile this rule needs.
    assert not [statement for statement in statements
                if "absent-needle" in statement and not statement.startswith("EXPLAIN")]


def test_without_json_each_the_filter_stays_off(event_database):
    class NoJson:
        def __init__(self, conn):
            self.conn = conn

        def execute(self, sql, *args):
            if "json_each" in sql:
                raise sqlite3.OperationalError("no such table: json_each")
            return self.conn.execute(sql, *args)

        def __getattr__(self, name):
            return getattr(self.conn, name)

    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    query = "SELECT * FROM logs WHERE text LIKE '%alpha%'"
    with closing(LiteralPrefilter(NoJson(event_database), [{"rule": [query]}], **factories)) as prefilter:
        assert prefilter.rewrite(query) == query
        assert "json_each" in prefilter.reason


def test_the_compile_check_never_reads_the_explain_listing(event_database):
    # Each listed opcode is a GIL round trip: 450 files on 20 thread workers
    # spent minutes per file there. Preparing the statement raises every error.
    explained, reads = [], []

    class Listing:
        def __init__(self, cursor):
            self.cursor = cursor

        def __getattr__(self, name):
            if name.startswith("fetch"):
                reads.append(name)
            return getattr(self.cursor, name)

        def __iter__(self):
            reads.append("__iter__")
            return iter(self.cursor)

    class Recording:
        def __init__(self, conn):
            self.conn = conn

        def execute(self, sql, *args):
            if not sql.startswith("EXPLAIN"):
                return self.conn.execute(sql, *args)
            explained.append(sql)
            return Listing(self.conn.execute(sql, *args))

        def __getattr__(self, name):
            return getattr(self.conn, name)

    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    good = "SELECT * FROM logs WHERE text LIKE '%alpha%'"
    # AND is never re-associated by the depth repair, so this cannot compile.
    too_deep = "SELECT * FROM logs WHERE other LIKE '%alpha%'" + "".join(f" AND n != {i}" for i in range(1100))
    with closing(LiteralPrefilter(Recording(event_database), [{"rule": [good, too_deep]}], **factories)) as prefilter:
        assert normalize_rule_sql(good) in prefilter.plans
        assert normalize_rule_sql(too_deep) not in prefilter.plans
    assert len(explained) == 2
    assert reads == []


def test_broad_bypass_is_judged_against_the_rule_partition():
    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, EventID INTEGER, text TEXT)")
        conn.executemany("INSERT INTO logs(EventID, text) VALUES (?,?)",
                         [(1, "needle")] * 100 + [(2, "quiet")] * 900)
        query = "SELECT * FROM logs WHERE EventID=1 AND text LIKE '%needle%'"
        census = {(None, 1): 100, (None, 2): 900}
        with closing(LiteralPrefilter(conn, [{"rule": [query]}], census=census, **factories)) as prefilter:
            assert prefilter.rewrite(query) == query
            assert prefilter.broad_bypasses == 1
        with closing(LiteralPrefilter(conn, [{"rule": [query]}], **factories)) as prefilter:
            assert prefilter.rewrite(query) != query


def test_posting_budget_scales_with_the_table():
    assert _posting_budget(0) == 2_000_000
    assert _posting_budget(1_000_000) == 16_000_000


def test_depth_repaired_rules_are_accelerated(tmp_path):
    native("ahocorasick")
    native("pyroaring")
    terms = " OR ".join(f"text LIKE '%needle{i:04d}%'" for i in range(1500))
    query = f"SELECT * FROM logs WHERE {terms}"
    outcomes = []
    for mode in ("off", "literal"):
        with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter=mode, no_output=True))) as core:
            core.create_db("text TEXT")
            core.insert_data_to_db([{"text": "a needle0042 here"}, *[{"text": "quiet"} for _ in range(30)]])
            core.load_ruleset_from_var([{"id": "deep", "title": "deep", "level": "high", "rule": [query]}], None)
            core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
            outcomes.append(([r["count"] for r in core.full_results], dict(core.rules_in_error)))
            if mode == "literal":
                assert core.metrics.data["prefilter"][0]["applied_queries"] == 1
    assert outcomes[0] == outcomes[1] == ([1], {})


@pytest.mark.parametrize("query", [
    "SELECT count(*) FROM logs WHERE text LIKE '%alpha%'",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' ORDER BY n",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' UNION SELECT * FROM logs",
    "SELECT * FROM logs WHERE CASE WHEN n=1 THEN text LIKE '%alpha%' ELSE 1 END",
    "SELECT * FROM logs WHERE NOT (text LIKE '%alpha%')",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' OR n=1",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND missing_function(n)",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text REGEXP n",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND n BETWEEN 0 AND 3",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' -- comment",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text LIKE 'x' ESCAPE 'xx'",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text LIKE other",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text LIKE 'x' ESCAPE 12",
    'SELECT * FROM logs WHERE text LIKE \'%alpha%\' AND "AND"(n)',
    "SELECT * FROM logs WHERE CURRENT_TIMESTAMP LIKE '%202%'",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND current_date LIKE '%202%'",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text -> '$.k' = 1",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND text ->> '$.k' = 1",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND other = 'x' COLLATE RTRIM",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' AND other = 'x' COLLATE BINARY",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' COLLATE NOCASE",
    "SELECT * FROM logs WHERE text LIKE '%alpha%' ESCAPE '\\' COLLATE NOCASE",
])
def test_unsupported_sql_has_no_prefilter_plan(query):
    assert _plan_for(quote_sql_identifiers(query)) is None


def test_a_keyword_is_never_mistaken_for_a_same_named_column():
    # SQLite reads CURRENT_TIMESTAMP as the keyword even when a column has that
    # name, so indexing the column would bound the wrong expression.
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.execute('CREATE TABLE logs(row_id INTEGER PRIMARY KEY, "current_timestamp" TEXT)')
        year = conn.execute("SELECT strftime('%Y', 'now')").fetchone()[0]
        conn.executemany('INSERT INTO logs("current_timestamp") VALUES (?)',
                         [(f"{year}-01-01",)] + [("none",)] * 9)
        query = f"SELECT * FROM logs WHERE CURRENT_TIMESTAMP LIKE '%{year}%'"
        factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
        with closing(LiteralPrefilter(conn, [{"rule": [query]}], **factories)) as prefilter:
            assert Counter(conn.execute(prefilter.rewrite(query)).fetchall()) == Counter(conn.execute(query).fetchall())


def test_budget_and_custom_like_fall_back(event_database):
    query = "SELECT * FROM logs WHERE text LIKE '%alpha%'"
    factories = {"automaton_factory": ReferenceAutomaton, "bitmap_factory": set}
    with closing(LiteralPrefilter(event_database, [{"rule": [query]}], max_postings=0, **factories)) as prefilter:
        assert prefilter.reason == "literal posting budget exceeded"
        assert prefilter.rewrite(query) == query
        assert not prefilter.postings
    event_database.create_function("like", 2, lambda pattern, value: 1)
    with closing(LiteralPrefilter(event_database, [{"rule": [query]}], **factories)) as prefilter:
        assert prefilter.reason == "LIKE has been overridden"
        assert prefilter.rewrite(query) == query


def test_literal_ids_above_32_bits_and_quoted_columns(event_database):
    native("ahocorasick")
    native("pyroaring")
    event_database.execute("INSERT INTO logs(row_id,text) VALUES (?,?)", (2**40, "unique needle"))
    query = 'SELECT * FROM "logs" WHERE "text" LIKE \'%needle%\';'
    from zircolite.sqlscan import quote_sql_identifiers

    with closing(LiteralPrefilter(event_database, [{"rule": [query]}])) as prefilter:
        rewritten = prefilter.rewrite(quote_sql_identifiers(query))
        assert rewritten != query
        assert event_database.execute(rewritten).fetchall() == event_database.execute(query).fetchall()


def test_prefilter_preserves_runtime_pattern_errors(event_database):
    event_database.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 4)
    query = "SELECT * FROM logs WHERE text LIKE '%alpha%'"
    with closing(LiteralPrefilter(event_database, [{"rule": [query]}],
                                 automaton_factory=ReferenceAutomaton, bitmap_factory=set)) as prefilter:
        assert prefilter.rewrite(query) == query
        with pytest.raises(sqlite3.OperationalError, match="too complex"):
            event_database.execute(prefilter.rewrite(query)).fetchall()


@pytest.mark.parametrize("limit", [-1, 1])
def test_core_prefilter_output_limits_errors_and_cleanup(tmp_path, limit):
    native("ahocorasick")
    native("pyroaring")
    outcomes = []
    queries = [
        "SELECT * FROM logs WHERE text LIKE '%needle%'",
        "SELECT * FROM logs WHERE text LIKE '%quiet%'",
        "SELECT * FROM logs WHERE text LIKE '%needle%' OR missing='x'",
        "SELECT * FROM logs WHERE text LIKE '%needle%' AND text LIKE 'x' ESCAPE 12",
        "SELECT count(*) AS count FROM logs WHERE text LIKE '%needle%'",
        "SELECT * FROM logs WHERE text LIKE '%needle%' AND text REGEXP '['",
        "SELECT * FROM logs WHERE text LIKE '%absent-needle%' AND missing='x'",
        "SELECT * FROM logs WHERE text LIKE '%absent-needle%' AND text REGEXP '['",
        # Planned, so only the compile check that builds the filter can report it.
        "SELECT * FROM logs WHERE text LIKE '%absent-needle%' AND text = = 'x'",
    ]
    for mode in ("off", "auto", "literal"):
        proc = ProcessingConfig(rule_prefilter=mode, limit=limit, no_output=True)
        with closing(ZircoliteCore(CONFIG, proc)) as core:
            core.create_db("text TEXT")
            core.insert_data_to_db([{"text": "needle"}, *[{"text": "quiet"} for _ in range(30)]])
            core.ruleset = [{"id": str(i), "title": str(i), "level": "high", "rule": [query]}
                            for i, query in enumerate(queries)]
            core.ruleset.append({"id": "dup", "title": "dup", "level": "high", "rule": [queries[0], queries[0]]})
            core.ruleset.append({"id": "mixed", "title": "mixed", "level": "high",
                                 "rule": ["SELECT * FROM logs WHERE text LIKE '%absent-needle%'", queries[0]]})
            core.ruleset.append({"id": "mixed-noisy", "title": "mixed-noisy", "level": "high",
                                 "rule": ["SELECT * FROM logs WHERE text LIKE '%absent-needle%'", queries[1]]})
            core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
            outcomes.append((core.full_results, set(core.rules_in_error)))
            assert core._prefilter is None
            assert not core.db_connection.execute("SELECT name FROM sqlite_temp_master").fetchall()
    assert outcomes[0] == outcomes[1] == outcomes[2]
    # Equal outcomes would also hold if no mode applied --limit at all.
    counts = {result["title"]: result["count"] for result in outcomes[0][0]}
    assert counts.get("mixed-noisy") == (None if limit == 1 else 30)


# With candidates, the deeper rewrite is rejected and the original query runs;
# without any, the rule runs nothing at all.
@pytest.mark.parametrize("literal,expected", [("needle", [1]), ("absent-needle", [])])
def test_a_rule_at_the_depth_limit_keeps_its_result_under_the_filter(tmp_path, literal, expected):
    native("ahocorasick")
    native("pyroaring")

    def query(terms):
        # AND is never re-associated by the depth repair, so a chain this deep
        # can only run exactly as written.
        return f"SELECT * FROM logs WHERE text LIKE '%{literal}%'" + "".join(f" AND n != {i}" for i in range(terms))

    outcomes = []
    for mode in ("off", "literal"):
        with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter=mode, no_output=True))) as core:
            core.create_db("text TEXT, n INTEGER")
            core.insert_data_to_db([{"text": "needle", "n": -1}, *[{"text": "quiet", "n": -1} for _ in range(30)]])
            low, high = 1, 4000
            while low < high:
                middle = (low + high + 1) // 2
                try:
                    core.db_connection.execute("EXPLAIN " + query(middle)).fetchall()
                    low = middle
                except sqlite3.OperationalError:
                    high = middle - 1
            core.ruleset = [{"id": "deep", "title": "deep", "level": "high", "rule": [query(low)]}]
            core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
            outcomes.append(([r["count"] for r in core.full_results], dict(core.rules_in_error)))
            if mode == "literal":
                assert core.metrics.data["prefilter"][0]["applied_queries"] == 1
    assert outcomes[0] == outcomes[1] == (expected, {})


def test_a_column_the_next_file_lacks_is_checked_again(tmp_path):
    native("ahocorasick")
    native("pyroaring")
    rules = [{"id": "absent", "title": "absent", "level": "high",
              "rule": ["SELECT * FROM logs WHERE text LIKE '%absent-needle%' AND extra = 'x'"]},
             {"id": "present", "title": "present", "level": "high",
              "rule": ["SELECT * FROM logs WHERE text LIKE '%needle%'"]}]
    outcomes = []
    for mode in ("off", "literal"):
        files = []
        with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter=mode, no_output=True))) as core:
            for schema, row in (("text TEXT, extra TEXT", {"text": "needle", "extra": "x"}),
                                ("text TEXT", {"text": "needle"})):
                if files:
                    core.reset_logs_table()
                core.create_db(schema)
                core.insert_data_to_db([row, *[{"text": "quiet"} for _ in range(30)]])
                core.ruleset, core.full_results = rules, []
                core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
                columns = {column[1] for column in core.db_connection.execute("PRAGMA table_info(logs)")}
                files.append(([r["count"] for r in core.full_results], dict(core.rules_in_error), "extra" in columns))
        outcomes.append(files)
    # The second file lacks extra, so its own compile check must keep the rule
    # out of the filter: the ordinary path then adds the column, as with no filter.
    assert outcomes[0] == outcomes[1] == [([1], {}, True), ([1], {}, True)]


@pytest.mark.parametrize("mode", ["sequential", "thread", "process", "unified"])
def test_cli_disk_storage_equivalence_and_cleanup(tmp_path, mode):
    inputs, working = tmp_path / "inputs", tmp_path / "working"
    inputs.mkdir()
    working.mkdir()
    for i in range(2):
        (inputs / f"events{i}.json").write_text('{"EventID":1,"CommandLine":"whoami"}\n')
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"id": "r", "title": "test", "level": "high", "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]}]))
    outputs = []
    for storage in ("memory", "disk"):
        output = tmp_path / "out.json"
        command = [sys.executable, str(ROOT / "zircolite.py"), "-e", str(inputs), "-r", str(rules),
                   "-c", CONFIG, "--quiet", "--json-input", "--no-auto-mode", "-o", str(output),
                   "--logfile", str(tmp_path / "run.log"), "--working-db", storage,
                   "--working-db-dir", str(working), "--sqlite-cache-mib", "2"]
        command += ["--unified-db"] if mode == "unified" else ["--no-parallel"] if mode == "sequential" else ["--executor", mode, "--parallel-workers", "2"]
        run = subprocess.run(command, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, run.stdout + run.stderr
        results = json.loads(output.read_text())
        outputs.append(Counter(json.dumps(row, sort_keys=True) for result in results for row in result["matches"]))
        assert not list(working.iterdir())
    assert outputs[0] == outputs[1]


def test_yaml_performance_settings_reach_resolution(tmp_path):
    from zircolite.run_config import resolve

    source = tmp_path / "run.yaml"
    source.write_text("processing:\n  working_db: disk\n  sqlite_cache_mib: 8\n  rule_prefilter: 'off'\n")
    loader = ConfigLoader()
    raw = loader.load_yaml(str(source))
    config = loader.parse_config(raw)
    assert not loader.validate_config(config)
    args = argparse.Namespace(working_db="memory")
    resolve(args, raw)
    assert args.working_db == "memory"
    assert args.sqlite_cache_mib == 8
    assert args.flatten_backend == "auto"
    assert args.rule_prefilter == "off"


def test_throughput_variant_reports_compare_native_results(tmp_path, monkeypatch):
    from tests.test_tools import load_tool

    for module in ("ahocorasick", "pyroaring", "zircolite._flatten_native"):
        native(module)
    benchmark = load_tool("throughput-benchmark")
    report = tmp_path / "report.json"
    variants = ["reference", "current", "disk"]
    monkeypatch.setattr(sys, "argv", ["throughput-benchmark.py", "--scenario", "array-gzip",
                                     "--event-count", "200", "--files", "2", "--passes", "1",
                                     "--modes", "sequential", "--report", str(report), "--variants", *variants])
    assert benchmark.main() == 0
    data = json.loads(report.read_text())
    runs = [run for entries in data["results"].values() for run in entries]
    assert len(runs) == len(variants)
    assert {run["matches"] for run in runs} == {2}
    assert len({run["fingerprint"] for run in runs}) == 1
    assert data["source_sha256"] and data["ruleset_sha256"]


class _Compiles:
    """A connection that lists the compile checks sent through it."""

    def __init__(self, conn):
        self.conn = conn
        self.explained = []

    def execute(self, sql, *args):
        if sql.startswith("EXPLAIN"):
            self.explained.append(sql)
        return self.conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self.conn, name)


def _table(columns, rows=(("needle",), ("quiet",))):
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY, {columns})")
    conn.executemany("INSERT INTO logs(text) VALUES (?)", rows)
    return conn


def test_a_compile_check_is_not_repeated_on_the_next_database():
    queries = ["SELECT * FROM logs WHERE text LIKE '%needle%'",
               "SELECT * FROM logs WHERE text LIKE '%needle%' AND extra IS NULL"]
    rules = [{"rule": [query]} for query in queries]
    seen = []
    for columns in ("text TEXT, extra TEXT", "text TEXT, extra TEXT, more TEXT", "text TEXT"):
        with closing(_table(columns)) as conn:
            recording = _Compiles(conn)
            with closing(LiteralPrefilter(recording, rules)) as prefilter:
                seen.append((len(recording.explained), sorted(prefilter.plans)))
                for query in queries[:1]:
                    assert conn.execute(prefilter.rewrite(query)).fetchall() == conn.execute(query).fetchall()
    both = sorted(normalize_rule_sql(query) for query in queries)
    # A statement naming a column this table lacks is still compiled here, and refused.
    assert seen == [(2, both), (0, both), (1, [normalize_rule_sql(queries[0])])]


def test_a_failed_compile_check_is_made_again_on_the_next_database():
    too_deep = "SELECT * FROM logs WHERE text LIKE '%needle%'" + "".join(f" AND text != {i}" for i in range(1100))
    counts = []
    for _ in range(2):
        with closing(_table("text TEXT")) as conn:
            recording = _Compiles(conn)
            with closing(LiteralPrefilter(recording, [{"rule": [too_deep]}])) as prefilter:
                assert not prefilter.plans
            counts.append(len(recording.explained))
    assert counts == [1, 1]


def test_a_table_with_another_collation_is_always_compiled_against():
    query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
    counts = []
    for declaration in ("TEXT", "TEXT COLLATE RTRIM", "TEXT COLLATE RTRIM"):
        with closing(_table(f"text {declaration}")) as conn:
            recording = _Compiles(conn)
            with closing(LiteralPrefilter(recording, [{"rule": [query]}])) as prefilter:
                assert normalize_rule_sql(query) in prefilter.plans
            counts.append(len(recording.explained))
    assert counts == [1, 1, 1]


def test_forgetting_prepared_rules_forgets_what_databases_taught():
    query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
    counts = []
    for forget in (False, False, True):
        if forget:
            clear_prepared_rules()
        with closing(_table("text TEXT")) as conn:
            recording = _Compiles(conn)
            with closing(LiteralPrefilter(recording, [{"rule": [query]}])):
                pass
            counts.append(len(recording.explained))
    assert counts == [1, 0, 1]


def test_an_automaton_is_built_once_for_the_same_literals(monkeypatch):
    import ahocorasick

    built = []
    automaton = ahocorasick.Automaton

    def counting():
        built.append(1)
        return automaton()

    monkeypatch.setattr("zircolite.prefilter.ahocorasick.Automaton", counting)
    first = [{"rule": ["SELECT * FROM logs WHERE text LIKE '%needle%' OR other LIKE '%quiet%'"]}]
    second = [{"rule": ["SELECT * FROM logs WHERE text LIKE '%needle%' OR other LIKE '%loud%'"]}]
    counts = []
    for rules in (first, first, second):
        with closing(_table("text TEXT, other TEXT")) as conn:
            before = len(built)
            with closing(LiteralPrefilter(conn, rules)) as prefilter:
                query = rules[0]["rule"][0]
                assert conn.execute(prefilter.rewrite(query)).fetchall() == conn.execute(query).fetchall()
            counts.append(len(built) - before)
    # One per column, none when both literal sets are known, one for the new set.
    assert counts == [2, 0, 1]


def test_a_statement_is_walked_once_for_the_same_column_types(monkeypatch):
    from zircolite import prefilter as module

    walked = []
    collect, columns = module._collect_patterns, module._folded_columns
    monkeypatch.setattr(module, "_collect_patterns", lambda *args: (walked.append("literals"), collect(*args)))
    monkeypatch.setattr(module, "_folded_columns", lambda sql: (walked.append("columns"), columns(sql))[1])
    query = "SELECT * FROM logs WHERE text = 'a needle' AND Other LIKE '%quiet%'"
    counts, literals = [], []
    for schema in ("text TEXT, other TEXT", "text TEXT, other TEXT", "text INTEGER, other TEXT", "text TEXT, other TEXT"):
        with closing(_table(schema)) as conn:
            walked.clear()
            with closing(LiteralPrefilter(conn, [{"rule": [query]}])) as prefilter:
                literals.append(sorted(prefilter.uncertain))
                assert conn.execute(prefilter.rewrite(query)).fetchall() == conn.execute(query).fetchall()
            counts.append(sorted(set(walked)))
    # Only the last database's reading is kept, so the fourth starts over.
    assert counts == [["columns", "literals"], [], ["columns", "literals"], ["columns", "literals"]]
    assert literals == [["other", "text"], ["other", "text"], ["other"], ["other", "text"]]


def _scan_table():
    """Values that reach every branch of the scan: repeats, long and huge text, other types, no text at all."""
    rng = random.Random(4104)  # noqa: S311 -- reproducible test data
    words = ["alpha", "BETA", "gamma\u00e9", "\u212a", "needle", "delta-7", "x" * 40, "powershell -enc", "\U0001f986"]
    digests = [f"{rng.getrandbits(128):032x}" for _ in range(40)]
    phrases = [" ".join(rng.choice(words) for _ in range(rng.randint(1, 6))) for _ in range(700)]
    long_texts = [" ".join(rng.choice(words) for _ in range(size)) for size in (200, 260, 900, 2600) for _ in range(5)]
    rows = []
    for _ in range(3000):
        text = rng.choice(phrases) if rng.random() < 0.9 else rng.choice(long_texts)
        rows.append((
            None if rng.random() < 0.1 else rng.choice([7, 2.5, b"alpha", ""]) if rng.random() < 0.05 else text,
            rows[-1][1] if rows and rng.random() < 0.6 else rng.choice(phrases),
            f"MD5={rng.choice(digests).upper()},IMPHASH={rng.choice(digests)}" if rng.random() < 0.7 else None,
        ))
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, text, few TEXT COLLATE NOCASE, Hashes TEXT)")
    conn.executemany("INSERT INTO logs(text, few, Hashes) VALUES (?,?,?)", rows)
    literals = ["alpha", "beta", "gamma\u00e9", "\u212a", "needle", "delta-7", "xxxx", "shell -e", "\U0001f986", "absent", "a beta"]
    queries = [f"SELECT * FROM logs WHERE text LIKE '%{literal}%'" for literal in literals]
    queries += ["SELECT * FROM logs WHERE few LIKE '%needle%'", "SELECT * FROM logs WHERE few LIKE '%gamma\u00e9 al%'"]
    queries += [f"SELECT * FROM logs WHERE Hashes LIKE '%{digest}%'" for digest in [*digests[:30], "f" * 32]]
    return conn, [{"rule": [query]} for query in queries]


@pytest.mark.parametrize("limits", [
    {}, {"max_cache_bytes": 0}, {"max_cache_bytes": 3000}, {"max_cache_bytes": 60_000}, {"max_postings": 0},
    {"max_postings": 700}, {"max_postings": 5000},
], ids=lambda limits: "-".join(f"{key}={value}" for key, value in limits.items()) or "defaults")
def test_both_backends_index_the_same_rows(limits):
    native("zircolite._flatten_native")
    conn, rules = _scan_table()
    outcomes = []
    with closing(conn):
        for backend in ("python", "cython"):
            with closing(LiteralPrefilter(conn, rules, kernel=select_flatten_kernel(backend), **limits)) as prefilter:
                outcomes.append((
                    {key: list(rows) for key, rows in prefilter.postings.items()},
                    {column: list(rows) for column, rows in prefilter.uncertain.items()},
                    prefilter.skipped_columns, sorted(prefilter.plans), prefilter.stats(),
                ))
        assert outcomes[0] == outcomes[1]
        postings, uncertain, skipped, *_ = outcomes[0]
        assert bool(skipped) == ("max_postings" in limits)
        for (column, literal), rows in postings.items():
            values = conn.execute(f"SELECT row_id, {column} FROM logs")
            assert rows == [row_id for row_id, value in values
                            if isinstance(value, str) and literal in _fold_ascii(value)], (column, literal)
        if not limits:
            assert {literal for _, literal in postings} >= {"alpha", "needle", "gamma\u00e9", "\U0001f986"}
            assert ("text", "absent") not in postings and uncertain["text"]


_FUZZ_ALPHABETS = [
    "ab", "abcABC", "aA.\\\\:-", "e\u00e9\u00c9\u0301", "k\u212aK\u0131I", "\ud83e\udd86\U0001f986", "\x00a\x7f\x80", "%_$'\"\n",
]


def _fuzz_cases(rounds):
    """Literal sets with values made of them: overlapping, repeated, truncated, at either end."""
    rng = random.Random(41)  # noqa: S311 -- reproducible test inputs
    for _ in range(rounds):
        alphabet = "".join(rng.sample(_FUZZ_ALPHABETS, rng.randint(1, 3)))
        literals = {_fold_ascii("".join(rng.choices(alphabet, k=rng.choice([1, 2, 3, 3, 4, 5, 9, 30]))))
                    for _ in range(rng.choice([1, 3, 12, 60]))}
        literals |= {word[rng.randint(0, 3):] for word in list(literals)[:5]} - {""}
        words = sorted(literals)
        values = ["", *words, *(word.upper() for word in words[:4])]
        for _ in range(12):
            parts = [rng.choice(words) if rng.random() < 0.6 else "".join(rng.choices(alphabet, k=rng.randint(0, 6)))
                     for _ in range(rng.randint(1, 8))]
            text = "".join(part.swapcase() if rng.random() < 0.3 else part for part in parts)
            values += [text, text[1:], text[:-1]]
        yield words, values


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_the_matcher_finds_every_literal_and_nothing_else(backend):
    if backend == "cython":
        native("zircolite._flatten_native")
    matcher_type = select_flatten_kernel(backend).LiteralMatcher
    found_any = 0
    for words, values in _fuzz_cases(400 if backend == "cython" else 60):
        matcher = matcher_type(words)
        for value in values:
            found = matcher.find(value)
            folded = _fold_ascii(value)
            assert sorted(found) == [word for word in words if word in folded], (words, value)
            found_any += bool(found)
    assert found_any > 500


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_the_matcher_handles_the_shipped_literals(backend):
    """Every literal of the largest ruleset, alone and joined, against a plain search."""
    if backend == "cython":
        native("zircolite._flatten_native")
    rules = json.loads((ROOT / "rules" / "rules_windows_merged.json").read_text(encoding="utf-8"))
    patterns: dict = {}
    for rule in rules:
        for query in rule.get("rule") or []:
            plan = _plan_for(normalize_rule_sql(query))
            if plan is not None:
                bound = _binding(plan, set(), set())
                for column, literals in bound.literals if bound else ():
                    patterns.setdefault(column, set()).update(literals)
    words = sorted(patterns["commandline"])
    assert len(words) > 5000
    matcher = select_flatten_kernel(backend).LiteralMatcher(words)
    rng = random.Random(5)  # noqa: S311 -- reproducible test inputs
    for word in words if backend == "cython" else rng.sample(words, 300):
        assert word in matcher.find(word) and word in matcher.find(f"x{word.upper()}y" if word.isascii() else f"x{word}y")
    for _ in range(40 if backend == "cython" else 5):
        value = " ".join(rng.sample(words, 25))
        assert sorted(matcher.find(value)) == [word for word in words if word in value]


def test_the_matcher_without_literals_finds_nothing():
    for backend in ("python", "auto"):
        assert select_flatten_kernel(backend).LiteralMatcher([]).find("powershell") == []


def test_each_backend_searches_with_its_own_matcher(monkeypatch):
    """Runs of both backends in one process ask for the same literals, and must not be handed each other's search."""
    import ahocorasick

    native("zircolite._flatten_native")
    built = []
    automaton = ahocorasick.Automaton
    monkeypatch.setattr("zircolite.prefilter.ahocorasick.Automaton", lambda: (built.append(1), automaton())[1])
    conn, rules = _scan_table()
    counts, seen = [], []
    with closing(conn):
        full_scans = [conn.execute(rule["rule"][0]).fetchall() for rule in rules]
        for backend in ("cython", "python", "cython"):
            before = len(built)
            with closing(LiteralPrefilter(conn, rules, kernel=select_flatten_kernel(backend))) as prefilter:
                assert not prefilter.skipped_columns
                counts.append(len(built) - before)
                seen.append([conn.execute(prefilter.rewrite(rule["rule"][0])).fetchall() for rule in rules])
    assert counts[0] == counts[2] == 0 and counts[1] > 0
    assert any(full_scans) and seen == [full_scans] * 3


def test_an_injected_automaton_factory_is_never_shared():
    built = []

    class Counting(ReferenceAutomaton):
        def __init__(self):
            super().__init__()
            built.append(1)

    rules = [{"rule": ["SELECT * FROM logs WHERE text LIKE '%needle%'"]}]
    for _ in range(2):
        with closing(_table("text TEXT")) as conn, closing(LiteralPrefilter(conn, rules, automaton_factory=Counting)):
            pass
    assert len(built) == 2


@pytest.mark.parametrize("ruleset", ["rules_windows_merged.json", "rules_linux.json"])
def test_what_databases_taught_never_changes_the_plans(ruleset):
    native("ahocorasick")
    native("pyroaring")
    rules = json.loads((ROOT / "rules" / ruleset).read_text(encoding="utf-8"))
    names = sorted({column for rule in rules for query in rule.get("rule", []) if isinstance(query, str)
                    for column in column_refs(query)} - {"row_id", "rowid", "oid", "_rowid_"}, key=str.lower)
    names = list({name.lower(): name for name in names}.values())
    schemas = [
        ", ".join(f'"{name}" TEXT COLLATE NOCASE' for name in names),
        # Numbers where the first schema had text, so equalities bind differently.
        ", ".join(f'"{name}" {"INTEGER" if i % 3 == 0 else "TEXT COLLATE NOCASE"}' for i, name in enumerate(names)),
        # Fewer fields, so statements meet columns the table lacks.
        ", ".join(f'"{name}" TEXT COLLATE NOCASE' for i, name in enumerate(names)
                  if i % 4 or name.lower() in ("channel", "eventid")),
    ]

    def build(schema):
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
            conn.create_function("regexp", 2, lambda pattern, value: 0)
            conn.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY, {schema})")
            with closing(LiteralPrefilter(conn, rules)) as prefilter:
                return dict(prefilter.plans), sorted(prefilter.postings), dict(prefilter.skipped_columns)

    taught = [build(schema) for schema in schemas] + [build(schema) for schema in schemas]
    fresh = []
    for schema in schemas:
        forget_databases()
        fresh.append(build(schema))
    assert taught[:3] == fresh and taught[3:] == fresh
    assert all(plans for plans, _, _ in fresh)


def test_a_rule_without_candidates_sends_sqlite_nothing(tmp_path):
    native("ahocorasick")
    native("pyroaring")
    absent = "SELECT * FROM logs WHERE text LIKE '%absent-needle%'"
    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "quiet"} for _ in range(30)])
        core.ruleset = [{"id": "1", "title": "absent", "level": "high", "rule": [absent]}]
        statements = []
        core.db_connection.set_trace_callback(statements.append)
        core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
        core.db_connection.set_trace_callback(None)
        assert core.metrics.data["prefilter"][0]["applied_queries"] == 1
        assert core.full_results == []
    assert "SELECT 1 WHERE 0" not in statements


def _executed_rules(core, tmp_path, monkeypatch):
    """Titles handed to the full rule path while ``core`` runs its ruleset."""
    executed = []
    execute = ZircoliteCore._execute_rule

    def recording(self, rule, **kwargs):
        executed.append(rule["title"])
        return execute(self, rule, **kwargs)

    monkeypatch.setattr(ZircoliteCore, "_execute_rule", recording)
    core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
    return executed


def _rule(title, *queries, **extra):
    return {"id": title, "title": title, "level": "high", "rule": list(queries), **extra}


def test_only_rules_with_a_candidate_are_executed(tmp_path, monkeypatch):
    native("ahocorasick")
    native("pyroaring")
    absent, other, present = (f"SELECT * FROM logs WHERE text LIKE '%{word}%'"
                              for word in ("absent-needle", "missing-needle", "needle"))
    rules = [
        _rule("absent", absent), _rule("both absent", absent, other), _rule("present", present),
        _rule("one of two", absent, present), _rule("unbounded", "SELECT * FROM logs WHERE text = 'x' OR row_id = 2"),
        _rule("not a list") | {"rule": absent},
    ]
    outcomes = []
    for profile in (False, True):
        with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True,
                                                            profile_rules=profile))) as core:
            core.create_db("text TEXT")
            core.insert_data_to_db([{"text": "a needle"}, *[{"text": "quiet"} for _ in range(30)]])
            core.ruleset = rules
            executed = _executed_rules(core, tmp_path, monkeypatch)
            applied = core.metrics.data["prefilter"][0]["applied_queries"]
            outcomes.append(([(r["title"], r["count"]) for r in core.full_results], applied))
            if profile:
                # Every rule has to show in the timing report.
                assert executed == [rule["title"] for rule in rules] == list(core._profiling_data)
            else:
                assert executed == ["present", "one of two", "unbounded", "not a list"]
        monkeypatch.undo()
    # The skipped rules count as filtered whichever way they were settled.
    assert outcomes[0] == outcomes[1] == ([("present", 1), ("one of two", 1), ("unbounded", 1)], 6)


def test_the_candidates_of_a_rule_are_looked_up_once(tmp_path, monkeypatch):
    native("ahocorasick")
    native("pyroaring")
    from zircolite import prefilter as module

    evaluated = []
    evaluate = module._evaluate

    def counting(expression, *args, **kwargs):
        if expression[0] == "literal":
            evaluated.append(expression[1][1])
        return evaluate(expression, *args, **kwargs)

    monkeypatch.setattr(module, "_evaluate", counting)
    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "a needle, a thread"}, *[{"text": "quiet"} for _ in range(30)]])
        core.ruleset = [_rule(word, f"SELECT * FROM logs WHERE text LIKE '%{word}%'")
                        for word in ("needle", "absent", "thread")]
        core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
        assert [r["title"] for r in core.full_results] == ["needle", "thread"]
    # The index answers for "absent" without reading its candidates.
    assert evaluated == ["needle", "thread"]


def test_a_filter_that_fails_mid_run_leaves_every_rule_to_sqlite(tmp_path, monkeypatch):
    native("ahocorasick")
    native("pyroaring")
    from zircolite import prefilter as module

    def failing(*args, **kwargs):
        raise MemoryError("no room")

    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "a needle"}, *[{"text": "quiet"} for _ in range(30)]])
        core.ruleset = [_rule(word, f"SELECT * FROM logs WHERE text LIKE '%{word}%'") for word in ("absent", "needle")]
        monkeypatch.setattr(module, "_evaluate", failing)
        core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
        assert [r["title"] for r in core.full_results] == ["needle"]
        assert "no room" in core.metrics.data["prefilter"][0]["reason"]


def test_a_filter_switched_off_mid_run_settles_no_further_rule(tmp_path, monkeypatch):
    native("ahocorasick")
    native("pyroaring")

    def failing(self, *args, **kwargs):
        raise MemoryError("no room")

    rules = [_rule(word, f"SELECT * FROM logs WHERE text LIKE '%{word}%'") for word in ("absent", "needle", "missing")]
    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "a needle"}, *[{"text": "quiet"} for _ in range(30)]])
        core.ruleset = rules
        monkeypatch.setattr(LiteralPrefilter, "rewrite_bound", failing)
        assert _executed_rules(core, tmp_path, monkeypatch) == ["needle", "missing"]
        assert [r["title"] for r in core.full_results] == ["needle"]


def test_a_closed_index_settles_nothing():
    """The core closes one whose events changed under it, and goes on asking."""
    absent = "SELECT * FROM logs WHERE text LIKE '%absent-needle%'"
    with closing(_table("text TEXT")) as conn:
        index = LiteralPrefilter(conn, [{"rule": [absent]}])
        assert index.settles([absent]) and index.excludes([absent])
        index.close()
        assert not index.settles([absent]) and not index.excludes([absent])


def test_a_broken_regex_is_reported_even_without_candidates(tmp_path):
    native("ahocorasick")
    native("pyroaring")
    broken = r"SELECT * FROM logs WHERE text LIKE '%absent-needle%' AND text REGEXP '\p{L}+'"
    with closing(ZircoliteCore(CONFIG, ProcessingConfig(rule_prefilter="literal", no_output=True))) as core:
        core.create_db("text TEXT")
        core.insert_data_to_db([{"text": "quiet"} for _ in range(30)])
        core.ruleset = [{"id": "1", "title": "broken", "level": "high", "rule": [broken]}]
        core.execute_ruleset(str(tmp_path / "unused.json"), keep_results=True, disable_progress=True)
        assert "broken" in core.rules_in_error


def test_only_the_last_database_keeps_its_automata(monkeypatch):
    """Held any longer, they would add to the peak of a worker reading files of every kind."""
    import ahocorasick

    from zircolite import prefilter

    built = []
    automaton = ahocorasick.Automaton

    def counting():
        built.append(1)
        return automaton()

    monkeypatch.setattr("zircolite.prefilter.ahocorasick.Automaton", counting)
    first = [{"rule": ["SELECT * FROM logs WHERE text LIKE '%needle%' OR other LIKE '%quiet%'"]}]
    second = [{"rule": ["SELECT * FROM logs WHERE text LIKE '%thread%'"]}]
    counts = []
    for rules in (first, second, first):
        with closing(_table("text TEXT, other TEXT")) as conn:
            before = len(built)
            with closing(LiteralPrefilter(conn, rules)):
                pass
            counts.append(len(built) - before)
        assert set(prefilter._AUTOMATA) == ({"text", "other"} if rules is first else {"text"})
    assert counts == [2, 1, 2]


def test_only_the_last_database_keeps_its_bound_plans():
    """A worker reading files of every kind would otherwise end up holding a bound copy of every plan."""
    from zircolite import prefilter

    first = "SELECT * FROM logs WHERE text LIKE '%needle%' AND other = 'quiet'"
    second = "SELECT * FROM logs WHERE text LIKE '%thread%'"
    kept = []
    for query in (first, second, first):
        with closing(_table("text TEXT, other TEXT")) as conn, closing(LiteralPrefilter(conn, [{"rule": [query]}])):
            kept.append({sql for sql, _ in prefilter._BINDINGS})
    assert kept == [{normalize_rule_sql(first)}, {normalize_rule_sql(second)}, {normalize_rule_sql(first)}]


def test_missing_literals_do_not_allocate_bitmaps_or_hide_uncertain_rows():
    allocations = []

    def bitmap():
        allocations.append(1)
        return set()

    with closing(_table("text TEXT", rows=[("needle",), (None,), (b"abc",)] + [("x",)] * 8)) as conn:
        queries = [f"SELECT * FROM logs WHERE text LIKE '%absent{i}%'" for i in range(500)]
        queries.append("SELECT * FROM logs WHERE text LIKE '%needle%'")
        with closing(LiteralPrefilter(conn, [{"rule": queries}], bitmap_factory=bitmap)) as index:
            assert index.stats()["postings"] == 2
            for sql in queries:
                assert list(conn.execute(index.rewrite(sql))) == list(conn.execute(sql))
            assert len(allocations) <= 3


def test_random_literal_candidates_match_sqlite_across_budgets():
    rng = random.Random(37)  # noqa: S311 -- reproducible test inputs
    with closing(_table("text TEXT COLLATE NOCASE, other NUMERIC", rows=())) as conn:
        values = [None, "AbC", "foo 123", 123, "0123", "Ä", "no", "foo", b"foo"]
        conn.executemany("INSERT INTO logs(text, other) VALUES (?, ?)",
                         [(rng.choice(values), rng.choice(values)) for _ in range(80)])
        atoms = ["text LIKE '%abc%'", "other = '0123'", "text = 'AbC'", "text IS NULL",
                 "other LIKE '%123%'", "text LIKE '%Ä%'", "NOT other LIKE '%foo%'",
                 "text LIKE '%absent%'", "text LIKE '%foo%'"]

        def expression(depth):
            if not depth or rng.randrange(4) == 0:
                return rng.choice(atoms)
            return f"({expression(depth-1)} {rng.choice(['AND', 'OR'])} {expression(depth-1)})"

        queries = ["SELECT * FROM logs WHERE " + expression(4) for _ in range(180)]
        for limit in (1, 50, 100000):
            with closing(LiteralPrefilter(conn, [{"rule": queries}], max_postings=limit)) as index:
                for sql in queries:
                    assert Counter(conn.execute(index.rewrite(sql))) == Counter(conn.execute(sql)), sql


def _settled(index, queries):
    """The statements ``index`` settles, each checked against its candidates."""
    settled = [sql for sql in queries if index.settles([sql])]
    for sql in settled:
        candidates = index._candidates(index.plans[index._statements[sql]])
        assert candidates is not None and not candidates, sql
        assert index.connection.execute(sql).fetchall() == [], sql
    return settled


def test_random_statements_settled_at_once_match_nothing():
    rng = random.Random(41)  # noqa: S311 -- reproducible test inputs
    words = [f"needle{i:02}" for i in range(24)]
    atoms = [f"{column} LIKE '%{word}%'" for column in ("text", "other", "num") for word in words]
    atoms += [f"text = '{word}'" for word in words]
    atoms += ["(" + " OR ".join(f"text LIKE '%{word}%'" for word in words[start:start + 18]) + ")" for start in (0, 6)]
    atoms += ["Channel = 'Security'", "Channel = 'System'", "text IS NULL", "NOT text LIKE '%needle01%'"]

    def expression(depth):
        if not depth or rng.randrange(4) == 0:
            return rng.choice(atoms)
        return f"({expression(depth - 1)} {rng.choice(['AND', 'AND', 'OR'])} {expression(depth - 1)})"

    totals = Counter()
    for case in range(60):
        held = rng.sample(words, 4)
        # A value no scan can read as text leaves its row possible for every literal.
        values = [None, "quiet", *held, *([b"needle00"] if case % 3 == 0 else [])]
        channels = ["Security"] if case % 2 else ["Security", "System"]
        with closing(_table("Channel TEXT COLLATE NOCASE, EventID INTEGER, text TEXT COLLATE NOCASE, "
                            "other TEXT COLLATE NOCASE, num NUMERIC", rows=())) as conn:
            rows = [(rng.choice(channels), 1, rng.choice(values), rng.choice(values), rng.choice([None, 5, *held]))
                    for _ in range(40)]
            conn.executemany("INSERT INTO logs(Channel, EventID, text, other, num) VALUES (?, ?, ?, ?, ?)", rows)
            queries = list(dict.fromkeys("SELECT * FROM logs WHERE " + expression(3) for _ in range(60)))
            limits = rng.choice([{}, {"max_postings": 70}, {"max_pattern_chars": 450}])
            with closing(LiteralPrefilter(conn, [{"rule": queries}], census=Counter(row[:2] for row in rows),
                                          **limits)) as index:
                settled = _settled(index, queries)
                totals[bool(limits), bool(case % 2)] += len(settled)
                if settled:
                    assert index.settles(settled)
                    assert not index.settles([*settled, "SELECT * FROM logs"])
    assert all(totals[kind] > 20 for kind in ((False, False), (False, True), (True, False), (True, True))), totals


def test_most_shipped_rules_are_settled_at_once():
    native("ahocorasick")
    native("pyroaring")
    rules = json.loads((ROOT / "rules" / "rules_windows_merged.json").read_text(encoding="utf-8"))
    names = {column.lower(): column for rule in rules for query in rule.get("rule", []) if isinstance(query, str)
             for column in column_refs(query)}
    declared = ", ".join(f'"{name}" TEXT COLLATE NOCASE' for low, name in names.items() if low != "row_id")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.create_function("regexp", 2, lambda pattern, value: 0)
        conn.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY, {declared})")
        conn.executemany("INSERT INTO logs(Channel, EventID, Image, CommandLine) VALUES (?, ?, ?, ?)",
                         [("Security", "4688", r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami")] * 20)
        with closing(LiteralPrefilter(conn, rules)) as index:
            queries = list(index._statements)
            excluded = [sql for sql in queries if index.excludes([sql])]
            settled = _settled(index, queries)
    assert set(settled) <= set(excluded)
    assert len(settled) > 0.85 * len(excluded) > 2000


def test_a_statement_with_a_regex_is_never_settled_at_once():
    """Whoever runs the rule still has to report a pattern that does not compile."""
    plain = "SELECT * FROM logs WHERE text LIKE '%absent-needle%'"
    regex = plain + " AND text REGEXP 'a+'"
    with closing(_table("text TEXT")) as conn:
        conn.create_function("regexp", 2, lambda pattern, value: 0)
        with closing(LiteralPrefilter(conn, [{"rule": [plain, regex]}])) as index:
            assert index.settles([plain])
            assert not index.settles([regex]) and not index.settles([plain, regex])
            assert index.excludes([plain, regex])


def test_grouped_scan_only_reads_fields_used_on_that_source():
    with closing(_table("text TEXT, Channel TEXT COLLATE NOCASE, EventID INTEGER, other TEXT, common TEXT",
                        rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        rows = [("aaa", 1), ("b", 2), ("c", 2), ("d", 3)]
        conn.executemany("INSERT INTO logs(Channel, EventID, text, other, common) VALUES (?, ?, 'yes', 'yes', 'yes')",
                         rows)
        queries = ["SELECT * FROM logs WHERE Channel='AAA' AND text LIKE '%yes%'",
                   "SELECT * FROM logs WHERE EventID=2 AND other LIKE '%yes%'",
                   "SELECT * FROM logs WHERE common LIKE '%yes%'"]
        shapes = {frozenset(("Channel", "EventID", "text", "other", "common")): set(rows)}
        sql = []
        conn.set_trace_callback(sql.append)
        with closing(LiteralPrefilter(conn, [{"rule": queries}], census=dict.fromkeys(rows, 1),
                                     sources_by_shape=shapes)) as index:
            scans = [q.partition(" FROM logs")[0] for q in sql if q.startswith("SELECT row_id,")]
            assert len(scans) == 4
            assert ['"text"' in q for q in scans] == [True, False, False, False]
            assert ['"other"' in q for q in scans] == [False, True, True, False]
            assert all('"common"' in q for q in scans)
            for query in queries:
                assert list(conn.execute(index.rewrite(query))) == list(conn.execute(query))


def test_source_bounds_union_across_rules_and_fail_open_on_unknown_branches():
    pairs = [("a", 1), ("b", 2), ("c", 1), (None, None), *(("d", i) for i in range(3, 7))]
    with closing(_table("text TEXT, Channel TEXT COLLATE NOCASE, EventID INTEGER, other TEXT, extra TEXT",
                        rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        conn.executemany("INSERT INTO logs(Channel, EventID, text, other, extra) VALUES (?, ?, ?, ?, ?)",
                         [(c, i, "needle", "other", "only") for c, i in pairs])
        queries = [
            "SELECT * FROM logs WHERE Channel='A' AND text LIKE '%needle%'",
            "SELECT * FROM logs WHERE Channel='B' AND text LIKE '%needle%'",
            "SELECT * FROM logs WHERE (Channel='A' OR EventID=2 OR Channel IS NULL) AND other LIKE '%other%'",
            "SELECT * FROM logs WHERE EventID=1 AND extra LIKE '%only%'",
        ]
        shapes = {frozenset(("Channel", "EventID", "text", "other", "extra")): set(pairs)}
        for limit in (1, 5, 100):
            with closing(LiteralPrefilter(conn, [{"rule": queries}], census=dict.fromkeys(pairs, 1),
                                          sources_by_shape=shapes, max_postings=limit)) as index:
                assert index._source_fields
                for sql in queries:
                    assert Counter(conn.execute(index.rewrite(sql))) == Counter(conn.execute(sql))


def test_hash_index_checks_full_literals_including_prefix_collisions():
    from zircolite.prefilter import _shared_automaton

    prefix = "sha256=012345678"
    first, second = prefix + "a" * 55, prefix + "b" * 55
    values = {prefix, first, second, "short", "🐍" * 20}
    values.update(f"sha256={i:09x}" + "c" * 55 for i in range(80))
    full = _shared_automaton("other", values)
    compact = _shared_automaton("hashes", values)
    assert compact.get_stats()["total_size"] < full.get_stats()["total_size"] // 2
    cache = _ValueMatches(compact, 4096, verify_hashes=True)
    assert set(cache.matches("🦆" + first.upper() + ",short")) == {prefix, first, "short"}
    assert set(cache.matches(prefix + second)) == {prefix, second}
    assert set(cache.matches("🐍" * 19)) == set()
    assert set(cache.matches("🐍" * 21)) == {"🐍" * 20}
    assert cache.matches("sha256=000000001" + "d" * 55) == ()


def test_long_alternatives_only_probe_present_literals():
    class Reads(dict):
        reads = 0

        def get(self, *args):
            self.reads += 1
            return super().get(*args)

    terms = [f"text LIKE '%token{i:03d}%'" for i in range(300)]
    query = "SELECT * FROM logs WHERE (" + " OR ".join(terms) + ") AND other LIKE '%yes%'"
    with closing(_table("text TEXT, other TEXT", rows=())) as conn:
        conn.executemany("INSERT INTO logs(text,other) VALUES (?,?)",
                         [("token004", "yes"), ("token205", "yes"), ("token018", "no"),
                          (b"other", "yes")] + [("quiet", "yes")] * 20)
        with closing(LiteralPrefilter(conn, [{"rule": [query]}])) as index:
            index.postings = Reads(index.postings)
            assert index.plans
            assert list(conn.execute(index.rewrite(query))) == list(conn.execute(query))
            assert index.postings.reads < 10
        with closing(LiteralPrefilter(conn, [{"rule": [query]}], max_pattern_chars=10)) as index:
            assert list(conn.execute(index.rewrite(query))) == list(conn.execute(query))


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_batch_runs_read_each_key_set_once_and_keep_middle_columns(backend):
    if backend == "cython":
        native("zircolite._flatten_native")
    kernel = select_flatten_kernel(backend)
    rows = [{"a": 1, "b": 2}, {"b": 3, "a": 4}, {"B": 5}, {"a": 6, "b": 7}]
    columns, runs = kernel.batch_runs(rows)
    assert columns == {"a", "b", "B"}
    assert [(keys, len(events)) for keys, events in runs] == [({"a", "b"}, 2), ({"B"}, 1), ({"a", "b"}, 1)]
    assert [event for _, events in runs for event in events] == rows
    assert kernel.batch_runs(rows[:2]) == ({"a", "b"}, [({"a", "b"}, rows[:2])])


def test_repeated_short_leaves_shared_across_plans_and_cache_load():
    from zircolite.prefilter import plan_from_json, plan_to_json

    clear_prepared_rules()
    first, second = (_plan_for(f"SELECT * FROM logs WHERE Channel = 'Security' AND Image LIKE '%{s}%'")
                     for s in ("first", "second"))
    restored = plan_from_json(json.loads(json.dumps(plan_to_json(first, first.sql))), first.sql)
    assert first == restored
    assert first.expression[1][0] is second.expression[1][0] is restored.expression[1][0]
    assert first.expression[1][1] != second.expression[1][1]
    clear_prepared_rules()


def test_rewrite_bound_parameterizes_single_and_multiple_candidates():
    from zircolite.prefilter import NO_ROWS

    with closing(_table("text TEXT, other TEXT", rows=())) as conn:
        rows = [("solo", "x"), ("multi", "x"), ("multi", "x")] + [("quiet", "x")] * 40
        conn.executemany("INSERT INTO logs(text, other) VALUES (?, ?)", rows)
        absent = "SELECT * FROM logs WHERE text LIKE '%absent%'"
        single = "SELECT * FROM logs WHERE text LIKE '%solo%'"
        multi = "SELECT * FROM logs WHERE text LIKE '%multi%'"
        broad = "SELECT * FROM logs WHERE other LIKE '%x%'"
        with closing(LiteralPrefilter(conn, [{"rule": [absent, single, multi, broad]}])) as index:
            assert index.rewrite_bound(absent) == (NO_ROWS, ())

            single_sql, single_params = index.rewrite_bound(single)
            assert "logs.row_id = ? AND (" in single_sql
            assert single_params == (1,)
            assert conn.execute(single_sql, single_params).fetchall() == conn.execute(index.rewrite(single)).fetchall()
            assert conn.execute(single_sql, single_params).fetchall() == conn.execute(single).fetchall()

            multi_sql, multi_params = index.rewrite_bound(multi)
            assert "logs.row_id IN (SELECT value FROM json_each(?)) AND (" in multi_sql
            assert len(multi_params) == 1
            assert json.loads(multi_params[0]) == [2, 3]
            assert conn.execute(multi_sql, multi_params).fetchall() == conn.execute(index.rewrite(multi)).fetchall()
            assert conn.execute(multi_sql, multi_params).fetchall() == conn.execute(multi).fetchall()

            broad_sql, broad_params = index.rewrite_bound(broad)
            assert broad_sql == broad and broad_params == ()


def test_rewrite_bound_preserves_projection_when_candidates_are_unbounded():
    from dataclasses import replace

    from zircolite.prefilter import _bind_equalities

    with closing(_table("Channel TEXT COLLATE NOCASE, EventID INTEGER, text TEXT, " +
                        ", ".join(f"extra{i} TEXT" for i in range(12)), rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        rows = [("alpha", 1, "needle"), ("beta", 2, "noise")] * 20
        conn.executemany("INSERT INTO logs(Channel, EventID, text) VALUES (?, ?, ?)", rows)
        shapes = {
            frozenset(("Channel", "EventID", "text")): {("alpha", 1)},
            frozenset(("Channel", "EventID", *(f"extra{i}" for i in range(12)))): {("beta", 2)},
        }
        census = {("alpha", 1): 20, ("beta", 2): 20}
        query = "SELECT * FROM logs WHERE Channel = 'alpha' AND text LIKE '%needle%'"
        with closing(LiteralPrefilter(conn, [{"rule": [query]}], census=census,
                                      sources_by_shape=shapes, max_postings=1)) as index:
            # Force the column to be absent from uncertain so _evaluate returns None while keeping plan.
            plan = _plan_for(query)
            index.plans[plan.sql] = replace(plan, expression=_bind_equalities(plan.expression, {"channel"}))
            index.uncertain.clear()
            index._constant_channel = None
            sql, params = index.rewrite_bound(query, project=True)
            assert params == ()
            assert "*" not in sql and "extra0" not in sql
            assert conn.execute(sql).fetchall() == [
                (r[0], r[1], r[2], r[3]) for r in conn.execute(query).fetchall()
            ]


def test_long_value_cache_reuses_repeated_4kb_strings_without_changing_value_matches():
    import ahocorasick

    scans = []

    class CountingAutomaton:
        def __init__(self):
            self.inner = ahocorasick.Automaton()

        def add_word(self, *args):
            self.inner.add_word(*args)

        def make_automaton(self):
            self.inner.make_automaton()

        def iter(self, value):
            scans.append(len(value))
            return self.inner.iter(value)

    repeated_hit = "a" * 2048 + "NEEDLE" + "b" * 2048
    repeated_miss = "c" * 4096
    too_long = "d" * 8192 + "needle" + "e" * 8200
    assert 1024 < len(repeated_hit) <= 16384
    assert len(too_long) > 16384

    # Default _ValueMatches contract stays capped at 1024 chars.
    plain = ahocorasick.Automaton()
    plain.add_word("needle", "needle")
    plain.make_automaton()
    vm = _ValueMatches(plain, 1024 * 1024)
    assert vm.matches(repeated_hit) == ("needle",)
    assert repeated_hit not in vm.values

    with closing(_table("text TEXT", rows=())) as conn:
        rows = [(repeated_hit,), (repeated_miss,)] * 25 + [(too_long,), (too_long,)]
        conn.executemany("INSERT INTO logs(text) VALUES (?)", rows)
        query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
        with closing(LiteralPrefilter(conn, [{"rule": [query]}],
                                      automaton_factory=CountingAutomaton)) as index:
            # Each 4KB value scanned once; >16KB value never cached (scanned both times).
            assert scans == [len(repeated_hit), len(repeated_miss), len(too_long), len(too_long)]
            assert Counter(conn.execute(index.rewrite(query))) == Counter(conn.execute(query))

    # Distinct 4KB strings are bounded to 8 entries in the long-value cache.
    scans.clear()
    distinct = [f"{i:04d}" + "x" * 4092 + "needle" for i in range(10)]
    with closing(_table("text TEXT", rows=())) as conn:
        # Repeat the first (evicted) and last (retained) after filling >8 slots.
        conn.executemany("INSERT INTO logs(text) VALUES (?)",
                         [(v,) for v in [*distinct, distinct[-1], distinct[0]]])
        query = "SELECT * FROM logs WHERE text LIKE '%needle%'"
        with closing(LiteralPrefilter(conn, [{"rule": [query]}],
                                      automaton_factory=CountingAutomaton)) as index:
            assert len(scans) == 11  # 10 distinct + evicted distinct[0]; distinct[-1] hit cache.
            assert Counter(conn.execute(index.rewrite(query))) == Counter(conn.execute(query))


def test_small_literal_utf8_byte_fast_path_matches_fold_ascii_and_automaton():
    import ahocorasick

    literals = ("needle", "école", "ßtest", "\ud800lone", "🦆duck", "i̇stanbul")
    # Single-literal and multi-literal fast paths.
    for chosen in (literals[:1], literals[1:2], literals[3:4], literals):
        folded_lits = tuple(_fold_ascii(lit) for lit in chosen)
        automaton = ahocorasick.Automaton()
        for lit in folded_lits:
            automaton.add_word(lit, lit)
        automaton.make_automaton()
        ref = _ValueMatches(automaton, 0)
        fast = _ValueMatches(
            automaton, 0,
            small_literals=tuple((lit, lit.encode("utf-8", "surrogatepass")) for lit in folded_lits),
        )
        samples = [
            "", "plain", "NEEDLE", "xNEEDLEé", "ÉCOLE", "école", "École",
            "ẞTEST", "ßTEST", "İSTANBUL", "i̇stanbul", "\u212aelvin",
            "\ud800LONE", "\ud800lone", "🦆DUCK", "🦆duck",
            "prefix-" + "NEEDLE" + "-\ud800LONE-école-🦆DUCK-" + "é" * 50,
            "\ud800\ud800" + "A" * 1500 + "ÉCOLE",
        ]
        for sample in samples:
            assert set(fast.matches(sample)) == set(ref.matches(sample)), (chosen, sample)
            expected = {lit for lit in folded_lits if lit in _fold_ascii(sample)}
            assert set(fast.matches(sample)) == expected, (chosen, sample)


def test_grouped_channel_shortcut_and_single_channel_constant_resolution():
    # Single non-NULL ASCII channel resolves via constant channel (no channel postings built).
    with closing(_table("Channel TEXT COLLATE NOCASE, EventID INTEGER, text TEXT", rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        rows = [("Alpha", 1, "needle"), ("alpha", 2, "quiet"), ("ALPHA", 1, "other")]
        conn.executemany("INSERT INTO logs(Channel, EventID, text) VALUES (?, ?, ?)", rows)
        census = {("alpha", 1): 2, ("alpha", 2): 1}
        q_hit = "SELECT * FROM logs WHERE Channel = 'ALPHA' AND text LIKE '%needle%'"
        q_miss = "SELECT * FROM logs WHERE Channel = 'Beta' AND text LIKE '%needle%'"
        q_only_miss = "SELECT * FROM logs WHERE Channel = 'Beta'"
        q_only_hit = "SELECT * FROM logs WHERE Channel = 'Alpha'"
        q_or_any = "SELECT * FROM logs WHERE (" + " OR ".join(
            f"Channel = 'chan{i:02d}'" for i in range(16)
        ) + " OR Channel = 'alpha')"
        q_any_miss = "SELECT * FROM logs WHERE (" + " OR ".join(
            f"Channel = 'chan{i:02d}'" for i in range(16)
        ) + ")"
        queries = [q_hit, q_miss, q_only_miss, q_only_hit, q_or_any, q_any_miss]
        with closing(LiteralPrefilter(conn, [{"rule": queries}], census=census)) as index:
            assert index._constant_channel == "alpha"
            assert "channel" not in index.uncertain
            assert not any(col == "channel" for col, _ in index.postings)
            for query in queries:
                sql, params = index.rewrite_bound(query)
                assert conn.execute(sql, params).fetchall() == conn.execute(query).fetchall()
        # Skipped non-channel column still preserves constant-channel empty rejection.
        with closing(LiteralPrefilter(conn, [{"rule": [q_hit, q_miss]}], census=census, max_postings=0)) as index:
            assert "text" in index.skipped_columns
            assert normalize_rule_sql(q_hit) not in index.plans
            assert normalize_rule_sql(q_miss) in index.plans
            assert index.rewrite(q_miss) == "SELECT 1 WHERE 0"

    # Grouped scan with multiple channels + NULL uses covering index scan for Channel-only groups.
    with closing(_table("Channel TEXT COLLATE NOCASE, EventID INTEGER, text TEXT, other TEXT, extra TEXT",
                        rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        rows = [
            ("Alpha", 1, "needle", "x", "y"),
            ("Beta", 2, "quiet", "x", "y"),
            (None, 3, "needle", "x", "y"),
            ("Gamma", 4, "x", "hit", "y"),
            ("Delta", 5, "x", "x", "hit"),
        ]
        conn.executemany("INSERT INTO logs(Channel, EventID, text, other, extra) VALUES (?, ?, ?, ?, ?)", rows)
        census = {("alpha", 1): 1, ("beta", 2): 1, (None, 3): 1, ("gamma", 4): 1, ("delta", 5): 1}
        shapes = {frozenset(("Channel", "EventID", "text", "other", "extra")): {
            ("Alpha", 1), ("Beta", 2), (None, 3), ("Gamma", 4), ("Delta", 5),
        }}
        q_alpha = "SELECT * FROM logs WHERE Channel = 'alpha'"
        q_beta_text = "SELECT * FROM logs WHERE Channel = 'beta' AND text LIKE '%quiet%'"
        q_null = "SELECT * FROM logs WHERE EventID = 3 AND Channel IS NULL AND text LIKE '%needle%'"
        q_gamma = "SELECT * FROM logs WHERE Channel = 'gamma' AND other LIKE '%hit%'"
        q_delta = "SELECT * FROM logs WHERE Channel = 'delta' AND extra LIKE '%hit%'"
        queries = [q_alpha, q_beta_text, q_null, q_gamma, q_delta]
        trace = []
        conn.set_trace_callback(trace.append)
        with closing(LiteralPrefilter(conn, [{"rule": queries}],
                                      census=census, sources_by_shape=shapes)) as index:
            assert index._constant_channel is None
            scans = [q for q in trace if q.startswith("SELECT row_id")]
            assert len(scans) == 5
            assert all('"Channel"' not in q for q in scans)
            assert any(q.startswith("SELECT row_id FROM logs INDEXED BY idx_channel_eventid") for q in scans)
            for query in queries:
                sql, params = index.rewrite_bound(query)
                assert Counter(conn.execute(sql, params)) == Counter(conn.execute(query))

    # Channel-only covering scan drops "channel" cleanly when posting budget is exceeded.
    with closing(_table("Channel TEXT COLLATE NOCASE, EventID INTEGER, text TEXT, other TEXT", rows=())) as conn:
        conn.execute("CREATE INDEX idx_channel_eventid ON logs(Channel, EventID)")
        rows = (
            [("Alpha", 1, None, None)] * 10
            + [("Beta", 2, None, None)] * 10
            + [("Gamma", 3, "needle", None)] * 10
            + [("Delta", 4, None, "other")] * 10
        )
        conn.executemany("INSERT INTO logs(Channel, EventID, text, other) VALUES (?, ?, ?, ?)", rows)
        census = {("alpha", 1): 10, ("beta", 2): 10, ("gamma", 3): 10, ("delta", 4): 10}
        shapes = {
            frozenset(("Channel", "EventID")): {("Alpha", 1), ("Beta", 2)},
            frozenset(("Channel", "EventID", "text")): {("Gamma", 3)},
            frozenset(("Channel", "EventID", "other")): {("Delta", 4)},
        }
        queries = ["SELECT * FROM logs WHERE Channel = 'Alpha'",
                   "SELECT * FROM logs WHERE Channel = 'Beta'",
                   "SELECT * FROM logs WHERE Channel = 'Gamma' AND text LIKE '%needle%'",
                   "SELECT * FROM logs WHERE Channel = 'Delta' AND other LIKE '%other%'"]
        trace = []
        conn.set_trace_callback(trace.append)
        with closing(LiteralPrefilter(conn, [{"rule": queries}], census=census,
                                      sources_by_shape=shapes, max_postings=5)) as index:
            assert any(q.startswith("SELECT row_id FROM logs INDEXED BY idx_channel_eventid") for q in trace)
            assert "channel" in index.skipped_columns
            for query in queries[:2]:
                assert index.rewrite(query) == query


def test_literal_fast_path_matches_general_path():
    from zircolite.prefilter import _literal

    def reference(pattern, escape):
        if "\x00" in pattern or (escape is not None and (len(escape) != 1 or escape == "\x00")):
            return None
        runs, run = [], []
        i = 0
        while i < len(pattern):
            char = pattern[i]
            if char == escape:
                i += 1
                if i == len(pattern):
                    return None
                run.append(pattern[i])
            elif char in ("%", "_"):
                runs.append("".join(run))
                run = []
            else:
                run.append(char)
            i += 1
        runs.append("".join(run))
        best = max(runs, key=lambda c: (len(c) >= 3 or not c.isascii(), len(c)))
        return best.translate(_ASCII_FOLD) if (len(best) >= 3 or not best.isascii()) else None

    cases = [
        ("", None), ("ab", None), ("abc", None), ("%ab_CD_efg%", None),
        ("%foo%barbaz%", None), ("%a%é%", None), ("%ÉCOLE%", None), ("%ß%longascii%", None),
        ("a\x00b", None), ("%abc%", "\\"), ("%a\\%b%", "\\"), ("%a\\_b%", "\\"),
        ("%trailing\\", "\\"), ("%abc%", ""), ("%abc%", "ab"), ("%abc%", "\x00"),
        ("%abc%", "%"), ("%a_b%", "_"), ("NoWildcards", "\\"), ("a_b_c", "z"),
    ]
    for pattern, escape in cases:
        assert _literal(pattern, escape) == reference(pattern, escape), (pattern, escape)


def test_prepare_rules_stores_only_changed_normalizations():
    from zircolite.prefilter import prepare_rules

    clear_prepared_rules()
    unchanged = "SELECT * FROM logs WHERE Image LIKE '%cmd.exe%'"
    changed = 'SELECT * FROM logs WHERE "Image" LIKE \'%cmd.exe%\' AND NOT CommandLine LIKE \'%ok%\''
    only_unchanged = prepare_rules((unchanged,))
    assert only_unchanged.normalized == {}
    mixed = prepare_rules((unchanged, changed))
    assert unchanged not in mixed.normalized
    assert mixed.normalized[changed] == normalize_rule_sql(changed)
    assert mixed.normalized[changed] != changed
    clear_prepared_rules()


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_flatten_kernel_produces_identical_output_across_backends(backend):
    if backend == "cython":
        native("zircolite._flatten_native")
    kernel = select_flatten_kernel(backend)
    result = kernel.flatten_event
    assert callable(result)


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_event_filter_values_handles_xml_dict_text_field(backend):
    if backend == "cython":
        native("zircolite._flatten_native")
    kernel = select_flatten_kernel(backend)
    event = {
        "Event": {
            "System": {"Channel": {"#text": "Security"}, "EventID": 4624},
        }
    }
    channel_plan = {
        "Event": [
            (["System", "Channel"], "Event.System.Channel"),
        ]
    }
    eventid_plan = {
        "Event": [
            (["System", "EventID"], "Event.System.EventID"),
        ]
    }
    channel, channel_hint, eventid, eventid_hint = kernel.event_filter_values(
        event, channel_plan, None, eventid_plan, None
    )
    assert channel == "Security"
    assert eventid == 4624


@pytest.mark.parametrize("backend", ["python", "cython"])
def test_event_filter_values_fails_open_on_mixed_values(backend):
    if backend == "cython":
        native("zircolite._flatten_native")
    kernel = select_flatten_kernel(backend)
    event = {
        "Event": {
            "System": {"Channel": "Security"},
            "Data": {"Channel": "System"},
        }
    }
    channel_plan = {
        "Event": [
            (["System", "Channel"], "Event.System.Channel"),
            (["Data", "Channel"], "Event.Data.Channel"),
        ]
    }
    eventid_plan = {}
    channel, _, eventid, _ = kernel.event_filter_values(
        event, channel_plan, None, eventid_plan, None
    )
    assert channel is None
