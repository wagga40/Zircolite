"""Stage two of a package: spooled parts become Parquet tables and a manifest."""

import dataclasses
import gzip
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import duckdb
import pytest

from tests.package_fixtures import make_logs, open_spool, parquet_rows, read_package
from zircolite import package, package_spool
from zircolite.package import (
    CHUNK_BYTES,
    PACKAGE_FORMAT,
    PackageBuilder,
    RunInfo,
    Viewer,
    check_duckdb,
    find_viewer,
    merge_columns,
    sql_identifier,
    sql_string,
    write_package,
)
from zircolite.package_spool import PackageError, PackageSpool, rule_index

RULES = [
    {"id": "r-0", "title": "Encoded PowerShell", "level": "high", "description": "d",
     "tags": ["attack.execution", "attack.t1059.001"], "falsepositives": "Admins", "filename": "a.yml"},
    {"id": "r-1", "title": "Brute force", "level": "medium", "tags": ["attack.credential-access"],
     "correlation_plan": {"version": 2}},
]
RUN = RunInfo(zircolite_version="9.9.9", mode="per-file", executor="sequential", timestamp_format="iso",
              after="1970-01-01T00:00:00", before="9999-12-12T23:59:59", limit=-1, rules_loaded=2)


@pytest.fixture
def spool(tmp_path):
    return PackageSpool(directory=str(tmp_path / "spool"), time_field="SystemTime", rule_keys=rule_index(RULES))


@pytest.fixture(autouse=True)
def spool_dir(spool):
    import pathlib
    pathlib.Path(spool.directory).mkdir()


def part(spool, number, rows, results=(), *, sources=None, unreadable=(), **options):
    writer = spool.open_part(number, sources or [f"file{number}.evtx"], unreadable=unreadable)
    writer.export_events(make_logs(rows, **options))
    for result in results:
        writer.sink(result)
    return writer.finish()


def build(spool, parts, failed=(), rulesets=RULES, expected_events=None, run=RUN):
    if expected_events is None:
        expected_events = sum(record.events for record in parts)
    return PackageBuilder(spool).build_data(parts=parts, rulesets=rulesets, run=run, failed_sources=list(failed),
                                            expected_events=expected_events)


def table(data, name, tmp_path, sql="SELECT * FROM t"):
    return parquet_rows(data.tables[name].read_bytes(), tmp_path, sql)


def test_optional_explore_index_keeps_chronology_and_pivot_fields(spool, tmp_path):
    records = [part(spool, 0, [
        {"SystemTime": "invalid", "ComputerName": "dc", "EventID": 5},
        {"SystemTime": "2025-01-01T00:00:00Z", "ComputerName": "a", "EventID": 6},
        {"SystemTime": "2025-01-01T00:00:00Z", "ComputerName": "b", "EventID": 7},
        {"SystemTime": "2024-01-01T00:00:00Z", "Message": "detail"},
    ])]
    data = PackageBuilder(spool, explore_index=True).build_data(
        parts=records, rulesets=RULES, run=RUN, failed_sources=[], expected_events=4)
    with duckdb.connect() as db:
        cursor = db.execute("SELECT * FROM read_parquet(?, file_row_number=true) ORDER BY file_row_number",
                            [str(data.tables["explore"])])
        columns = [col[0] for col in cursor.description]
        rows = [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
    assert set(columns) == {"_zl_uid", "_zl_time", "ComputerName", "EventID", "file_row_number"}
    assert [(r["_zl_uid"], r["ComputerName"]) for r in rows] == [(4, None), (2, "a"), (3, "b"), (1, "dc")]
    assert rows[-1]["_zl_time"] is None
    archive = write_package(find_viewer(), data, tmp_path, Path(spool.directory))
    with zipfile.ZipFile(archive) as zipped:
        assert "data/explore.parquet.0000.js" in zipped.namelist()


def test_oversized_optional_explore_index_falls_back_to_events(spool, monkeypatch):
    from zircolite import package

    monkeypatch.setattr(package, "EXPLORE_PARQUET_LIMIT", 1)
    data = PackageBuilder(spool, explore_index=True).build_data(
        parts=[part(spool, 0, [{"Computer": "host"}])], rulesets=RULES, run=RUN,
        failed_sources=[], expected_events=1)
    assert "explore" not in data.tables
    assert "events" in data.tables
    assert any("Explore index" in warning for warning in data.manifest["warnings"])


def test_build_reads_mixed_spool_compression(spool, tmp_path):
    suffixes = ["", ".gz"] + ([".zst"] if package_spool._zstd is not None else [])
    records = [part(spool, index, [{"A": f"value {index}"}]) for index in range(len(suffixes))]
    for record, suffix in zip(records, suffixes, strict=True):
        source = Path(record.event_files[0])
        with open_spool(str(source)) as handle:
            raw = handle.read()
        target = source.with_name(f"mixed-{record.part}.ndjson{suffix}")
        if suffix == ".gz":
            raw = gzip.compress(raw)
        elif suffix == ".zst":
            raw = package_spool._zstd.compress(raw)
        target.write_bytes(raw)
        record.event_files = [str(target)]

    data = build(spool, records)

    assert table(data, "events", tmp_path, 'SELECT _zl_uid, A FROM t ORDER BY _zl_uid')[1] == [
        ((index << 32) + 1, f"value {index}") for index in range(len(suffixes))]


@pytest.mark.parametrize("cpus,available,want", [(4, 4 << 30, (4, "2GB")),
                                               (2, 25 << 30, (2, "12GB")),
                                               (16, 128 << 30, (4, "32GB")),
                                               (1, 8 << 30, (1, "2GB")),
                                               (4, (4 << 30) - 1, (1, "2GB"))])
def test_build_selects_bounded_resources(spool, monkeypatch, cpus, available, want):
    monkeypatch.setattr("os.cpu_count", lambda: cpus)
    monkeypatch.setattr("psutil.virtual_memory", lambda: SimpleNamespace(available=available))
    connect = duckdb.connect
    settings = []
    def capture(*args, **kwargs):
        settings.append(kwargs["config"])
        return connect(*args, **kwargs)
    monkeypatch.setattr(duckdb, "connect", capture)

    data = build(spool, [])

    assert data.manifest["totals"]["events"] == 0
    assert (settings[0]["threads"], settings[0]["memory_limit"]) == want


@pytest.fixture
def cgroup(cgroup_tree, monkeypatch):
    monkeypatch.setattr(package.os, "cpu_count", lambda: 4)
    monkeypatch.setattr(package.psutil, "virtual_memory", lambda: SimpleNamespace(available=40 << 30))
    return cgroup_tree


def test_writer_uses_lowest_available_memory_among_host_and_cgroup_ancestors(cgroup, monkeypatch):
    parent = cgroup / "parent"
    child = parent / "child"
    (cgroup / "memory.max").write_text("max\n")
    (parent / "memory.max").write_text(str(16 << 30))
    (parent / "memory.current").write_text(str(8 << 30))
    (parent / "memory.stat").write_text(f"file {7 << 30}\ninactive_file {4 << 30}\n")
    (child / "memory.max").write_text(str(24 << 30))
    (child / "memory.current").write_text(str(2 << 30))

    assert package._duckdb_settings()["memory_limit"] == "6GB"
    monkeypatch.setattr(package.psutil, "virtual_memory", lambda: SimpleNamespace(available=8 << 30))
    assert package._duckdb_settings()["memory_limit"] == "4GB"


def test_writer_counts_active_page_cache_as_reclaimable(cgroup):
    # Files read twice sit on the active list, and the kernel still reclaims them.
    child = cgroup / "parent" / "child"
    (child / "memory.max").write_text(str(3 << 30))
    (child / "memory.current").write_text(str(3 << 30))
    (child / "memory.stat").write_text(f"active_file {2 << 30}\ninactive_file 0\n")
    assert package._duckdb_settings()["memory_limit"] == "1024MiB"


@pytest.mark.parametrize("limit,current,stat,want", [
    (str(16 << 30), str(6 << 30), "inactive_file malformed", (4, "5GB")),
    (str(16 << 30), str(6 << 30), None, (4, "5GB")),
    (str(8 << 30), str(6 << 30), None, (1, "1024MiB")),
    (str(8 << 30), str(9 << 30), None, (1, "128MiB")),
    (str(8 << 30), str(2 << 30), f"inactive_file {30 << 30}", (4, "4GB")),
    ("max", str(8 << 30), None, (4, "20GB")),
    ("malformed", str(8 << 30), None, (4, "20GB")),
    (str(8 << 30), "malformed", None, (4, "20GB")),
    (None, None, None, (4, "20GB")),
])
def test_writer_handles_partial_cgroup_counters(cgroup, limit, current, stat, want):
    for name, value in (("memory.max", limit), ("memory.current", current), ("memory.stat", stat)):
        if value is not None:
            (cgroup / name).write_text(value)
    settings = package._duckdb_settings()
    assert (settings["threads"], settings["memory_limit"]) == want


@pytest.mark.parametrize("columns,expected", [(4, 20000), (169, 20000), (390, 10000), (2004, 2048)])
def test_row_groups_bound_wide_schema_buffers(columns, expected):
    assert package.row_group_size(columns) == expected


def test_wide_build_applies_its_row_group_size_to_every_table(spool, monkeypatch):
    copies = []
    copy = package._copy
    def capture(connection, query, target, group_size=20000):
        copies.append((target.stem, group_size))
        return copy(connection, query, target, group_size)
    monkeypatch.setattr(package, "_copy", capture)

    build(spool, [part(spool, 0, [{f"field_{n}": "value" for n in range(386)}])])
    build(spool, [part(spool, 1, [{"one": "value"}])])

    names = ["events", "rules", "hits", "alerts", "alert_events", "text"]
    assert copies == [(name, 10000) for name in names] + [(name, 20000) for name in names]


def test_unknown_available_memory_uses_one_thread(monkeypatch):
    def unavailable():
        raise OSError("memory statistics unavailable")
    monkeypatch.setattr(package.psutil, "virtual_memory", unavailable)
    assert package._duckdb_settings()["threads"] == 1


class TestDuckdb:
    def test_this_build_has_what_packages_need(self):
        check_duckdb()

    def test_a_missing_extension_is_refused(self, monkeypatch):
        monkeypatch.setattr(package, "REQUIRED_EXTENSIONS", ("json", "no_such_extension"))

        with pytest.raises(PackageError, match="no_such_extension"):
            check_duckdb()

    def test_a_copy_installed_by_another_duckdb_client_is_accepted(self, monkeypatch, tmp_path):
        # A second extension in the same directory proves DuckDB can see the
        # installed files even when it reports JSON's built-in copy first.
        connection = duckdb.connect()
        version, = connection.execute("SELECT library_version FROM pragma_version()").fetchone()
        platform, = connection.execute("PRAGMA platform").fetchone()
        connection.close()
        extensions = tmp_path / version / platform
        extensions.mkdir(parents=True)
        (extensions / "json.duckdb_extension").touch()
        marker = extensions / "local_marker.duckdb_extension"
        marker.touch()
        connect = duckdb.connect

        def with_installed_copy(database=":memory:", read_only=False, config=None):
            return connect(database, read_only=read_only,
                           config={**(config or {}), "extension_directory": str(tmp_path)})

        monkeypatch.setattr(package.duckdb, "connect", with_installed_copy)
        connection = package.duckdb.connect(config={"autoload_known_extensions": False})
        installed_path, loaded = connection.execute(
            "SELECT install_path, loaded FROM duckdb_extensions() WHERE extension_name = 'local_marker'").fetchone()
        connection.close()
        assert Path(installed_path) == marker and not loaded

        check_duckdb()
        monkeypatch.setattr(package, "REQUIRED_EXTENSIONS", ("json", "local_marker"))
        with pytest.raises(PackageError, match="local_marker"):
            check_duckdb()

    def test_a_frozen_build_is_not_told_to_reinstall_duckdb(self, monkeypatch):
        monkeypatch.setattr(package, "REQUIRED_EXTENSIONS", ("no_such_extension",))
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        with pytest.raises(PackageError) as refused:
            check_duckdb()
        assert "PyPI" not in str(refused.value)

    @pytest.mark.parametrize("text", ["plain", "it's", "back\\slash", 'dou"ble', "semi;colon -- x", "Ä ä 😀"])
    def test_literals_and_identifiers_round_trip(self, text):
        connection = duckdb.connect()
        assert connection.execute(f"SELECT {sql_string(text)} AS {sql_identifier(text)}").fetchone()[0] == text
        assert connection.execute(f"SELECT {sql_string(text)} AS {sql_identifier(text)}").description[0][0] == text


class TestEvents:
    def test_events_round_trip_with_their_identity_and_time(self, spool, tmp_path):
        parts = [
            part(spool, 0, [{"SystemTime": "2021-06-03T06:36:55Z", "Computer": "a"}]),
            part(spool, 7, [{"SystemTime": "2021-06-03T06:36:56Z", "Computer": "b"}, {"Computer": "c"}]),
        ]

        data = build(spool, parts)

        columns, rows = table(data, "events", tmp_path, "SELECT _zl_uid, _zl_part, _zl_time, Computer FROM t ORDER BY _zl_uid")
        assert [row[0] for row in rows] == [1, (7 << 32) + 1, (7 << 32) + 2]
        assert [row[3] for row in rows] == ["a", "b", "c"]
        assert str(rows[0][2]) == "2021-06-03 06:36:55" and rows[2][2] is None
        assert data.manifest["totals"]["events"] == 3

    def test_column_types_follow_what_the_values_were(self, spool, tmp_path):
        parts = [part(spool, 0, [{"Num": 6, "Mixed": 6, "Real": 1.5, "Big": 9007199254740993},
                                 {"Num": 7, "Mixed": "six", "Real": 2.5, "Big": 1}],
                      types={"Num": "", "Mixed": "", "Real": "", "Big": ""})]

        data = build(spool, parts)

        _, described = table(data, "events", tmp_path, "SELECT column_name, column_type FROM (DESCRIBE t)")
        types = dict(described)
        assert (types["Num"], types["Mixed"], types["Real"], types["Big"]) == ("BIGINT", "VARCHAR", "DOUBLE", "BIGINT")
        _, rows = table(data, "events", tmp_path, "SELECT Mixed, Big FROM t ORDER BY _zl_uid")
        assert rows == [("6", 9007199254740993), ("six", 1)]

    def test_canonical_name_is_the_lowest_parts_spelling_and_parts_keep_theirs(self, spool, tmp_path):
        parts = [part(spool, 1, [{"ProcessID": "2"}]), part(spool, 0, [{"ProcessId": "1"}])]

        data = build(spool, parts)

        columns, rows = table(data, "events", tmp_path, "SELECT * EXCLUDE (_zl_uid, _zl_part, _zl_time, _zl_spelling) FROM t ORDER BY _zl_uid")
        assert columns == ["ProcessId"] and rows == [("1",), ("2",)]
        spellings = {p["part"]: p["spellings"] for p in data.manifest["parts"]}
        assert spellings == {0: {}, 1: {"processid": "ProcessID"}}

    def test_the_time_column_takes_the_time_field_name(self, spool, tmp_path):
        data = build(spool, [part(spool, 0, [{"systemtime": "2021-06-03T06:36:55Z"}])])

        assert [c["name"] for c in data.manifest["columns"]] == ["SystemTime"]
        assert data.manifest["parts"][0]["spellings"] == {}

    def test_hostile_column_names_survive(self, spool, tmp_path):
        names = ["it's", 'dou"ble', "back\\slash", "semi;colon", "with space", "Ä", "ä"]
        data = build(spool, [part(spool, 0, [dict.fromkeys(names, "v")])])

        columns, _ = table(data, "events", tmp_path)
        assert columns[4:] == names

    def test_empty_run_builds_empty_tables(self, spool, tmp_path):
        data = build(spool, [])

        for name in package.DATA_TABLES:
            assert table(data, name, tmp_path, "SELECT count(*) FROM t")[1] == [(0,)]
        assert table(data, "events", tmp_path)[0] == ["_zl_uid", "_zl_part", "_zl_time", "_zl_spelling"]
        assert data.manifest["totals"] == {"events": 0, "parts": 0, "rules_matched": 0, "hits": 0, "alerts": 0}

    def test_a_part_number_spooled_twice_is_refused(self, spool):
        parts = [part(spool, 0, [{"A": "1"}]), part(spool, 1, [{"A": "2"}]), part(spool, 1, [{"A": "3"}])]

        with pytest.raises(PackageError, match="part 1"):
            build(spool, parts)

    def test_a_package_that_misses_ingested_events_is_refused(self, spool):
        parts = [part(spool, 0, [{"A": "1"}, {"A": "2"}])]

        with pytest.raises(PackageError, match="2 events where the run ingested 3"):
            build(spool, parts, expected_events=3)

    def test_too_many_events_for_a_browser_is_refused(self, spool, monkeypatch):
        monkeypatch.setattr(package, "EVENTS_PARQUET_LIMIT", 10)

        with pytest.raises(PackageError, match="--after"):
            build(spool, [part(spool, 0, [{"A": "x"}])])


class TestDetections:
    def test_rules_hits_and_alerts(self, spool, tmp_path):
        alert = {"alert_id": "a1", "group_keys": {"Host": "h"}, "occurrence_time": 1622700000,
                 "window_start": 1622699000, "window_end": 1622700000, "metric_name": "event_count",
                 "metric_value": 2, "event_count": 2, "event_ids": ["0:1", "0:2"], "child_alert_ids": [],
                 "evidence": [{"event_id": "0:1", "source_table": "logs", "event": {}},
                              {"event_id": "0:2", "source_table": "logs", "event": {}}]}
        parts = [
            part(spool, 0, [{"A": "1"}, {"A": "2"}], results=[
                {"id": "r-0", "title": "Encoded PowerShell", "count": 2, "matches": [{"row_id": 1}, {"row_id": 1}]},
                {"id": "r-1", "title": "Brute force", "result_type": "correlation", "count": 1,
                 "alert_count": 1, "event_count": 2, "matches": [alert]},
            ]),
            part(spool, 1, [{"A": "3"}], results=[
                {"id": "r-0", "title": "Encoded PowerShell", "count": 1, "matches": [{"row_id": 1}, {"X": 1}]},
            ]),
        ]

        data = build(spool, parts)

        _, rules = table(data, "rules", tmp_path, "SELECT rule_idx, level_rank, falsepositives, tactics, techniques, result_type, count, linked, unlinked FROM t ORDER BY rule_idx")
        assert rules == [
            (0, 3, ["Admins"], ["execution"], ["T1059.001"], "match", 3, 3, 1),
            (1, 2, [], ["credential-access"], [], "correlation", 1, 0, 0),
        ]
        _, hits = table(data, "hits", tmp_path, "SELECT * FROM t")
        assert hits == [(0, 1), (0, (1 << 32) + 1), (1, 1), (1, 2)]
        _, alerts = table(data, "alerts", tmp_path, "SELECT alert_idx, rule_idx, alert_id, group_keys, event_count FROM t")
        assert alerts == [(0, 1, "a1", '{"Host":"h"}', 2)]
        _, links = table(data, "alert_events", tmp_path, "SELECT * FROM t")
        assert links == [(0, 1, 1), (0, 2, 2)]
        assert data.manifest["totals"] == {"events": 3, "parts": 2, "rules_matched": 2, "hits": 4, "alerts": 1}


    def test_variants_sharing_an_id_keep_their_own_title_and_hits(self, spool, tmp_path):
        # rules_windows_merged.json ships most rules twice under one id, as "- Sysmon" and "- Generic".
        rulesets = [
            {"id": "b-1", "title": "BOINC - Sysmon", "level": "medium", "filename": "boinc.yml"},
            {"id": "b-1", "title": "BOINC - Generic", "level": "medium", "filename": "boinc.yml"},
            {"id": "c-1", "title": "Other", "level": "low"},
        ]
        variants = PackageSpool(directory=spool.directory, time_field="SystemTime", rule_keys=rule_index(rulesets))
        generic = {"id": "b-1", "title": "BOINC - Generic", "count": 1, "matches": [{"row_id": 2}]}
        parts = [part(variants, 0, [{"A": "1"}, {"A": "2"}], results=[generic])]

        data = build(variants, parts, rulesets=rulesets)

        _, rules = table(data, "rules", tmp_path, "SELECT rule_idx, key, title, count FROM t")
        assert rules == [(1, "b-1", "BOINC - Generic", 1)]
        _, hits = table(data, "hits", tmp_path, "SELECT * FROM t")
        assert hits == [(1, 2)]
        assert data.manifest["totals"]["rules_matched"] == 1

    def test_rules_matched_counts_each_key_once(self, spool, tmp_path):
        rulesets = [{"id": "b-1", "title": "BOINC - Sysmon"}, {"id": "b-1", "title": "BOINC - Generic"},
                    {"id": "c-1", "title": "Other"}]
        variants = PackageSpool(directory=spool.directory, time_field="SystemTime", rule_keys=rule_index(rulesets))
        results = [{"id": "b-1", "title": "BOINC - Sysmon", "count": 1, "matches": [{"row_id": 1}]},
                   {"id": "b-1", "title": "BOINC - Generic", "count": 1, "matches": [{"row_id": 1}]},
                   {"id": "c-1", "title": "Other", "count": 1, "matches": [{"row_id": 1}]}]

        data = build(variants, [part(variants, 0, [{"A": "1"}], results=results)], rulesets=rulesets)

        _, rules = table(data, "rules", tmp_path, "SELECT rule_idx, key, title FROM t ORDER BY rule_idx")
        assert rules == [(0, "b-1", "BOINC - Sysmon"), (1, "b-1", "BOINC - Generic"), (2, "c-1", "Other")]
        assert data.manifest["totals"]["rules_matched"] == 2
        assert data.manifest["totals"]["hits"] == 3


class TestManifest:
    def test_families_columns_and_warnings(self, spool):
        parts = [
            part(spool, 0, [{"Channel": "Security", "EventID": "4624", "TargetUserName": "bob",
                             "SystemTime": "bad"}],
                 results=[{"id": "r-0", "title": "Encoded PowerShell", "count": 1, "matches": [{"N": 1}]}]),
            part(spool, 1, [{"Channel": "Security", "EventID": "4624", "IpAddress": "1.2.3.4"}]),
        ]

        manifest = build(spool, parts, failed=["broken.evtx"]).manifest

        assert manifest["format"] == PACKAGE_FORMAT and manifest["zircolite"] == "9.9.9"
        assert manifest["families"] == [{"channel": "Security", "eventid": "4624",
                                         "columns": ["Channel", "EventID", "IpAddress", "SystemTime", "TargetUserName"]}]
        assert manifest["failed_sources"] == ["broken.evtx"]
        assert manifest["tactics"][6:8] == ["stealth", "defense-impairment"]
        warnings = " ".join(manifest["warnings"])
        assert "1 event(s) have a SystemTime value that is not a time" in warnings
        assert "1 input(s) have no SystemTime field" in warnings
        assert "1 match(es) from custom SQL rules" in warnings
        assert "1 input(s) failed to process" in warnings

    def test_events_without_a_time_are_warned_about_once(self, spool):
        parts = [
            part(spool, 0, [{"SystemTime": "2021-06-03T06:36:55Z"}, {"A": "x"}, {"A": "y"}]),
            part(spool, 1, [{"A": "z"}]),
        ]

        warnings = build(spool, parts).manifest["warnings"]

        assert "2 event(s) have no SystemTime value; they are kept but have no place on the timeline" in warnings
        assert "1 input(s) have no SystemTime field, so their events have no time: file1.evtx" in warnings
        assert len(warnings) == 2

    def test_inputs_read_in_part_mark_their_part_partial(self, spool):
        parts = [
            part(spool, 0, [{"A": "1"}]),
            part(spool, 1, [{"A": "2"}], sources=["b.json", "c.json", "d.json", "e.json"],
                 unreadable=["b.json", "c.json", "d.json", "e.json"]),
        ]

        manifest = build(spool, parts).manifest

        assert [(p["status"], p["unreadable"]) for p in manifest["parts"]] == [
            ("complete", []), ("partial", ["b.json", "c.json", "d.json", "e.json"])]
        assert manifest["failed_sources"] == []
        assert ("4 input(s) could be read only in part or not at all: b.json, c.json, d.json ..."
                in manifest["warnings"])

    def test_a_limit_says_which_rules_it_left_out(self, spool):
        parts = [part(spool, 0, [{"SystemTime": "2021-06-03T06:36:55Z"}])]

        warnings = build(spool, parts, run=dataclasses.replace(RUN, limit=5)).manifest["warnings"]

        assert warnings == ["--limit 5: rules matching more than 5 events per database (alerts, for a correlation "
                            "rule) are left out, as they are from the detections output"]

    @pytest.mark.parametrize(("after", "before"), [
        ("2021-06-01T00:00:00", "9999-12-12T23:59:59"),
        ("1970-01-01T00:00:00", "2021-06-30T23:59:59"),
        ("2021-06-01T00:00:00", "2021-06-30T23:59:59"),
    ])
    def test_time_bounds_say_which_events_were_read(self, spool, after, before):
        parts = [part(spool, 0, [{"SystemTime": "2021-06-03T06:36:55Z"}])]

        run = dataclasses.replace(RUN, after=after, before=before)
        warnings = build(spool, parts, run=run).manifest["warnings"]

        assert warnings == [f"--after/--before: only events from {after} to {before} were read; "
                            "events without a readable time were kept"]

    @pytest.mark.parametrize("bounds", [{}, {"after": None, "before": None}])
    def test_a_run_that_was_not_narrowed_says_nothing_about_it(self, spool, bounds):
        parts = [part(spool, 0, [{"SystemTime": "2021-06-03T06:36:55Z"}])]

        warnings = build(spool, parts, run=dataclasses.replace(RUN, **bounds)).manifest["warnings"]

        assert warnings == []

    def test_merge_columns_ors_masks_and_sums_counts(self, spool):
        parts = [part(spool, 0, [{"N": 1}], types={"N": ""}), part(spool, 1, [{"n": "x"}, {"n": "y"}])]

        (column,) = merge_columns(parts, "SystemTime")

        assert (column.name, column.mask, column.count, column.sql_type) == ("N", 5, 3, "VARCHAR")


def fake_viewer(tmp_path, *, data_format=1, drop=None):
    directory = tmp_path / "gui" / "viewer"
    directory.mkdir(parents=True)
    copy, wrap = ["index.html", "app.js"], ["engine.wasm.gz"]
    for name in copy + wrap:
        if name != drop:
            (directory / name).write_bytes(name.encode() * 3)
    (directory / "viewer.json").write_text(json.dumps(
        {"data_format": data_format, "version": "0.0.1", "copy": copy, "wrap": wrap}), encoding="utf-8")
    return directory


class TestFindViewer:
    def test_the_shipped_viewer_is_complete(self):
        viewer = find_viewer()

        assert "index.html" in viewer.copy
        assert viewer.wrap == ("duckdb-eh.wasm.gz", "duckdb-browser-eh.worker.js.gz", "parquet.duckdb_extension.wasm.gz")

    def test_a_missing_file_is_refused(self, tmp_path, monkeypatch):
        directory = fake_viewer(tmp_path, drop="app.js")
        monkeypatch.setattr(package, "bundled_asset", lambda *parts: directory / parts[-1])

        with pytest.raises(PackageError, match=r"app\.js"):
            find_viewer()

    def test_another_package_format_is_refused(self, tmp_path, monkeypatch):
        directory = fake_viewer(tmp_path, data_format=99)
        monkeypatch.setattr(package, "bundled_asset", lambda *parts: directory / parts[-1])

        with pytest.raises(PackageError, match="format 99"):
            find_viewer()


class TestZip:
    def data(self, spool):
        return build(spool, [part(spool, 0, [{"Computer": "a"}, {"Computer": "b"}])])

    def viewer(self, tmp_path):
        directory = fake_viewer(tmp_path)
        return Viewer(directory, "0.0.1", ("index.html", "app.js"), ("engine.wasm.gz",))

    def test_every_file_reassembles_and_matches_its_digest(self, spool, tmp_path, monkeypatch):
        monkeypatch.setattr(package, "CHUNK_BYTES", 6)
        destination = tmp_path / "out"
        destination.mkdir()

        target = write_package(self.viewer(tmp_path), self.data(spool), destination, tmp_path)

        manifest, files = read_package(target)
        assert [entry["name"] for entry in manifest["files"]] == [
            "engine.wasm.gz", *(f"{t}.parquet" for t in package.DATA_TABLES), "text.parquet"]
        assert [entry["kind"] for entry in manifest["files"]][-1] == "index"
        for entry in manifest["files"]:
            assert hashlib.sha256(files[entry["name"]]).hexdigest() == entry["sha256"]
            assert len(files[entry["name"]]) == entry["bytes"]
        assert len(manifest["files"][0]["chunks"]) == 7  # 42 bytes in 6-byte chunks
        with zipfile.ZipFile(target) as archive:
            names = set(archive.namelist())
        assert {"index.html", "app.js", "README.txt", "data/manifest.js"} <= names
        assert manifest["totals"]["events"] == 2
        assert manifest["viewer"] == "0.0.1"

    def test_chunk_size_keeps_base64_unpadded_until_the_end(self):
        assert CHUNK_BYTES % 3 == 0

    def test_an_existing_package_is_never_overwritten(self, spool, tmp_path, monkeypatch):
        destination = tmp_path / "out"
        destination.mkdir()
        (destination / "zircolite-package-AAAA.zip").write_bytes(b"keep")
        suffixes = iter(["AAAA", "BBBB"])
        monkeypatch.setattr(package, "random_suffix", lambda length=4: next(suffixes))

        target = write_package(self.viewer(tmp_path), self.data(spool), destination, tmp_path)

        assert target.name == "zircolite-package-BBBB.zip"
        assert (destination / "zircolite-package-AAAA.zip").read_bytes() == b"keep"

    def test_a_failed_write_leaves_no_package(self, spool, tmp_path, monkeypatch):
        destination = tmp_path / "out"
        destination.mkdir()

        def broken(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(package, "_wrap", broken)
        with pytest.raises(OSError):
            write_package(self.viewer(tmp_path), self.data(spool), destination, tmp_path)

        assert list(destination.iterdir()) == []

    def test_build_writes_a_package_with_the_shipped_viewer(self, spool, tmp_path):
        destination = tmp_path / "out"
        destination.mkdir()
        builder = PackageBuilder(spool)

        target = builder.build(viewer=find_viewer(), parts=[part(spool, 0, [{"A": "1"}])], rulesets=RULES,
                               run=RUN, failed_sources=[], expected_events=1, destination=destination)

        manifest, files = read_package(target)
        assert {"duckdb-eh.wasm.gz", "parquet.duckdb_extension.wasm.gz", "events.parquet"} <= set(files)
        assert manifest["totals"]["events"] == 1
        assert manifest["viewer"] == find_viewer().version != ""


    def test_build_reports_each_step_and_the_bytes_zipped(self, spool, tmp_path, monkeypatch):
        class Recorder:
            def __init__(self):
                self.calls = []

            def __call__(self, phase, done=0, total=0, **_):
                self.calls.append((phase, done, total))

            def clear(self):
                pass

        statements = []
        execute = duckdb.DuckDBPyConnection.execute
        monkeypatch.setattr(duckdb.DuckDBPyConnection, "execute",
                            lambda self, query, *args: statements.append(query) or execute(self, query, *args))
        destination = tmp_path / "out"
        destination.mkdir()
        recorder = Recorder()

        PackageBuilder(spool).build(viewer=find_viewer(), parts=[part(spool, 0, [{"A": str(n)} for n in range(50)])],
                                    rulesets=RULES, run=RUN, failed_sources=[], expected_events=50,
                                    destination=destination, progress=recorder)

        phases = list(dict.fromkeys(phase for phase, _, _ in recorder.calls))
        assert phases == ["Writing the events", "Writing the detections", "Writing the full-text index",
                          "Writing the package"]
        assert recorder.calls[-1][1] == recorder.calls[-1][2] > 0
        assert "SET enable_progress_bar_print = false" in statements, "duckdb must not draw its own bar"


class TestTextIndex:
    def test_holds_each_events_values_lowercased_in_event_order(self, spool, tmp_path):
        parts = [part(spool, 0, [{"Computer": "DC01", "CommandLine": "PowerShell -Enc AAA"}, {"Computer": "ws02"}]),
                 part(spool, 3, [{"EventID": 4624}])]

        data = build(spool, parts)

        _, rows = table(data, "text", tmp_path, "SELECT _zl_uid, _zl_text FROM t")
        assert [row[0] for row in rows] == [1, 2, (3 << 32) + 1]
        # chr(31) keeps a phrase from matching across two fields, as the viewer's scan does.
        assert sorted(rows[0][1].split("\x1f")) == ["dc01", "powershell -enc aaa"]
        assert rows[1][1] == "ws02"
        assert rows[2][1] == "4624"

    def test_is_left_out_with_a_warning_when_too_large(self, spool, tmp_path, monkeypatch):
        monkeypatch.setattr(package, "TEXT_PARQUET_LIMIT", 1)

        data = build(spool, [part(spool, 0, [{"Computer": "a"}])])

        assert "text" not in data.tables
        assert not (tmp_path / "spool" / "build" / "text.parquet").exists()
        assert any(warning.startswith("Full-text search reads every field of every event")
                   and "scans the events instead" in warning for warning in data.manifest["warnings"])
        directory = fake_viewer(tmp_path)
        viewer = Viewer(directory, "0.0.1", ("index.html", "app.js"), ("engine.wasm.gz",))
        destination = tmp_path / "out"
        destination.mkdir()
        target = write_package(viewer, data, destination, tmp_path)
        manifest, _ = read_package(target)
        assert "text.parquet" not in [entry["name"] for entry in manifest["files"]]
        with zipfile.ZipFile(target) as archive:
            assert not [name for name in archive.namelist() if name.startswith("data/text.parquet")]

    def test_an_oversized_events_file_fails_before_any_index_work(self, spool, monkeypatch):
        monkeypatch.setattr(package, "EVENTS_PARQUET_LIMIT", 10)

        def unexpected(*args, **kwargs):
            raise AssertionError("the index was written")

        monkeypatch.setattr(package, "write_text", unexpected)

        with pytest.raises(PackageError, match="the events take"):
            build(spool, [part(spool, 0, [{"Computer": "a"}])])


class TestTask2BOptimizations:
    def test_parallel_raw_deflate_zip_passes_testzip_and_unzip_and_is_deterministic(self, spool, tmp_path, monkeypatch):
        import shutil
        import subprocess
        import time

        monkeypatch.setattr(package, "CHUNK_BYTES", 96)
        monkeypatch.setattr(package, "usable_cpus", lambda: 4)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
        directory = fake_viewer(tmp_path)
        viewer = Viewer(directory, "0.0.1", ("index.html", "app.js"), ("engine.wasm.gz",))
        parts = [part(spool, 0, [{"Computer": f"HOST-{i}", "Message": f"line {i} " * 4} for i in range(40)])]
        data = build(spool, parts)
        dest_a = tmp_path / "a"
        dest_b = tmp_path / "b"
        dest_a.mkdir()
        dest_b.mkdir()
        work_a = tmp_path / "work_a"
        work_b = tmp_path / "work_b"
        work_a.mkdir()
        work_b.mkdir()

        zip_a = write_package(viewer, data, dest_a, work_a)
        # Zip timestamps have a two-second step: without a jump, two quick writes agree by luck.
        later = time.time() + 60
        monkeypatch.setattr(time, "time", lambda: later)
        zip_b = write_package(viewer, data, dest_b, work_b)

        with zipfile.ZipFile(zip_a) as archive:
            assert archive.testzip() is None
            assert {item.date_time for item in archive.infolist()} == {time.gmtime(1700000000)[:6]}
            event_chunks = [name for name in archive.namelist() if name.startswith("data/events.parquet.")]
            assert len(event_chunks) > 2
        unzip_bin = shutil.which("unzip")
        if unzip_bin:
            result = subprocess.run([unzip_bin, "-t", str(zip_a)], capture_output=True, text=True, check=False)
            assert result.returncode == 0, result.stdout + result.stderr
        assert zip_a.read_bytes() == zip_b.read_bytes()

    @pytest.mark.parametrize(("file_size", "compress_size", "header_offset"), [
        (zipfile.ZIP64_LIMIT + 1, 100, 0),
        (100, zipfile.ZIP64_LIMIT + 1, 0),
        (100, 50, zipfile.ZIP64_LIMIT + 1),
    ])
    def test_zip64_local_header_emits_extra_field(self, tmp_path, file_size, compress_size, header_offset):
        import struct

        archive_path = tmp_path / "synthetic.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            _, boundary_zip64 = package._zip_info_for_raw(
                archive,
                "data/events.parquet.0000.js",
                file_size=zipfile.ZIP64_LIMIT,
                compress_size=zipfile.ZIP64_LIMIT,
                crc=0x12345678,
                header_offset=zipfile.ZIP64_LIMIT,
            )
            assert boundary_zip64 is False

            zinfo, local_zip64 = package._zip_info_for_raw(
                archive,
                "data/events.parquet.0000.js",
                file_size=file_size,
                compress_size=compress_size,
                crc=0x12345678,
                header_offset=header_offset,
            )
            assert local_zip64 is True
            header = zinfo.FileHeader(local_zip64)
            sig, _, _, _, _, _, _, csize, fsize, name_len, extra_len = struct.unpack("<4sHHHHHIIIHH", header[:30])
            assert sig == b"PK\x03\x04"
            assert csize == 0xFFFFFFFF and fsize == 0xFFFFFFFF
            extra = header[30 + name_len : 30 + name_len + extra_len]
            tag, size, unpacked_fsize, unpacked_csize = struct.unpack("<HHQQ", extra)
            assert (tag, size, unpacked_fsize, unpacked_csize) == (1, 16, file_size, compress_size)

    def test_zip_info_for_raw_works_on_python_312_zipinfo_shape(self, tmp_path, monkeypatch):
        class Py312ZipInfo:
            __slots__ = (
                "CRC", "compress_size", "compress_type", "date_time", "external_attr",
                "file_size", "filename", "flag_bits", "header_offset",
            )

            def __init__(self, filename, date_time=(1980, 1, 1, 0, 0, 0)):
                self.filename = filename
                self.date_time = date_time
                self.flag_bits = 0
                self.compress_type = zipfile.ZIP_STORED
                self.external_attr = 0
                self.file_size = 0
                self.compress_size = 0
                self.CRC = 0
                self.header_offset = 0

        monkeypatch.setattr(zipfile, "ZipInfo", Py312ZipInfo)
        archive_path = tmp_path / "py312.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
            zinfo, local_zip64 = package._zip_info_for_raw(
                archive,
                "data/events.parquet.0000.js",
                file_size=123,
                compress_size=45,
                crc=0xABCDEF01,
                header_offset=0,
                date_time=(2024, 6, 15, 10, 30, 0),
            )
            assert local_zip64 is False
            assert zinfo.date_time == (2024, 6, 15, 10, 30, 0)
            assert zinfo.compress_type == zipfile.ZIP_DEFLATED
            assert zinfo.external_attr == 0o600 << 16
            assert (zinfo.file_size, zinfo.compress_size, zinfo.CRC, zinfo.header_offset) == (123, 45, 0xABCDEF01, 0)
            dir_info, _ = package._zip_info_for_raw(
                archive, "data/", file_size=0, compress_size=0, crc=0, header_offset=0,
            )
            assert dir_info.external_attr == (0o40775 << 16) | 0x10

    def test_cleanup_spools_option_controls_deletion(self, spool, tmp_path):
        def make_part(target_spool):
            writer = target_spool.open_part(0, ["input.evtx"])
            writer.export_events(make_logs([{"Computer": "a", "EventID": "1"}]))
            writer.sink({"id": "r-0", "title": "Encoded PowerShell", "count": 1, "matches": [{"row_id": 1}]})
            writer.sink({
                "id": "r-1", "title": "Brute force", "result_type": "correlation",
                "count": 1, "alert_count": 1, "event_count": 1,
                "matches": [{
                    "alert_id": "a1", "group_keys": {"Host": "a"}, "occurrence_time": 1622700000,
                    "window_start": 1622699000, "window_end": 1622700000,
                    "metric_name": "event_count", "metric_value": 1, "event_count": 1,
                    "event_ids": ["0:1"], "child_alert_ids": [],
                    "evidence": [{"event_id": "0:1", "source_table": "logs", "event": {}}],
                }],
            })
            return writer.finish()

        # Default (False) keeps spool and parquet files.
        kept_dir = tmp_path / "kept"
        kept_dir.mkdir()
        kept_spool = PackageSpool(directory=str(kept_dir), time_field="SystemTime", rule_keys=spool.rule_keys)
        kept_record = make_part(kept_spool)
        dest_kept = tmp_path / "out_kept"
        dest_kept.mkdir()
        kept_builder = PackageBuilder(kept_spool)
        kept_builder.build(viewer=find_viewer(), parts=[kept_record], rulesets=RULES, run=RUN,
                           failed_sources=[], expected_events=1, destination=dest_kept, cleanup_spools=False)
        assert all(Path(p).exists() for p in kept_record.event_files)
        assert kept_record.hits_file and Path(kept_record.hits_file).exists()
        assert kept_record.alerts_file and Path(kept_record.alerts_file).exists()
        assert (kept_builder.work / "events.parquet").exists()

        # Opt-in (True) unlinks spent spool files and wrapped parquet files.
        clean_dir = tmp_path / "clean"
        clean_dir.mkdir()
        clean_spool = PackageSpool(directory=str(clean_dir), time_field="SystemTime", rule_keys=spool.rule_keys)
        clean_record = make_part(clean_spool)
        dest_clean = tmp_path / "out_clean"
        dest_clean.mkdir()
        clean_builder = PackageBuilder(clean_spool)
        target = clean_builder.build(viewer=find_viewer(), parts=[clean_record], rulesets=RULES, run=RUN,
                                     failed_sources=[], expected_events=1, destination=dest_clean, cleanup_spools=True)
        assert all(not Path(p).exists() for p in clean_record.event_files)
        assert clean_record.hits_file and not Path(clean_record.hits_file).exists()
        assert clean_record.alerts_file and not Path(clean_record.alerts_file).exists()
        assert not list(clean_builder.work.glob("*.parquet"))
        with zipfile.ZipFile(target) as archive:
            assert archive.testzip() is None

    def test_watched_interrupts_duckdb_on_shutdown(self):
        import time

        from zircolite import shutdown

        class FakeConnection:
            def __init__(self):
                self.interrupted = False

            def interrupt(self):
                self.interrupted = True

            def query_progress(self):
                return -1

        conn = FakeConnection()
        shutdown.reset_shutdown_state()
        try:
            with pytest.raises(PackageError, match="interrupted"):
                with package._watched(conn, None, "Writing"):
                    shutdown.request_shutdown()
                    time.sleep(0.35)
            assert conn.interrupted is True
        finally:
            shutdown.reset_shutdown_state()

    def test_watched_keeps_polling_shutdown_after_progress_error(self):
        import time

        from zircolite import shutdown

        class FlakyProgressConnection:
            def __init__(self):
                self.interrupted = False
                self.progress_calls = 0

            def interrupt(self):
                self.interrupted = True

            def query_progress(self):
                self.progress_calls += 1
                raise duckdb.InvalidInputException("no progress")

        conn = FlakyProgressConnection()
        reported = []
        shutdown.reset_shutdown_state()
        try:
            with pytest.raises(PackageError, match="interrupted"):
                with package._watched(conn, lambda *args: reported.append(args), "Writing"):
                    time.sleep(0.3)
                    shutdown.request_shutdown()
                    time.sleep(0.35)
            assert conn.progress_calls == 1
            assert conn.interrupted is True
        finally:
            shutdown.reset_shutdown_state()

    def test_wrap_interrupts_between_chunks(self, spool, tmp_path, monkeypatch):
        from zircolite import shutdown

        monkeypatch.setattr(package, "CHUNK_BYTES", 8)
        source = tmp_path / "blob.bin"
        source.write_bytes(b"x" * 64)
        archive_path = tmp_path / "out.zip"
        shutdown.reset_shutdown_state()
        try:
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
                with pytest.raises(PackageError, match="interrupted"):
                    package._wrap(archive, source, "blob.bin", "data", "data",
                                  wrote=lambda _: shutdown.request_shutdown())
        finally:
            shutdown.reset_shutdown_state()

    def test_write_text_skips_redundant_varchar_cast(self, spool, tmp_path, monkeypatch):
        queries = []
        real_copy = package._copy

        def spy_copy(connection, query, target, group_size=package.ROW_GROUP_SIZE):
            queries.append(query)
            return real_copy(connection, query, target, group_size)

        monkeypatch.setattr(package, "_copy", spy_copy)
        conn = duckdb.connect(":memory:")
        try:
            columns = [
                package.Column("computer", "Computer", 4, 1),
                package.Column("eventid", "EventID", 1, 1),
            ]
            events = tmp_path / "events.parquet"
            conn.execute(f"COPY (SELECT 1::BIGINT AS _zl_uid, 'DC01' AS Computer, 4624::BIGINT AS EventID) TO '{events}' (FORMAT parquet)")
            package.write_text(conn, tmp_path, events, columns)
        finally:
            conn.close()
        assert queries
        assert '"Computer"' in queries[0]
        assert 'CAST("Computer" AS VARCHAR)' not in queries[0]
        assert 'CAST("EventID" AS VARCHAR)' in queries[0]

    def test_write_hits_and_explore_restore_preserve_insertion_order(self, spool, tmp_path, monkeypatch):
        statements = []
        conn = duckdb.connect(":memory:")
        try:
            real_copy = package._copy

            def failing_copy(*args, **kwargs):
                raise RuntimeError("boom")

            real_exec = conn.execute

            class Wrapper:
                def execute(self, sql, *args):
                    statements.append(sql)
                    return real_exec(sql, *args)

            monkeypatch.setattr(package, "_copy", failing_copy)
            hits_file = tmp_path / "h.csv"
            hits_file.write_text("0,0,1\n")
            rec = part(spool, 0, [{"Computer": "a"}])
            rec.hits_file = str(hits_file)

            with pytest.raises(RuntimeError, match="boom"):
                package.write_hits(Wrapper(), tmp_path, [rec])
            assert statements == ["SET preserve_insertion_order = false", "SET preserve_insertion_order = true"]

            statements.clear()
            with pytest.raises(RuntimeError, match="boom"):
                package.write_explore(Wrapper(), tmp_path, tmp_path / "events.parquet", [], group_size=2048)
            assert statements == ["SET preserve_insertion_order = false", "SET preserve_insertion_order = true"]
            monkeypatch.setattr(package, "_copy", real_copy)
        finally:
            conn.close()
