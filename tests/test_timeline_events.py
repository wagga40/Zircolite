"""Integration of all-scope timeline parts with source records and rule results."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from zircolite.package_spool import rule_index
from zircolite.spellings import record_spellings
from zircolite.timeline import TimelineError, TimelineSpool, build_timeline, load_presentation

RULES = [
    {"title": "First", "id": "same", "level": "medium"},
    {"title": "Second", "id": "same", "level": "high"},
    {"title": "Burst", "level": "critical"},
]


def spool_at(path):
    presentation = load_presentation(Path(__file__).parents[1] / "config/timeline.yaml")
    return TimelineSpool(str(path), ("RowType", "AllFields", "Matches", "MatchCount", "SourceFile",
                                     "EventRef", "EvidenceRefs"), presentation, fmt="jsonl",
                         rule_keys=rule_index(RULES), scope="all")


def result(position, matches, **more):
    rule = RULES[position]
    return {"title": rule["title"], "id": rule.get("id"), "rule_level": rule["level"],
            "matches": matches, **more}


def write_timeline(spool, records, path):
    build_timeline(spool, records, str(path))
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_direct_hits_are_distinct_and_only_original_fields_are_exported(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute('CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Data TEXT, "Odd""Field" TEXT, _sigma_fulltext TEXT)')
        db.executemany("INSERT INTO logs VALUES (?, ?, ?, 'private')", [(1, "one", None), (2, None, "two")])
        record_spellings(db.cursor(), 1, [(0, ("DATA",))])
        part = AllEventsPart(spool, db, ["/a/log"])
        db.execute("ALTER TABLE logs ADD COLUMN synthetic TEXT DEFAULT 'later'")
        part.sink(result(0, [{"row_id": 1}, {"row_id": 1}, {"row_id": 6}, {"row_id": 6}, {"no_id": 3}]))
        part.sink(result(1, [{"row_id": 1}]))
        record = part.finish()

    assert (record.events, record.matched_events, record.direct_matches, record.unlinked) == (2, 1, 2, 3)
    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert [r["AllFields"] for r in rows] == [{"DATA": "one"}, {'Odd"Field': "two"}]
    assert [r["MatchCount"] for r in rows] == [2, 0]
    assert [m["RuleTitle"] for m in rows[0]["Matches"]] == ["Second", "First"]
    assert list(tmp_path.iterdir()) == [tmp_path / "timeline.jsonl"]


def test_evidence_uses_the_reported_order_and_scopes_each_reference_to_its_source(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Data TEXT)")
        db.executemany("INSERT INTO logs VALUES (?, ?)", [(1, "one"), (2, "two")])
        part = AllEventsPart(spool, db, ["/a/log", "/b/log"],
                             locate=lambda i: ("/a/log" if i == 1 else "/b/log", 1))
        part.sink(result(2, [{"event_ids": ["0:2", "0:6", "0:1", "1:2"], "event_count": 4,
                             "evidence": [{"event_id": f"0:{i}", "source_table": "logs", "event": {"row_id": i}}
                                          for i in (1, 2, 6)]
                             + [{"event_id": "1:2", "source_table": "other"}]}], result_type="correlation"))
        record = part.finish()

    assert (record.rows, record.events, record.correlations, record.unresolved) == (3, 2, 1, 2)
    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    events = {r["SourceFile"]: r["EventRef"] for r in rows if r["RowType"] == "event"}
    assert len(set(events.values())) == 2
    alert, = [r for r in rows if r["RowType"] == "correlation"]
    assert alert["EvidenceRefs"] == [events["/b/log"], None, events["/a/log"], None]
    assert alert["SourceFile"] == "/b/log"


def test_a_time_that_does_not_parse_is_written_as_text_as_in_the_detection_timeline(tmp_path):
    """JSONL keeps the column one type: a number no clock can hold is written as its text."""
    from zircolite.timeline_events import AllEventsPart

    presentation = load_presentation(Path(__file__).parents[1] / "config/timeline.yaml")
    spool = TimelineSpool(str(tmp_path), ("Timestamp", "RowType"), presentation, fmt="jsonl",
                          rule_keys=rule_index(RULES), scope="all")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, SystemTime REAL, Data TEXT)")
        # Bound, not written as SQL: SQLite's own parse of 1.5e300 is a few ulps off on Windows.
        db.execute("INSERT INTO logs VALUES (1, ?, 'one')", (1.5e300,))
        part = AllEventsPart(spool, db, ["/a/log"])
        record = part.finish()

    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert rows == [{"Timestamp": "1.5e+300", "RowType": "event"}]


@pytest.mark.parametrize("sources", [["/a/log"], ["/a/log", "/b/log"]], ids=["one file", "unified files"])
def test_a_correlation_without_resolved_evidence_names_no_file_it_cannot_tie_to(tmp_path, sources):
    """A database holding one file can name it; a unified one has no file to name."""
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Data TEXT)")
        db.executemany("INSERT INTO logs VALUES (?, ?)", [(1, "one"), (2, "two")])
        locate = (lambda i: ("/a/log" if i == 1 else "/b/log", 1)) if len(sources) > 1 else None
        part = AllEventsPart(spool, db, sources, locate=locate)
        part.sink(result(2, [{"event_ids": ["0:9"], "event_count": 1,
                             "evidence": [{"event_id": "0:9", "source_table": "logs", "event": {"Data": "gone"}}]}],
                         result_type="correlation"))
        record = part.finish()

    assert record.unresolved == 1
    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    alert, = [r for r in rows if r["RowType"] == "correlation"]
    assert alert["EvidenceRefs"] == [None]
    assert alert["SourceFile"] == (None if len(sources) > 1 else "/a/log")


@pytest.mark.parametrize("column", ["", "row_id INTEGER DEFAULT 42, "])
def test_legacy_table_without_usable_key_exports_every_record_and_reports_unlinked(tmp_path, column, caplog):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(f"CREATE TABLE logs({column}OriginalLogfile TEXT)")
        db.executemany("INSERT INTO logs(OriginalLogfile) VALUES (?)", [("old.log",), ("old.log",)])
        part = AllEventsPart(spool, db, ["/saved.db"])
        part.sink(result(0, [{"row_id": 42}]))
        record = part.finish()

    assert record.events == 2 and record.unlinked == 1
    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert {r["SourceFile"] for r in rows} == {"/saved.db"}
    assert {r["AllFields"]["OriginalLogfile"] for r in rows} == {"old.log"}
    assert [r["MatchCount"] for r in rows] == [0, 0]
    assert len({r["EventRef"] for r in rows}) == 2
    assert "row_id" in caplog.text


def test_scratch_write_failure_is_reported_after_the_rule_loop(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path / "absent")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Data TEXT)")
        part = AllEventsPart(spool, db, ["source"])
        part.sink(result(0, [{"row_id": 1}]))
        with pytest.raises(TimelineError):
            part.finish()
        part.discard()


def test_older_integer_keys_link_with_the_column_spelling_sqlite_returns(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(ROW_ID INTEGER, Data TEXT)")
        db.executemany("INSERT INTO logs VALUES (?, ?)", [(-3, "old"), (8, "new")])
        part = AllEventsPart(spool, db, ["/saved.db"])
        part.sink(result(0, [{"ROW_ID": "-3"}]))
        record = part.finish()

    assert record.unlinked == 0
    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert [(r["AllFields"], r["MatchCount"]) for r in rows] == [({"Data": "old"}, 1), ({"Data": "new"}, 0)]


def test_custom_correlation_ids_never_override_the_physical_key_or_stand_in_for_it(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(ROW_ID INTEGER PRIMARY KEY, RecordNumber INTEGER)")
        db.executemany("INSERT INTO logs VALUES (?, ?)", [(1, 2), (2, 1)])
        part = AllEventsPart(spool, db, ["saved"])
        part.sink(result(2, [{"event_ids": ["0:2", "0:1"], "evidence": [
            {"event_id": "0:2", "source_table": "LOGS", "event": {"ROW_ID": 1, "RecordNumber": 2}},
            {"event_id": "0:1", "source_table": "logs", "event": {"RecordNumber": 1}},
        ]}], result_type="correlation"))
        record = part.finish()

    rows = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    event = next(r for r in rows if r["AllFields"].get("RecordNumber") == 2)
    alert = next(r for r in rows if r["RowType"] == "correlation")
    assert alert["EvidenceRefs"] == [event["EventRef"], None]
    assert record.unresolved == 1


def test_field_spelling_overrides_preserve_sqlite_distinct_non_ascii_columns(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    spool = spool_at(tmp_path)
    spool.time_field = "état"
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute('CREATE TABLE logs(row_id INTEGER PRIMARY KEY, état TEXT, État TEXT, Österreich TEXT, österreich TEXT)')
        db.execute("INSERT INTO logs VALUES (1, 'a', 'b', 'c', 'd')")
        record_spellings(db.cursor(), 1, [(0, ("ÖSTERREICH",))])
        record = AllEventsPart(spool, db, ["saved"]).finish()
    event, = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert event["AllFields"] == {"état": "a", "État": "b", "ÖSTERREICH": "c", "österreich": "d"}


def test_executing_rule_position_distinguishes_rules_with_identical_display_metadata(tmp_path):
    from zircolite.timeline_events import AllEventsPart

    common = {"title": "Process", "id": "shared", "level": "medium", "filename": "both.yml"}
    rules = [
        {**common, "rule": ["SELECT * FROM logs WHERE Data = 'test'"], "tags": ["attack.t1059"]},
        {**common, "rule": ["SELECT * FROM logs WHERE Data IS NOT NULL"], "tags": ["attack.t1057"]},
    ]
    spool = spool_at(tmp_path)
    spool.rule_keys = rule_index(rules)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Data TEXT)")
        db.execute("INSERT INTO logs VALUES (1, 'test')")
        position = 0
        part = AllEventsPart(spool, db, ["input"], current_rule=lambda: position)
        for position in range(len(rules)):
            rule = rules[position]
            rows = [{"row_id": row[0], "Data": row[1]} for row in db.execute(rule["rule"][0])]
            part.sink({"title": rule["title"], "id": rule["id"], "rule_level": rule["level"],
                       "sigmafile": rule["filename"], "tags": rule["tags"], "matches": rows})
        record = part.finish()

    event, = write_timeline(spool, [record], tmp_path / "timeline.jsonl")
    assert event["MatchCount"] == record.direct_matches == 2
    assert [m["Techniques"] for m in event["Matches"]] == [["T1059"], ["T1057"]]
