"""Read the same case through the CLI's database layouts, including duplicate source filenames."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "tests/fixtures/timeline_all"


@pytest.mark.requires_sigma
def test_default_timeline_includes_unmatched_events_alongside_the_timesketch_template(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "zircolite.py"), "-j", "-n", "--unified-db",
         "-e", str(CASE / "inputs"), "-r", str(CASE / "rules.yml"), "--timeline", "-", "--timesketch"],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == 6
    assert sorted(r["MatchCount"] for r in rows if r["RowType"] == "event") == [0, 0, 0, 0, 2]
    alert, = [r for r in rows if r["RowType"] == "correlation"]
    assert len(alert["EvidenceRefs"]) == 2

    output, = tmp_path.glob("timesketch-*.jsonl")
    exported = [json.loads(line) for line in output.read_text().splitlines()]
    assert sorted(r["message"] for r in exported) == ["PowerShell start", "Process start", "Repeated failed logons"]
    assert all(r["datetime"] and r["timestamp_desc"] == "Event time" for r in exported)


def timeline(tmp_path, *options, inputs=CASE / "inputs", rules=CASE / "rules.yml"):
    result = subprocess.run(
        [sys.executable, str(ROOT / "zircolite.py"), "-e", str(inputs), "-r", str(rules),
         "-n", "--timeline", "-", "--timeline-scope", "all", *options],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines()]


@pytest.mark.requires_sigma
def test_all_scope_keeps_source_occurrences_and_evidence_across_modes(tmp_path):
    expected = timeline(tmp_path, "-j", "--no-auto-mode", "--no-parallel")
    events = [r for r in expected if r["RowType"] == "event"]
    assert len(events) == len({r["EventRef"] for r in events}) == 5
    assert sum(r["MatchCount"] for r in events) == 2
    matched, = [r for r in events if r["MatchCount"]]
    assert matched["Level"] == "high" and len(matched["Matches"]) == 2
    assert [Path(r["SourceFile"]).parent.name for r in events] == ["primary"] * 3 + ["secondary"] * 2
    assert events[-1]["Timestamp"] == "timestamp unavailable"
    alert, = [r for r in expected if r["RowType"] == "correlation"]
    assert alert["EvidenceRefs"] == [r["EventRef"] for r in events[:2]]
    for mode in (["--unified-db", "--package", "--package-dir", str(tmp_path)],
                 ["--no-auto-mode", "--executor", "thread", "-w", "2"],
                 ["--no-auto-mode", "--executor", "process", "-w", "2"]):
        assert timeline(tmp_path, "-j", *mode) == expected


def test_all_scope_reads_saved_database(tmp_path):
    database = tmp_path / "capture.db"
    timeline(tmp_path, "-j", "--unified-db", "--dbfile", str(database))
    rows = timeline(tmp_path, "--db-input", inputs=database)
    assert len(rows) == 6
    events = [r for r in rows if r["RowType"] == "event"]
    assert len({r["EventRef"] for r in events}) == 5
    assert {Path(r["SourceFile"]).name for r in events} == {"capture.db"}
    assert sum(r["MatchCount"] for r in events) == 2


def test_rule_limit_preserves_identical_source_occurrences(tmp_path):
    inputs = tmp_path / "copies.jsonl"
    process = (CASE / "inputs/primary/events.jsonl").read_text().splitlines()[-1]
    inputs.write_text(f"{process}\n{process}\n")

    ordinary = timeline(tmp_path, "-j", inputs=inputs)
    limited = timeline(tmp_path, "-j", "--limit", "1", inputs=inputs)

    assert [r["MatchCount"] for r in ordinary] == [2, 2]
    assert [r["MatchCount"] for r in limited] == [0, 0]
    assert [r["EventRef"] for r in limited] == [r["EventRef"] for r in ordinary]
    assert len({r["EventRef"] for r in limited}) == 2


def test_cli_keeps_both_matching_rules_with_the_same_title(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([
        {"title": "Process", "level": "high", "tags": ["attack.execution"],
         "rule": ["SELECT * FROM logs WHERE EventID = 1"]},
        {"title": "Process", "level": "high", "tags": ["attack.persistence"],
         "rule": ["SELECT * FROM logs WHERE Image = 'powershell.exe'"]},
    ]))
    rows = timeline(tmp_path, "-j", "--unified-db", rules=rules)
    process, = [r for r in rows if r["MatchCount"]]
    assert process["MatchCount"] == 2
    assert {tuple(m["Tactics"]) for m in process["Matches"]} == {("execution",), ("persistence",)}
