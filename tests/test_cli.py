"""
Tests for Zircolite CLI (zircolite/cli.py).

These tests verify the command-line interface behavior including:
- Argument parsing
- Input mode selection
- Output format handling
- Streaming vs traditional mode
- Error handling and validation
"""

import argparse
import bz2
import gzip
import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest
import yaml

from tests.package_fixtures import parquet_rows
from zircolite import DetectionResult, assets
from zircolite import cli as zircolite_script
from zircolite.cli import _apply_detection_result, discover_files
from zircolite.detector import LogTypeDetector
from zircolite.streaming import StreamingEventProcessor

# Path to the workspace root
WORKSPACE_ROOT = Path(__file__).parent.parent

# A valid ruleset that cannot match anything, for tests about discovery, output
# paths or database modes rather than detection. An empty `[]` ruleset is not
# usable here: a run that loaded no rules exits non-zero, because it analysed
# nothing and must not look like a clean run that simply found nothing.
NO_MATCH_RULESET = json.dumps([{
    "title": "Matches nothing",
    "id": "00000000-0000-0000-0000-000000000000",
    "level": "informational",
    "tags": [],
    "rule": ["SELECT * FROM logs WHERE EventID = -1"],
}])

# Add parent directory to path for imports
sys.path.insert(0, str(WORKSPACE_ROOT))


# Helper to get common test args without -n (for tests that need output files)
def get_log_arg(tmp_path):
    """Return log file argument for tests that need output files."""
    return ['-l', str(tmp_path / "test.log")]


@pytest.fixture
def in_tmp_cwd(tmp_path, monkeypatch):
    """Run from tmp_path, so the default zircolite.log stays out of the repository.

    The CLI finds its config and rules beside the package when the working
    directory has none.
    """
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("template_name,custom", [
    ("exportSummaryCSV.tmpl", False), ("exportForAttackNavigator.tmpl", False),
    ("exportForSARIF.tmpl", False), ("exportSummaryCSV.tmpl", True),
])
def test_summary_templates_do_not_retain_matches(tmp_path, monkeypatch, template_name, custom):
    events = tmp_path / "events.json"
    events.write_text('{"EventID":1,"CommandLine":"present"}\n')
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([{"title": "Matched", "id": "r", "level": "high",
                                 "tags": ["attack.execution", "attack.t1059"], "rule": ["SELECT * FROM logs"]}]))
    output = tmp_path / "template.txt"
    args = ["zircolite.py", "-e", str(events), "-j", "-r", str(rules), "-q", "--no-auto-mode", "--no-parallel",
            "-o", str(tmp_path / "detections.json"), "-l", str(tmp_path / "run.log"),
            "-t", str(WORKSPACE_ROOT / "templates" / template_name), "-T", str(output)]
    if custom:
        path = tmp_path / "custom.tmpl"
        path.write_text("{{ data[0]['matches'][0]['CommandLine'] }}")
        args += ["-t", str(path), "-T", str(tmp_path / "custom.txt")]
    seen = {}
    original = zircolite_script.ProcessingContext

    def capture(**kwargs):
        seen.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(zircolite_script, "ProcessingContext", capture)
    monkeypatch.setattr(sys, "argv", args)
    zircolite_script.main()
    assert seen["retain_results"] is custom
    assert json.loads((tmp_path / "detections.json").read_text())[0]["count"] == 1
    if template_name == "exportForAttackNavigator.tmpl":
        assert json.loads(output.read_text())["techniques"][0]["score"] == 1
    elif template_name == "exportForSARIF.tmpl":
        sarif = json.loads(output.read_text())
        assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "r"
        assert sarif["runs"][0]["results"][0]["properties"]["CommandLine"] == "present"
    else:
        assert '"Matched","r","high",1' in output.read_text()
    if custom:
        assert (tmp_path / "custom.txt").read_text() == "present"


def _matched_events(output_file):
    """Every matched event across every rule in a detections file."""
    if not Path(output_file).exists():
        return []
    return [
        event
        for rule in json.loads(Path(output_file).read_text())
        for event in rule.get("matches", [])
    ]


def _matched_command_lines(output_file):
    """The CommandLine of every matched event, for asserting *which* events fired."""
    return {event.get("CommandLine") for event in _matched_events(output_file)}


class TestCLIArgumentParsing:
    """Tests for CLI argument parsing."""

    @pytest.mark.usefixtures("in_tmp_cwd")
    def test_version_flag(self, capsys):
        """Test --version flag displays version and exits."""
        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '--version']):
                zircolite_script.main()

        # Should exit with code 0
        assert exc_info.value.code == 0

    @pytest.mark.usefixtures("in_tmp_cwd")
    def test_version_short_flag(self, capsys):
        """Test -v flag displays version and exits."""
        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '-v']):
                zircolite_script.main()

        assert exc_info.value.code == 0

    def test_missing_events_source_error(self, tmp_path, capsys):
        """Test error when no events source is provided."""
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '-r', str(ruleset_file), '-n']):
                zircolite_script.main()

        # Should exit with error code 2
        assert exc_info.value.code == 2

    def test_csv_with_multiple_rulesets_error(self, tmp_path):
        """Test error when CSV output is used with multiple rulesets."""
        # Create dummy rulesets
        ruleset1 = tmp_path / "ruleset1.json"
        ruleset2 = tmp_path / "ruleset2.json"
        ruleset1.write_text(NO_MATCH_RULESET)
        ruleset2.write_text(NO_MATCH_RULESET)

        # Create dummy events file
        events_file = tmp_path / "events.json"
        events_file.write_text("{}")

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_file),
            '-r', str(ruleset1), str(ruleset2),
            '--csv',
            '-n'
        ]):
            zircolite_script.main()

        assert exc_info.value.code == 2

    def test_invalid_timestamp_format_error(self, tmp_path):
        """Test error with invalid timestamp format."""
        events_file = tmp_path / "events.json"
        events_file.write_text("{}")

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        with pytest.raises(SystemExit), patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_file),
            '-r', str(ruleset_file),
            '-A', 'invalid-timestamp',
            '-n'
        ]):
            zircolite_script.main()

    def test_template_without_output_error(self, tmp_path):
        """Test error when template is provided without output."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        template_file = tmp_path / "template.tmpl"
        template_file.write_text("test template")

        with pytest.raises(SystemExit), patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_file),
            '-r', str(ruleset_file),
            '--template', str(template_file),
            '-n'
        ]):
            zircolite_script.main()

    def test_template_count_mismatch_error(self, tmp_path):
        """Test error when template and templateOutput counts don't match."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        template1 = tmp_path / "template1.tmpl"
        template2 = tmp_path / "template2.tmpl"
        template1.write_text("template 1")
        template2.write_text("template 2")

        # Use separate --template calls to provide 2 templates, but only 1 output
        with pytest.raises(SystemExit), patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_file),
            '-r', str(ruleset_file),
            '--template', str(template1),
            '--template', str(template2),
            '--templateOutput', 'output1.txt',
            '-n'
        ]):
            zircolite_script.main()


class TestCLITransformOptions:
    """Tests for --all-transforms, --transform-category, and --transform-list CLI options."""

    def test_all_transforms_flag_parsed(self):
        """Test that --all-transforms flag is parsed correctly."""
        with patch('sys.argv', ['zircolite.py', '--all-transforms', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.all_transforms is True

    def test_transform_category_single(self):
        """Test single --transform-category flag."""
        with patch('sys.argv', ['zircolite.py', '--transform-category', 'commandline', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.transform_categories == ['commandline']

    def test_transform_category_multiple(self):
        """Test multiple --transform-category flags combine into list."""
        with patch('sys.argv', [
            'zircolite.py',
            '--transform-category', 'commandline',
            '--transform-category', 'process',
            '-e', 'test.evtx'
        ]):
            args = zircolite_script.parse_arguments()
        assert args.transform_categories == ['commandline', 'process']

    def test_transform_category_defaults_none(self):
        """Test that --transform-category defaults to None when not provided."""
        with patch('sys.argv', ['zircolite.py', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.transform_categories is None

    def test_all_transforms_defaults_false(self):
        """Test that --all-transforms defaults to False when not provided."""
        with patch('sys.argv', ['zircolite.py', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.all_transforms is False

    def test_add_index_parsed(self):
        """Test that --add-index accepts one or more column names."""
        with patch('sys.argv', ['zircolite.py', '--add-index', 'Channel', 'SystemTime', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.add_index == [['Channel', 'SystemTime']]

    def test_remove_index_parsed(self):
        """Test that --remove-index accepts one or more index names."""
        with patch('sys.argv', ['zircolite.py', '--remove-index', 'idx_channel', '-e', 'test.evtx']):
            args = zircolite_script.parse_arguments()
        assert args.remove_index == [['idx_channel']]

    @pytest.mark.usefixtures("in_tmp_cwd")
    def test_transform_list_flag_exits(self, tmp_path):
        """Test that --transform-list flag triggers listing and exits."""
        config_file = tmp_path / "config.yaml"
        # Write a minimal config with categories
        import yaml
        config_file.write_text(yaml.dump({
            "exclusions": [], "useless": [], "mappings": {},
            "alias": {}, "split": {}, "transforms_enabled": False,
            "transforms": {},
            "transform_categories": {"test_cat": ["T1", "T2"]},
        }))
        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '--transform-list', '-c', str(config_file)]):
                zircolite_script.main()
        assert exc_info.value.code == 0


class TestCLIInputModes:
    """Tests for different input modes."""

    def test_csv_input_mode(self, tmp_path):
        """Test CSV input mode processing."""
        # Create CSV events file
        events_file = tmp_path / "events.csv"
        events_file.write_text("EventID,CommandLine\n1,test command\n")

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"EventID": "EventID", "CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '--csv-input', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()


class TestCLIStreamingMode:
    """Tests for streaming mode (default) vs traditional mode."""

    def test_keepflat_saves_flattened_events(self, tmp_path, monkeypatch):
        """--keepflat must write the flattened events, not just the detections.

        The flat file lands in the working directory under a random name, so
        the test has to run there and go looking for it; asserting on the
        detection output instead never touched the feature.
        """
        monkeypatch.chdir(tmp_path)
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--keepflat', '--no-auto-mode', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()

        flat_files = list(tmp_path.glob("flattened_events_*.json"))
        assert len(flat_files) == 1, "--keepflat wrote no flattened events file"
        event = json.loads(flat_files[0].read_text().splitlines()[0])
        # Flattened: the nested Event.System.EventID is now a top-level column
        assert event["EventID"] == 1
        assert "Event" not in event


class TestCLIOutputFormats:
    """Tests for different output formats."""

    def test_json_output_default(self, tmp_path):
        """Test JSON output is default."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            content = f.read()
        # Should be valid JSON
        detections = json.loads(content)
        assert isinstance(detections, list)

    def test_csv_output_mode(self, tmp_path):
        """Test CSV output mode."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.csv"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--csv', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            content = f.read()
        # Should contain CSV headers
        assert content.split("\n")[0].startswith("rule_title")
        assert not content.strip().startswith("[")

    def test_csv_output_with_parallel_workers(self, tmp_path):
        """Test that --csv produces CSV output when parallel workers are used (multiple files)."""
        # -e takes one path, so a directory is how several files get in
        event_line = '{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}'
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        (events_dir / "events1.json").write_text(event_line + "\n")
        (events_dir / "events2.json").write_text(event_line + "\n")

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "result.csv"

        def mock_analyze(files, *_, **__):
            stats = {
                "parallel_recommended": True,
                "parallel_workers": 2,
                "parallel_reason": "test",
                "executor": "thread",
                "executor_reason": "test",
            }
            return ("per-file", "test", stats)

        analyze_calls = []

        def tracking_analyze(files, *args, **kwargs):
            analyze_calls.append(list(files))
            return mock_analyze(files, *args, **kwargs)

        with patch.object(zircolite_script, 'analyze_files_and_recommend_mode', side_effect=tracking_analyze):
            with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '--csv', '--csv-delimiter', ',', '-o', str(output_file), '--no-auto-mode', *get_log_arg(tmp_path)]):
                zircolite_script.main()

        # Without this the test silently exercised the sequential path
        assert analyze_calls, "parallel analysis never ran"
        assert len(analyze_calls[0]) == 2, "both files must reach the analyser"

        assert output_file.exists()
        with open(output_file) as f:
            content = f.read()
        # Must be CSV: header contains rule_title, not a JSON array
        assert content.split("\n")[0].startswith("rule_title")
        assert not content.strip().startswith("["), "Output should be CSV, not JSON"


class TestCLIDetection:
    """Tests for detection functionality through CLI."""

    def test_detection_with_matching_rule(self, tmp_path):
        """Test that matching events are detected."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe -encodedCommand test"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Suspicious PowerShell",
            "id": "test-001",
            "description": "Test rule",
            "level": "high",
            "tags": ["attack.execution"],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have at least one detection
        assert len(detections) >= 1
        assert detections[0]["title"] == "Suspicious PowerShell"

    def test_no_detection_with_non_matching_rule(self, tmp_path):
        """Test that non-matching events produce no detections."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "notepad.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Suspicious PowerShell",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%mimikatz%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have no detections
        assert len(detections) == 0


class TestCLIRuleFiltering:
    """Tests for rule filtering functionality."""

    def test_rule_filter_removes_matching_rule(self, tmp_path):
        """Test that -R filter removes rules by title."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe test"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([
            {
                "title": "Suspicious PowerShell",
                "id": "test-001",
                "level": "high",
                "tags": [],
                "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
            },
            {
                "title": "CMD Execution",
                "id": "test-002",
                "level": "medium",
                "tags": [],
                "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%cmd%'"]
            }
        ]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Filter out PowerShell rule
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-R', 'PowerShell', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have no detections since PowerShell rule was filtered
        assert len(detections) == 0


class TestRuleFilterAtLoad:
    """-R selects the rules once, so everything derived from the ruleset agrees with it."""

    CONFIG: ClassVar[dict] = {
        "exclusions": [], "useless": [], "alias": {}, "split": {},
        "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
        "transforms_enabled": False, "transforms": {},
    }

    def _argv(self, tmp_path, rules, *extra):
        events = tmp_path / "events.json"
        events.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "cmd.exe /c whoami"}}}')
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(json.dumps(rules))
        config = tmp_path / "config.json"
        config.write_text(json.dumps(self.CONFIG))
        output = tmp_path / "detected_events.json"
        argv = ["zircolite.py", "-e", str(events), "-r", str(ruleset), "-c", str(config), "-j",
                "-o", str(output), *get_log_arg(tmp_path), *extra]
        return argv, output

    def test_a_rule_sharing_sql_with_a_removed_one_still_detects(self, tmp_path):
        sql = ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]
        argv, output = self._argv(tmp_path, [
            {"title": "Whoami - Sysmon", "id": "a", "level": "high", "tags": [], "rule": sql},
            {"title": "Whoami Discovery", "id": "b", "level": "medium", "tags": [], "rule": sql},
        ], "-R", "Sysmon")

        with patch("sys.argv", argv):
            zircolite_script.main()

        assert [result["title"] for result in json.loads(output.read_text())] == ["Whoami Discovery"]

    def test_removing_every_rule_is_an_error(self, tmp_path):
        argv, _ = self._argv(tmp_path, [
            {"title": "Noisy", "id": "a", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]},
        ], "-R", "Noisy")

        with patch("sys.argv", argv), pytest.raises(SystemExit) as exc:
            zircolite_script.main()

        assert exc.value.code == 1

    def test_an_empty_filter_is_refused(self, tmp_path):
        # "" is a substring of every title: it would remove the whole ruleset.
        argv, _ = self._argv(tmp_path, [
            {"title": "Kept", "id": "a", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]},
        ], "-R", "")

        with patch("sys.argv", argv), pytest.raises(SystemExit) as exc:
            zircolite_script.main()

        assert exc.value.code == 2

    def test_coverage_counts_only_the_rules_that_ran(self, tmp_path):
        argv, _ = self._argv(tmp_path, [
            {"title": "Noisy", "id": "a", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%cmd%'"]},
            {"title": "Kept", "id": "b", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]},
        ], "-R", "Noisy")

        with patch("sys.argv", argv), patch.object(zircolite_script, "print_stats") as stats:
            zircolite_script.main()

        assert stats.call_args.kwargs["total_rules"] == 1

    def test_a_removed_keyword_rule_does_not_turn_full_text_capture_on(self, tmp_path):
        from zircolite import processing
        argv, _ = self._argv(tmp_path, [
            {"title": "Keyword", "id": "a", "level": "high", "tags": [], "schema_version": 3,
             "fulltext": [{"table": "logs", "field": "_sigma_fulltext", "representation": "source-values-v1"}],
             "rule": ["SELECT * FROM logs WHERE _sigma_fulltext LIKE '%whoami%'"]},
            {"title": "Plain", "id": "b", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]},
        ], "-R", "Keyword")

        real = processing._needs_fulltext
        with patch("sys.argv", argv), patch.object(processing, "_needs_fulltext", wraps=real) as needs:
            zircolite_script.main()

        calls = list(needs.call_args_list)
        assert calls
        assert not any(real(*call.args) for call in calls)


class TestRuleSelectionFlags:
    """--rule-status, --include-tag and --exclude-tag choose the rules that run."""

    CONFIG = TestRuleFilterAtLoad.CONFIG
    _argv = TestRuleFilterAtLoad._argv
    RULES: ClassVar[list] = [
        {"title": "Stable whoami", "id": "a", "level": "high", "status": "stable",
         "tags": ["attack.discovery", "attack.t1033"],
         "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]},
        {"title": "Draft cmd", "id": "b", "level": "high", "status": "experimental",
         "tags": ["attack.execution", "detection.threat-hunting"],
         "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%cmd%'"]},
    ]

    def _titles(self, tmp_path, *flags):
        argv, output = self._argv(tmp_path, self.RULES, *flags)
        with patch("sys.argv", argv):
            zircolite_script.main()
        return sorted(result["title"] for result in json.loads(output.read_text()))

    def _exit(self, tmp_path, *flags):
        argv, _ = self._argv(tmp_path, self.RULES, *flags)
        with patch("sys.argv", argv), pytest.raises(SystemExit) as exc:
            zircolite_script.main()
        return exc.value.code

    @pytest.mark.parametrize("flags,expected", [
        ((), ["Draft cmd", "Stable whoami"]),
        (("--rule-status", "Stable", "test"), ["Stable whoami"]),
        (("--include-tag", "attack.t1033"), ["Stable whoami"]),
        (("--include-tag", "attack", "--exclude-tag", "detection.threat-hunting"), ["Stable whoami"]),
        (("--exclude-tag", "attack.discovery"), ["Draft cmd"]),
    ])
    def test_each_flag_chooses_the_rules(self, tmp_path, flags, expected):
        assert self._titles(tmp_path, *flags) == expected

    def test_leaving_out_every_rule_names_the_flags(self, tmp_path):
        assert self._exit(tmp_path, "--rule-status", "deprecated") == 1
        assert "--rule-status[/] left out all 2 rule(s) loaded" in (tmp_path / "test.log").read_text(encoding="utf-8")

    @pytest.mark.parametrize("flags", [("--rule-status", "draft"), ("--include-tag", "a,b"),
                                       ("--exclude-tag", "attack.")])
    def test_a_value_that_selects_nothing_is_refused(self, tmp_path, flags):
        assert self._exit(tmp_path, *flags) == 2

    def test_coverage_counts_only_the_selected_rules(self, tmp_path):
        argv, _ = self._argv(tmp_path, self.RULES, "--rule-status", "stable")

        with patch("sys.argv", argv), patch.object(zircolite_script, "print_stats") as stats:
            zircolite_script.main()

        assert stats.call_args.kwargs["total_rules"] == 1

    def test_a_test_case_for_a_deselected_rule_names_the_selection(self, tmp_path):
        cases = tmp_path / "cases.json"
        cases.write_text(json.dumps([{"title": "Draft cmd", "true_positive": [{"CommandLine": "cmd"}]}]))

        assert self._exit(tmp_path, "--rule-status", "stable", "--test-rules", str(cases)) == 1
        assert "--rule-status may have left them out" in (tmp_path / "test.log").read_text(encoding="utf-8")

    def test_the_yaml_keys_select_like_the_flags(self, tmp_path):
        settings = tmp_path / "run.yaml"
        settings.write_text("rules:\n  status: stable\n  exclude_tags: [detection.threat-hunting]\n")

        assert self._titles(tmp_path, "-Y", str(settings)) == ["Stable whoami"]


class TestTimelineOptions:
    """--timeline and the flags that only mean something with it."""

    CONFIG: ClassVar[dict] = {
        "exclusions": [], "useless": [], "alias": {}, "split": {},
        "mappings": {"Event.System.EventID": "EventID", "Event.System.Computer": "Computer",
                     "Event.System.Channel": "Channel",
                     "Event.System.Provider.#attributes.Name": "Provider",
                     "Event.System.TimeCreated.#attributes.SystemTime": "SystemTime",
                     "Event.EventData.CommandLine": "CommandLine"},
        "transforms_enabled": False, "transforms": {},
    }
    RULES: ClassVar[list] = [{"title": "Whoami", "id": "a", "level": "high", "tags": [],
                              "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%whoami%'"]}]

    def _argv(self, tmp_path, *extra, files=1):
        events = tmp_path / "events"
        events.mkdir()
        for index in range(files):
            (events / f"events{index}.json").write_text(json.dumps({"Event": {
                "System": {"EventID": 1, "Computer": "WS01",
                           "TimeCreated": {"#attributes": {"SystemTime": f"2024-01-01T00:00:0{index}Z"}}},
                "EventData": {"CommandLine": f"whoami {index}"}}}))
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(json.dumps(self.RULES))
        config = tmp_path / "config.json"
        config.write_text(json.dumps(self.CONFIG))
        return ["zircolite.py", "-e", str(events), "-r", str(ruleset), "-c", str(config), "-j",
                "-o", str(tmp_path / "detected_events.json"), *get_log_arg(tmp_path), *extra]

    def _exit_code(self, argv):
        with patch("sys.argv", argv), pytest.raises(SystemExit) as exc:
            zircolite_script.main()
        return exc.value.code

    @pytest.mark.parametrize(("rules", "status", "verdict"), [
        (NO_MATCH_RULESET, "complete", "No detections"),
        (json.dumps([{"title": "Broken", "rule": ["SELECT * FROM logs WHERE ("]}]),
         "partial", "Could not evaluate 1 rule"),
    ])
    def test_empty_results_distinguish_complete_from_failed_rules(self, tmp_path, capsys, rules, status, verdict):
        argv = self._argv(tmp_path, "--quiet")
        Path(argv[argv.index("-r") + 1]).write_text(rules)
        with patch("sys.argv", argv):
            zircolite_script.main()
        summary = capsys.readouterr().out.split("Summary")[-1]
        assert f"Scan {status}" in summary and verdict in summary
        assert ("No detections" in summary) == (status == "complete")

    def test_partially_loaded_rulesets_cannot_claim_clean_coverage(self, tmp_path, capsys):
        broken = tmp_path / "unreadable.json"
        broken.write_text("invalid json")
        argv = self._argv(tmp_path, "--quiet", "-r", str(broken))
        with patch("sys.argv", argv):
            zircolite_script.main()
        summary = capsys.readouterr().out.split("Summary")[-1]
        assert "Scan partial" in summary and "ruleset" in summary

    def test_detections_report_finalization_failure_is_visible(self, tmp_path, monkeypatch, capsys):
        argv = self._argv(tmp_path, "--quiet", "--no-auto-mode")
        output = Path(argv[argv.index("-o") + 1])
        real_open = open

        def refuse_final_bracket(path, mode="r", *args, **kwargs):
            if mode == "a" and Path(path) == output:
                raise OSError("disk full")
            return real_open(path, mode, *args, **kwargs)

        monkeypatch.setattr("zircolite.processing.open", refuse_final_bracket, raising=False)
        with patch("sys.argv", argv), pytest.raises(SystemExit) as exc:
            zircolite_script.main()
        assert exc.value.code == 1
        summary = capsys.readouterr().out.split("Summary")[-1]
        assert "Scan failed" in summary and "Detections file" not in summary

    def test_the_timeline_is_written_and_summarised(self, tmp_path):
        timeline = tmp_path / "timeline.jsonl"

        with patch("sys.argv", self._argv(tmp_path, "--timeline", str(timeline), files=2)), \
                patch.object(zircolite_script, "print_stats") as stats:
            zircolite_script.main()

        rows = [json.loads(line) for line in timeline.read_text().splitlines()]
        assert [row["Details"] for row in rows] == ["CommandLine: whoami 0", "CommandLine: whoami 1"]
        destination, written, kept = stats.call_args.kwargs["timeline"]
        assert (destination, written.rows, written.duplicates, kept) == (str(timeline), 2, 0, False)
        assert not list(tmp_path.glob("tmp-zircolite-timeline-*"))

    def test_a_bare_timeline_writes_timeline_csv(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

        with patch("sys.argv", self._argv(tmp_path, "--timeline")):
            zircolite_script.main()

        assert (tmp_path / "timeline.csv").read_text().startswith("Timestamp,")

    @pytest.mark.parametrize("flags", [["--timeline-profile", "full"], ["--keep-duplicates"],
                                       ["--timeline-config", "config/timeline.yaml"], ["--timezone", "local"]])
    def test_a_timeline_flag_without_a_timeline_is_refused(self, tmp_path, flags):
        assert self._exit_code(self._argv(tmp_path, *flags)) == 2

    def test_a_timeline_setting_in_a_configuration_file_is_a_preference(self, tmp_path):
        settings = tmp_path / "run.yaml"
        settings.write_text("output:\n  timeline_scope: all\n  timeline_profile: full\n  keep_duplicates: true\n")

        with patch("sys.argv", self._argv(tmp_path, "-Y", str(settings))):
            zircolite_script.main()

        assert not list(tmp_path.glob("*.csv"))

    @pytest.mark.parametrize("scope", ["all", "detections"])
    def test_timeline_scope_requires_a_destination(self, tmp_path, capsys, scope):
        assert self._exit_code(self._argv(tmp_path, "--timeline-scope", scope)) == 2
        assert "--timeline-scope only apply to a timeline" in capsys.readouterr().out

    def test_an_unknown_timeline_scope_is_refused_on_the_cli(self, tmp_path, capsys):
        timeline = tmp_path / "timeline.csv"
        argv = self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", "events")

        assert self._exit_code(argv) == 2
        assert not timeline.exists()
        assert "invalid choice" in capsys.readouterr().err

    def test_an_unknown_timeline_scope_in_yaml_is_refused(self, tmp_path):
        settings = tmp_path / "run.yaml"
        settings.write_text("output:\n  timeline_scope: events\n")

        assert self._exit_code(self._argv(tmp_path, "-Y", str(settings))) == 1

    @pytest.mark.parametrize("yaml_scope,scope_flags,expected", [
        ("", (), 2), ("detections", (), 0), ("detections", ("--timeline-scope", "all"), 2),
        ("all", ("--timeline-scope", "detections"), 0),
    ])
    def test_all_events_scope_uses_yaml_and_cli_precedence(self, tmp_path, yaml_scope, scope_flags, expected):
        timeline = tmp_path / "timeline.jsonl"
        settings = tmp_path / "run.yaml"
        setting = f"  timeline_scope: {yaml_scope}\n" if yaml_scope else ""
        settings.write_text(f"output:\n  timeline: {timeline}\n{setting}")
        argv = self._argv(tmp_path, "-Y", str(settings), *scope_flags, "--after", "2024-01-01T00:00:00")
        (tmp_path / "ruleset.json").write_text(json.dumps([{
            **self.RULES[0], "rule": ["SELECT * FROM logs WHERE Channel = 'Security' AND EventID = '999'"],
        }]))
        events_dir = tmp_path / "events"
        records = [
            ("2024-01-01T00:00:01Z", "Other", "KnownProvider", 10),
            ("2024-01-01T00:00:02Z", "Another", "UnknownProvider", 11),
            ("2023-12-31T23:59:59Z", "Security", "KnownProvider", 999),
        ]
        (events_dir / "events0.json").write_text("\n".join(
            json.dumps({"Event": {"System": {"EventID": event_id, "Channel": channel,
                                             "Provider": {"#attributes": {"Name": provider}},
                                             "TimeCreated": {"#attributes": {"SystemTime": timestamp}}}}})
            for timestamp, channel, provider, event_id in records
        ))
        (events_dir / "empty.json").touch()

        with patch("sys.argv", argv):
            zircolite_script.main()

        rows = [json.loads(line) for line in timeline.read_text().splitlines()]
        assert len(rows) == expected
        if expected:
            assert [(row["RowType"], str(row["EventID"]), row["MatchCount"], row["Matches"]) for row in rows] == [
                ("event", "10", 0, []), ("event", "11", 0, []),
            ]
            assert "UnknownProvider" in rows[1]["EventTitle"]
        assert "No rules were evaluated" not in (tmp_path / "test.log").read_text()

    def test_all_events_scope_allows_a_valid_explicitly_empty_rule_selection(self, tmp_path, capsys):
        timeline = tmp_path / "timeline.jsonl"
        argv = self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", "all",
                          "--rulefilter", "Whoami")

        with patch("sys.argv", argv):
            zircolite_script.main()

        [row] = [json.loads(line) for line in timeline.read_text().splitlines()]
        assert (row["RowType"], row["MatchCount"], row["Matches"]) == ("event", 0, [])
        assert "No rules were evaluated" in (tmp_path / "test.log").read_text()
        summary = capsys.readouterr().out.split("Summary")[-1]
        assert "No rules evaluated" in summary and "No detections" not in summary

    @pytest.mark.parametrize(("broken_name", "with_valid_rules"), [
        ("broken.json", False), ("broken.json", True), ("empty-directory", True),
    ])
    def test_all_events_scope_refuses_an_invalid_ruleset(self, tmp_path, broken_name, with_valid_rules):
        timeline = tmp_path / "timeline.jsonl"
        broken = tmp_path / broken_name
        if broken.suffix:
            broken.write_text("invalid JSON")
        else:
            broken.mkdir()
        argv = self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", "all",
                          "--rulefilter", "Whoami")
        if with_valid_rules:
            argv.extend(["-r", str(broken)])
        else:
            argv[argv.index("-r") + 1] = str(broken)

        assert self._exit_code(argv) == 1
        assert not timeline.exists()
        assert broken_name in (tmp_path / "test.log").read_text()

    @pytest.mark.parametrize("quiet_flags", [(), ("--quiet", "-n")])
    def test_all_events_summary_names_the_partly_read_input(self, tmp_path, capsys, quiet_flags):
        timeline = tmp_path / "timeline.jsonl"
        argv = self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", "all",
                          "--unified-db", *quiet_flags, files=2)
        with (tmp_path / "events" / "events1.json").open("a") as handle:
            handle.write("\n{invalid JSON\n")

        with patch("sys.argv", argv):
            zircolite_script.main()

        summary = capsys.readouterr().out.split("Summary")[-1]
        assert "Scan partial" in summary
        assert "2 source rows, 2 with direct matches" in summary
        assert "2 direct matches, 0 correlation rows" in summary
        assert "0 unlinked results, 0 unresolved evidence" in summary
        assert "Timeline status" in summary
        assert "partial" in summary.lower()
        assert "events1.json" in summary
        assert "events0.json" not in summary

    def test_rule_errors_alone_mark_no_input_incomplete(self):
        """Every record was read; only reading in part, failing or stopping names an input."""
        records = [
            {"sources": ["a.json", "b.json"], "status": "partial", "rule_errors": {"Broken": "no such column"}},
            {"sources": ["c.json [1/2]"], "status": "partial", "rule_errors": {"Broken": "no such column"},
             "input_slice": {"source": "c.json", "index": 0, "count": 2}},
            {"sources": ["d.json", "e.json"], "status": "partial", "rule_errors": {"Broken": "x"},
             "incomplete_sources": ["e.json"]},
            {"sources": ["f.json"], "status": "partial"},
        ]
        selected = [Path(name) for name in ["a.json", "b.json", "c.json", "d.json", "e.json", "f.json"]]

        assert zircolite_script._timeline_incomplete_sources(records, selected, interrupted=False) == [
            "e.json", "f.json",
        ]

    @pytest.mark.parametrize(("ruleset_load_failed", "rule_errors", "sources", "reason"), [
        (True, {}, [], "rulesets not loaded"),
        (False, {"Broken": "no such column"}, [], "rule errors"),
        (False, {}, ["events1.json"], "inputs read in part"),
        (True, {"Broken": "x"}, ["events1.json"], "inputs read in part, rule errors, rulesets not loaded"),
    ])
    def test_a_partial_timeline_names_what_made_it_partial(self, capsys, ruleset_load_failed, rule_errors,
                                                           sources, reason):
        from zircolite.timeline import TimelineStats
        from zircolite.utils import MemoryTracker

        performance = {"wall_seconds": 1, "status": "partial", "stage_seconds": {},
                       "settings": {"executor_selected": "sequential"},
                       "files": [{"flattening": {"requested": "auto", "selected": "python"}, "prefilter": [],
                                  "rule_errors": rule_errors}]}
        timeline = TimelineStats(rows=2, events=2, matched_events=0, direct_matches=0, correlations=0,
                                 unlinked=0, unresolved=0, unparsed=0, duplicates=0)
        zircolite_script.print_stats(MemoryTracker(logger=logging.getLogger("test")), time.time(),
                                     files_processed=1, total_events=2, performance=performance,
                                     timeline=("timeline.jsonl", timeline, False), timeline_scope="all",
                                     timeline_incomplete_sources=sources, ruleset_load_failed=ruleset_load_failed)

        # A long reason wraps inside the panel; read it without the borders.
        summary = " ".join(capsys.readouterr().out.replace("│", " ").split())
        assert f"Partial ({reason})" in summary
        assert "incomplete inputs or rule evaluation" not in summary

    def test_an_interruption_only_lists_sliced_inputs_without_complete_coverage(self):
        records = [
            {"sources": ["complete.evtx [1/2]"], "status": "complete",
             "input_slice": {"source": "complete.evtx", "index": 0, "count": 2}},
            {"sources": ["complete.evtx [2/2]"], "status": "complete",
             "input_slice": {"source": "complete.evtx", "index": 1, "count": 2}},
            {"sources": ["partial.evtx [1/2]"], "status": "complete",
             "input_slice": {"source": "partial.evtx", "index": 0, "count": 2}},
            {"sources": ["failed.evtx [1/2]"], "status": "failed",
             "input_slice": {"source": "failed.evtx", "index": 0, "count": 2}},
            {"sources": ["failed.evtx [2/2]"], "status": "complete",
             "input_slice": {"source": "failed.evtx", "index": 1, "count": 2}},
        ]
        selected = [Path(name) for name in ["complete.evtx", "failed.evtx", "partial.evtx", "pending.evtx"]]

        assert zircolite_script._timeline_incomplete_sources(records, selected, interrupted=True) == [
            "failed.evtx", "partial.evtx", "pending.evtx",
        ]

    @pytest.mark.parametrize("name", ["timeline.json", "timeline.txt"])
    def test_a_timeline_neither_csv_nor_jsonl_is_refused(self, tmp_path, name):
        assert self._exit_code(self._argv(tmp_path, "--timeline", str(tmp_path / name))) == 2

    @pytest.mark.parametrize("name", ["out.csv", "missing/timeline.csv"])
    def test_a_timeline_that_cannot_be_written_is_refused_before_the_run(self, tmp_path, name):
        (tmp_path / "out.csv").mkdir()

        with patch("zircolite.rules.RulesetHandler") as rulesets:
            assert self._exit_code(self._argv(tmp_path, "--timeline", str(tmp_path / name))) == 2
        rulesets.assert_not_called()

    @pytest.mark.usefixtures("in_tmp_cwd")
    def test_the_pipeline_list_ignores_timeline_settings(self, tmp_path):
        settings = tmp_path / "run.yaml"
        settings.write_text("output:\n  timeline: timeline.json\n")

        assert self._exit_code(["zircolite.py", "--pipeline-list", "-Y", str(settings)]) == 0

    def test_an_unknown_profile_is_refused(self, tmp_path, capsys):
        argv = self._argv(tmp_path, "--timeline", str(tmp_path / "t.csv"), "--timeline-profile", "standrd")

        assert self._exit_code(argv) == 2
        assert "Did you mean 'standard'?" in capsys.readouterr().out

    def test_multiple_orphan_timeline_flags_use_clean_grammar(self, tmp_path, capsys):
        argv = self._argv(tmp_path, "--timeline-scope", "all", "--timeline-profile", "minimal",
                          "--timezone", "UTC")

        assert self._exit_code(argv) == 2
        out = " ".join(capsys.readouterr().out.replace("│", " ").split())
        assert "--timeline-scope, --timeline-profile and --timezone only apply to a timeline." in out

    def test_the_timeline_cannot_collide_with_keepflat_ruleset_or_input_dir(self, tmp_path):
        keepflat_dir = tmp_path / "k"
        keepflat_dir.mkdir()
        keepflat = keepflat_dir / "flat.jsonl"
        assert self._exit_code(self._argv(keepflat_dir, "--keepflat", str(keepflat), "--timeline", str(keepflat))) == 2

        ruleset_dir = tmp_path / "r"
        ruleset_dir.mkdir()
        argv = self._argv(ruleset_dir)
        ruleset = Path(argv[argv.index("-r") + 1])
        renamed_ruleset = ruleset_dir / "rules.jsonl"
        ruleset.rename(renamed_ruleset)
        argv[argv.index("-r") + 1] = str(renamed_ruleset)
        assert self._exit_code([*argv, "--timeline", str(renamed_ruleset)]) == 2

        input_dir = tmp_path / "d"
        input_dir.mkdir()
        inside = input_dir / "events" / "timeline.csv"
        assert self._exit_code(self._argv(input_dir, "--timeline", str(inside))) == 2

        link_dir = tmp_path / "l"
        link_dir.mkdir()
        argv = self._argv(link_dir)
        source = link_dir / "events" / "events0.json"
        linked = link_dir / "alias.jsonl"
        os.link(source, linked)
        assert self._exit_code([*argv, "--timeline", str(linked)]) == 2

    def test_timeline_span_is_shown_in_summary(self, capsys):
        from zircolite.package_spool import time_microseconds
        from zircolite.timeline import TimelineStats
        from zircolite.utils import MemoryTracker

        stats = TimelineStats(
            rows=4, events=4, matched_events=2, direct_matches=2,
            first_instant=time_microseconds("2024-06-15T10:00:00Z", "iso"),
            last_instant=time_microseconds("2024-06-15T14:32:10Z", "iso"),
        )
        for scope in ("detections", "all"):
            zircolite_script.print_stats(
                MemoryTracker(logger=logging.getLogger("test")), time.time(),
                files_processed=1, total_events=4,
                timeline=("timeline.jsonl", stats, False),
                timeline_scope=scope,
                timeline_timezone="+02:00",
            )
            out = capsys.readouterr().out
            assert "Timeline span" in out
            assert "2024-06-15 12:00:00+02:00 → 2024-06-15 16:32:10+02:00" in out

    def test_an_unknown_timezone_is_refused(self, tmp_path):
        argv = self._argv(tmp_path, "--timeline", str(tmp_path / "t.csv"), "--timezone", "Mars/Olympus")

        assert self._exit_code(argv) == 2

    def test_the_timezone_reaches_the_timeline(self, tmp_path):
        timeline = tmp_path / "timeline.jsonl"

        with patch("sys.argv", self._argv(tmp_path, "--timeline", str(timeline), "--timezone", "+05:30")):
            zircolite_script.main()

        assert json.loads(timeline.read_text().splitlines()[0])["Timestamp"] == "2024-01-01T05:30:00.000000+05:30"

    def test_a_broken_timeline_configuration_fails_the_run(self, tmp_path, capsys):
        broken = tmp_path / "timeline.yaml"
        broken.write_text("columns: {}\nprofiles: {}\n")
        argv = self._argv(tmp_path, "--timeline", str(tmp_path / "t.csv"), "--timeline-config", str(broken))

        assert self._exit_code(argv) == 1
        assert "Invalid Timeline Configuration" in capsys.readouterr().out
        assert "Invalid timeline configuration" in (tmp_path / "test.log").read_text()

    def test_the_timeline_cannot_replace_another_output(self, tmp_path):
        target = tmp_path / "detected.csv"
        argv = self._argv(tmp_path, "--csv", "-o", str(target), "--timeline", str(target))

        assert self._exit_code(argv) == 2

    def test_the_timeline_cannot_replace_an_input(self, tmp_path):
        argv = self._argv(tmp_path)
        source = tmp_path / "events" / "events0.json"
        renamed = source.with_suffix(".jsonl")
        source.rename(renamed)
        argv[argv.index("-e") + 1] = str(renamed)

        assert self._exit_code([*argv, "--timeline", str(renamed)]) == 2

    def test_rule_tests_have_no_timeline(self, tmp_path):
        cases = tmp_path / "cases.json"
        cases.write_text("[]")
        argv = self._argv(tmp_path, "--test-rules", str(cases), "--timeline", str(tmp_path / "t.csv"))

        assert self._exit_code(argv) == 2

    @pytest.mark.parametrize("scope", ["detections", "all"])
    def test_an_interrupted_run_writes_the_rows_found(self, tmp_path, capsys, scope):
        from zircolite.core import ZircoliteCore
        from zircolite.shutdown import request_shutdown, reset_shutdown_state

        timeline = tmp_path / "timeline.jsonl"
        execute = ZircoliteCore.execute_ruleset

        def first_file_then_interrupt(self, *args, **kwargs):
            execute(self, *args, **kwargs)
            request_shutdown()

        argv = self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", scope,
                          "--no-parallel", "--no-auto-mode", files=2)
        try:
            with patch.object(ZircoliteCore, "execute_ruleset", first_file_then_interrupt):
                assert self._exit_code(argv) == 130
        finally:
            reset_shutdown_state()

        # One file was done when Ctrl+C came: its row is there, the other file's is not
        [row] = [json.loads(line) for line in timeline.read_text().splitlines()]
        assert row["Details"].startswith("CommandLine: whoami ")
        summary = capsys.readouterr().out.split("Summary")[-1]
        assert "Scan interrupted" in summary
        if scope == "all":
            missed_index = 1 - int(row["Details"][-1])
            assert "Partial (interrupted)" in summary
            assert f"events{missed_index}.json" in summary

    def test_a_failed_part_fails_the_run(self, tmp_path):
        from zircolite.timeline import TimelinePart

        timeline = tmp_path / "timeline.csv"
        with patch.object(TimelinePart, "sink", lambda self, result: setattr(self, "_error", "disk full")):
            assert self._exit_code(self._argv(tmp_path, "--timeline", str(timeline), "--timeline-scope", "detections")) == 1

        assert not timeline.exists()


class TestCLITimeFiltering:
    """Tests for time-based filtering."""

    def test_after_filter(self, tmp_path):
        """Test -A (after) filter excludes old events."""
        events_file = tmp_path / "events.json"
        # Event from 2020, should be filtered out
        events_file.write_text(json.dumps({
            "Event": {
                "System": {
                    "EventID": 1,
                    "TimeCreated": {"#attributes": {"SystemTime": "2020-01-01T10:00:00"}}
                },
                "EventData": {"CommandLine": "powershell.exe"}
            }
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.System.TimeCreated.#attributes.SystemTime": "SystemTime",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Filter to only events after 2024
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-A', '2024-01-01T00:00:00', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have no detections (event was filtered)
        assert len(detections) == 0

    def test_before_filter(self, tmp_path):
        """Test -B (before) filter excludes future events."""
        events_file = tmp_path / "events.json"
        # Event from 2030, should be filtered out
        events_file.write_text(json.dumps({
            "Event": {
                "System": {
                    "EventID": 1,
                    "TimeCreated": {"#attributes": {"SystemTime": "2030-01-01T10:00:00"}}
                },
                "EventData": {"CommandLine": "powershell.exe"}
            }
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.System.TimeCreated.#attributes.SystemTime": "SystemTime",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Filter to only events before 2025
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-B', '2025-01-01T00:00:00', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have no detections (event was filtered)
        assert len(detections) == 0


class TestCLILimitOption:
    """Tests for result limiting."""

    def test_limit_discards_high_volume_results(self, tmp_path):
        """Test -L limit discards results exceeding threshold."""
        # Create many matching events
        events = []
        for i in range(20):
            events.append(json.dumps({
                "Event": {
                    "System": {"EventID": 1},
                    "EventData": {"CommandLine": f"powershell.exe test{i}"}
                }
            }))

        events_file = tmp_path / "events.json"
        events_file.write_text("\n".join(events))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Set limit to 5 (rule matches 20 events, exceeds limit)
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-L', '5', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Results should be empty (20 > 5 limit)
        assert len(detections) == 0


class TestCLIMultipleFiles:
    """Tests for processing multiple files."""

    def test_process_directory_of_json_files(self, tmp_path):
        """Test processing a directory with multiple JSON files."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create multiple JSON files
        for i in range(3):
            events_file = events_dir / f"events_{i}.json"
            events_file.write_text(json.dumps({
                "Event": {
                    "System": {"EventID": 1},
                    "EventData": {"CommandLine": f"powershell.exe test{i}"}
                }
            }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have detections from all files
        assert len(detections) >= 1

    def test_select_filter(self, tmp_path):
        """Test -s (select) filter to process only matching files."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create files with different names
        # Distinguishable payloads: identical ones would pass even if -s were
        # ignored entirely, which is exactly what this test exists to catch.
        (events_dir / "important_events.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1},
                      "EventData": {"CommandLine": "powershell.exe -selected"}}
        }))
        (events_dir / "other_events.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1},
                      "EventData": {"CommandLine": "powershell.exe -excluded"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Select only "important" files
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-s', 'important', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        command_lines = _matched_command_lines(output_file)
        assert "powershell.exe -selected" in command_lines
        assert "powershell.exe -excluded" not in command_lines

    def test_avoid_filter(self, tmp_path):
        """Test -a (avoid) filter to skip matching files."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create files
        # Distinguishable payloads: identical ones would pass even if -a were
        # ignored entirely, which is exactly what this test exists to catch.
        (events_dir / "good_events.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1},
                      "EventData": {"CommandLine": "powershell.exe -kept"}}
        }))
        (events_dir / "skip_events.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1},
                      "EventData": {"CommandLine": "powershell.exe -avoided"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        # Avoid "skip" files
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-a', 'skip', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        command_lines = _matched_command_lines(output_file)
        assert "powershell.exe -kept" in command_lines
        assert "powershell.exe -avoided" not in command_lines

    @pytest.mark.parametrize("mode", [("--no-parallel",), ("-w", "2")], ids=["sequential", "parallel"])
    @pytest.mark.parametrize("full", [False, True], ids=["default", "full"])
    def test_file_list_after_a_multi_file_run(self, tmp_path, capsys, monkeypatch, mode, full):
        """Five files with the most detections by default; every file with --full-file-list."""
        # An earlier --quiet run leaves quiet mode on, which hides the listing.
        monkeypatch.setattr(sys.modules["zircolite.console"], "_quiet_mode", False)
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        command_lines = [f"powershell.exe test{i}" for i in range(6)] + ["cmd.exe /c dir"]
        command_lines[5] += " special"
        for i, command_line in enumerate(command_lines):
            (events_dir / f"events_{i}.json").write_text(json.dumps({
                "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": command_line}}
            }))
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([
            {"title": "PowerShell", "id": "t-1", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]},
            {"title": "Special", "id": "t-2", "level": "high", "tags": [],
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%special%'"]},
        ]))
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [], "alias": {}, "split": {},
            "transforms_enabled": False, "transforms": {},
            "mappings": {"Event.System.EventID": "EventID",
                         "Event.EventData.CommandLine": "CommandLine"},
        }))
        argv = ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file),
                '-j', '-o', str(tmp_path / "out.json"), '--no-auto-mode', *mode, *get_log_arg(tmp_path)]
        if full:
            argv.append('--full-file-list')

        with patch('sys.argv', argv):
            zircolite_script.main()

        out = capsys.readouterr().out
        listing = out[out.index("Processed 7 files"):].split("Summary")[0]
        listed = re.findall(r"events_\d\.json", listing)
        if full:
            assert sorted(listed) == [f"events_{i}.json" for i in range(7)]
            assert "not listed" not in listing
        else:
            assert "Processed 7 files, 6 with detections" in listing
            assert listed == ["events_5.json", *(f"events_{i}.json" for i in range(4))]
            assert "2 more files not listed: --full-file-list lists every file" in listing


class TestCLIEmptyInputParity:
    """An empty input runs the rules in every mode, so aggregates agree."""

    @pytest.mark.parametrize("mode", [
        ["--no-parallel"],
        ["--no-auto-mode", "--parallel-workers", "2", "--executor", "thread"],
        ["--no-auto-mode", "--parallel-workers", "2", "--executor", "process"],
    ])
    def test_count_rule_on_an_empty_input(self, tmp_path, mode):
        inputs = tmp_path / "inputs"
        inputs.mkdir()
        (inputs / "empty.jsonl").write_text("")
        (inputs / "full.jsonl").write_text('{"Value": "event"}\n')
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "no events", "rule": ["SELECT COUNT(*) AS n FROM logs HAVING COUNT(*)=0"]}]))
        output = tmp_path / "out.json"
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(inputs), "-r", str(rules),
            "-j", "-o", str(output), "-l", str(tmp_path / "run.log"), "--quiet", *mode,
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr
        detections = json.loads(output.read_text())
        assert [(d["title"], d["matches"]) for d in detections] == [("no events", [{"n": 0}])]


class TestCLIDatabaseOperations:
    """Tests for database operations."""

    def test_save_db_to_disk(self, tmp_path):
        """Test -d flag saves database to disk."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"
        # Use absolute path for db file
        db_file = tmp_path / "testdb.db"

        # Change to tmp_path to ensure db file is created there
        original_cwd = os.getcwd()
        try:
            os.chdir(tmp_path)

            with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-d', str(db_file), *get_log_arg(tmp_path)]):
                zircolite_script.main()

            # Database file should be created (with suffix for single-file processing)
            # The filename pattern is: {db_stem}_{source_filename}{db_suffix}
            db_files = list(tmp_path.glob("testdb*.db"))
            assert len(db_files) >= 1
        finally:
            os.chdir(original_cwd)

    def test_db_input_mode(self, tmp_path, test_logger):
        """Test --db-input mode loads existing database."""
        # First, create a database
        from zircolite import ProcessingConfig, ZircoliteCore

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        # Create and populate a database
        proc_config = ProcessingConfig(disable_progress=True)
        zircore = ZircoliteCore(str(config_file), processing_config=proc_config, logger=test_logger)
        field_stmt = "EventID TEXT, CommandLine TEXT"
        zircore.create_db(field_stmt)
        zircore.insert_data_to_db({"EventID": "1", "CommandLine": "test"})

        db_file = tmp_path / "test.db"
        zircore.save_db_to_disk(str(db_file))
        zircore.close()

        # Now test loading it via CLI
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(db_file), '-r', str(ruleset_file), '-c', str(config_file), '--db-input', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()


class TestCLITemplateGeneration:
    """Tests for template-based output generation."""

    @pytest.mark.parametrize("db_input", [False, True])
    @pytest.mark.parametrize("shortcut", [False, True])
    def test_template_output_cannot_replace_an_input(self, tmp_path, db_input, shortcut):
        from contextlib import closing
        if db_input:
            source = tmp_path / "events.db"
            with closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY, Value TEXT)")
                db.execute("INSERT INTO logs(Value) VALUES ('a')")
                db.commit()
            options = ["-D"]
        else:
            source = tmp_path / "events.jsonl"
            source.write_text('{"Value": "a"}\n')
            options = ["-j"]
        original = source.read_bytes()
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
        if shortcut:
            options += ["--navigator-output", str(source)]
        else:
            options += ["-t", str(WORKSPACE_ROOT / "templates" / "exportNDJSON.tmpl"), "-T", str(source)]
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(source), "-r", str(rules),
            "-o", str(tmp_path / "out.json"), "-l", str(tmp_path / "run.log"), "--quiet", *options,
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert result.returncode == 2, result.stdout + result.stderr
        assert "Template output" in result.stdout + result.stderr
        assert source.read_bytes() == original

    @pytest.mark.parametrize("mode", [["--no-parallel"], ["--unified-db"], ["--executor", "process"]])
    def test_shipped_row_export_is_the_same_in_every_mode(self, tmp_path, mode):
        """Row exports are written by each working database's rules, then joined; no match list is kept."""
        events = tmp_path / "events"
        events.mkdir()
        for name, values in (("a.jsonl", ["x1", "x2"]), ("b.jsonl", ["x3"])):
            (events / name).write_text("".join(json.dumps({"Value": v, "Text": "é<&'>"}) + "\n" for v in values))
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "id": "r", "level": "low", "description": "d",
                                      "rule": ["SELECT * FROM logs"]}]))
        output = tmp_path / "out.jsonl"
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(events), "-j", "-r", str(rules),
            "-o", str(tmp_path / "out.json"), "-l", str(tmp_path / "run.log"), "--quiet", *mode,
            "-t", str(WORKSPACE_ROOT / "templates" / "exportNDJSON.tmpl"), "-T", str(output),
        ], cwd=tmp_path, capture_output=True, text=True, timeout=120)

        assert result.returncode == 0, result.stdout + result.stderr
        lines = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        assert sorted(line["Value"] for line in lines) == ["x1", "x2", "x3"]
        assert all(line["title"] == "all" and line["Text"] == "é<&'>" for line in lines)
        assert not list(tmp_path.glob("tmp-zircolite-exports-*")), "the spool goes with the run"

    def test_a_refused_run_leaves_no_export_spool(self, tmp_path):
        events = tmp_path / "events.jsonl"
        events.write_text('{"Value": "a"}\n')
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
        (tmp_path / "existing.db").write_bytes(b"")
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(events), "-j", "-r", str(rules),
            "-o", str(tmp_path / "out.json"), "-l", str(tmp_path / "run.log"), "--quiet",
            "--dbfile", str(tmp_path / "existing.db"),
            "-t", str(WORKSPACE_ROOT / "templates" / "exportNDJSON.tmpl"), "-T", str(tmp_path / "out.jsonl"),
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)

        assert result.returncode == 2, result.stdout + result.stderr
        assert not list(tmp_path.glob("tmp-zircolite-exports-*"))

    def test_a_row_export_without_collected_rows_is_an_error(self, tmp_path, test_logger):
        from zircolite.cli import _spooled_exports
        from zircolite.exports import ExportError, ExportSpool
        from zircolite.processing import ProcessingContext
        from zircolite.utils import MemoryTracker

        ctx = ProcessingContext(
            config="", logger=test_logger, no_output=True, events_after=time.gmtime(0), events_before=time.gmtime(0),
            limit=-1, csv_mode=False, time_field="SystemTime", db_location=":memory:", delimiter=";", rulesets=[],
            outfile="out.json", ready_for_templating=True, package=False, dbfile=None, keepflat=False,
            memory_tracker=MemoryTracker(logger=test_logger),
            export_spool=ExportSpool(directory=str(tmp_path), kinds=("ndjson",), time_field="SystemTime"))

        with pytest.raises(ExportError, match="splunk"):
            _spooled_exports(ctx)("splunk", str(tmp_path / "out.json"), False)
        assert not (tmp_path / "out.json").exists()

    def test_duplicate_export_kind_outputs_both_receive_full_file(self, tmp_path):
        events = tmp_path / "events.jsonl"
        events.write_text('{"Value": "x1"}\n{"Value": "x2"}\n')
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "id": "r1", "rule": ["SELECT * FROM logs"]}]))
        ndjson = str(WORKSPACE_ROOT / "templates" / "exportNDJSON.tmpl")
        first = tmp_path / "first.jsonl"
        second = tmp_path / "second.jsonl"
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(events), "-j", "-r", str(rules),
            "-o", str(tmp_path / "out.json"), "-l", str(tmp_path / "run.log"), "--quiet",
            "--no-auto-mode", "--no-parallel",
            "-t", ndjson, "-T", str(first),
            "-t", ndjson, "-T", str(second),
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr
        assert first.read_bytes() == second.read_bytes()
        assert len(first.read_text(encoding="utf-8").splitlines()) == 2

    def test_sarif_parallel_evtx_run_matches_jinja(self, tmp_path):
        from zircolite.processing import ProcessingContext, _slicing_possible
        from zircolite.templates import _make_jinja2_env
        from zircolite.utils import MemoryTracker

        sample = WORKSPACE_ROOT / "tests" / "fixtures" / "sample_bitsadmin.evtx"
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "BITS", "id": "b1", "level": "medium",
                                      "description": "bits check", "tags": ["attack.t1197"],
                                      "rule": ["SELECT * FROM logs"]}]))
        sarif_tmpl = WORKSPACE_ROOT / "templates" / "exportForSARIF.tmpl"
        sarif_out = tmp_path / "out.sarif"
        det_out = tmp_path / "det.json"
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(sample), "-r", str(rules),
            "-o", str(det_out), "-l", str(tmp_path / "run.log"), "--quiet",
            "--executor", "process", "--parallel-workers", "2",
            "-t", str(sarif_tmpl), "-T", str(sarif_out),
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr
        detections = json.loads(det_out.read_text(encoding="utf-8"))
        expected = json.loads(
            _make_jinja2_env().from_string(sarif_tmpl.read_text(encoding="utf-8")).render(
                data=detections, timeField="SystemTime"
            )
        )
        assert json.loads(sarif_out.read_text(encoding="utf-8")) == expected

        ctx = ProcessingContext(
            config="", logger=logging.getLogger("t"), no_output=True,
            events_after=time.strptime("1970-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            events_before=time.strptime("9999-12-31T23:59:59", "%Y-%m-%dT%H:%M:%S"),
            limit=-1, csv_mode=False, time_field="SystemTime", db_location=":memory:",
            delimiter=";", rulesets=[{"title": "BITS", "rule": ["SELECT * FROM logs"]}],
            outfile="out.json", ready_for_templating=True, package=False, dbfile=None,
            keepflat=False, memory_tracker=MemoryTracker(), retain_results=False,
        )
        assert _slicing_possible(ctx, "evtx") is True

    def test_template_output(self, tmp_path):
        """Test template output generation."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        template_file = tmp_path / "template.tmpl"
        template_file.write_text("""{% for elem in data %}
Alert: {{ elem.title }} ({{ elem.rule_level }})
{% endfor %}""")

        output_file = tmp_path / "detected_events.json"
        template_output = tmp_path / "alerts.txt"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--template', str(template_file), '--templateOutput', str(template_output), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        assert template_output.exists()

        with open(template_output) as f:
            content = f.read()
        assert "Alert:" in content

    def test_template_append_accumulates_across_runs(self, tmp_path):
        """--template-append should append to existing template output across runs."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        template_file = tmp_path / "template.tmpl"
        template_file.write_text("RUN|")

        output_file = tmp_path / "detected_events.json"
        template_output = tmp_path / "alerts.txt"

        argv_base = ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--template', str(template_file), '--templateOutput', str(template_output), '--template-append', *get_log_arg(tmp_path)]

        with patch('sys.argv', argv_base):
            zircolite_script.main()
        with patch('sys.argv', argv_base):
            zircolite_script.main()

        assert template_output.read_text() == "RUN|RUN|"

    def test_template_append_disabled_overwrites(self, tmp_path):
        """Without --template-append, repeated runs overwrite the template output."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        template_file = tmp_path / "template.tmpl"
        template_file.write_text("ONCE")

        output_file = tmp_path / "detected_events.json"
        template_output = tmp_path / "alerts.txt"

        argv_base = ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--template', str(template_file), '--templateOutput', str(template_output), *get_log_arg(tmp_path)]

        with patch('sys.argv', argv_base):
            zircolite_script.main()
        with patch('sys.argv', argv_base):
            zircolite_script.main()

        assert template_output.read_text() == "ONCE"

    def test_navigator_output_creates_empty_layer_without_detections(self, tmp_path):
        """--navigator-output should emit a valid empty layer when no rules match."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        nav_output = tmp_path / "navigator.json"
        original_cwd = os.getcwd()
        try:
            os.chdir(WORKSPACE_ROOT)
            with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-j', '--navigator-output', str(nav_output), *get_log_arg(tmp_path)]):
                zircolite_script.main()
        finally:
            os.chdir(original_cwd)

        layer = json.loads(nav_output.read_text())
        assert layer["techniques"] == []
        assert layer["name"] == "Zircolite Detected ATT&CK Techniques"
        assert layer["domain"] == "enterprise-attack"
        assert layer["versions"]["layer"] == "4.5"
        assert isinstance(layer["legendItems"], list) and layer["legendItems"]
        assert isinstance(layer["filters"]["platforms"], list)

    def test_template_with_navigator_output_reports_count_mismatch(self, tmp_path):
        """Shortcut initialization should not crash when templateOutput is absent."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        template_file = tmp_path / "template.tmpl"
        template_file.write_text("{{ data | length }}")

        original_cwd = os.getcwd()
        try:
            os.chdir(WORKSPACE_ROOT)
            with pytest.raises(SystemExit) as exc_info, patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-j', '--template', str(template_file), '--navigator-output', str(tmp_path / "navigator.json"), *get_log_arg(tmp_path)]):
                zircolite_script.main()
        finally:
            os.chdir(original_cwd)

        assert exc_info.value.code == 1


class TestCLIPackage:
    """--package writes a viewer package holding every event and every hit."""

    RULE: ClassVar[dict] = {"title": "Test Rule", "id": "test-001", "level": "high", "tags": ["attack.execution"],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]}

    EVENTS: ClassVar[list] = [
        {"Event": {"System": {"EventID": 1, "Channel": "Security"}, "EventData": {"CommandLine": "powershell.exe"}}},
        {"Event": {"System": {"EventID": 2, "Channel": "Other"}, "EventData": {"CommandLine": "cmd.exe"}}},
    ]
    LAYOUTS: ClassVar[dict] = {
        "sequential": ["--no-parallel"],
        "unified": ["--unified-db"],
        "thread": ["--executor", "thread", "--parallel-workers", "2"],
    }

    def run(self, tmp_path, *extra, events=None, rules=None, expect_exit=None, inputs=None, input_format="-j",
            package_args=("--package",)):
        if inputs is None:
            inputs = tmp_path / "events.json"
            inputs.write_text("\n".join(json.dumps(e) for e in (events or self.EVENTS)), encoding="utf-8")
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps(rules if rules is not None else [self.RULE]), encoding="utf-8")
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [], "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
            "mappings": {"Event.System.EventID": "EventID", "Event.System.Channel": "Channel",
                         "Event.EventData.CommandLine": "CommandLine"}}), encoding="utf-8")
        package_dir = tmp_path / "pkg"
        package_dir.mkdir(exist_ok=True)
        argv = ['zircolite.py', '-e', str(inputs), '-r', str(ruleset_file), '-c', str(config_file), input_format,
                '-o', str(tmp_path / "out.json"), *package_args, '--package-dir', str(package_dir),
                *get_log_arg(tmp_path), *extra]
        original_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            with patch('sys.argv', argv):
                if expect_exit is None:
                    zircolite_script.main()
                else:
                    with pytest.raises(SystemExit) as excinfo:
                        zircolite_script.main()
                    assert excinfo.value.code == expect_exit
        finally:
            os.chdir(original_cwd)
        return package_dir

    def test_package_holds_every_event_and_the_hits(self, tmp_path, read_package):
        package_dir = self.run(tmp_path)

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, files = read_package(target)
        assert manifest["totals"]["events"] == 2
        assert "explore.parquet" not in files
        assert manifest["totals"]["hits"] == 1 and manifest["totals"]["rules_matched"] == 1
        _, rows = parquet_rows(files["events.parquet"], tmp_path, "SELECT CommandLine FROM t ORDER BY _zl_uid")
        assert rows == [("powershell.exe",), ("cmd.exe",)]
        assert not list(package_dir.glob("tmp-zircolite-package-*"))

    @pytest.mark.parametrize("use_yaml", [False, True])
    def test_explore_index_alone_builds_a_package(self, tmp_path, read_package, use_yaml):
        config = tmp_path / "run.yaml"
        config.write_text("output:\n  package_explore_index: true\n")
        package_args = ("-Y", str(config)) if use_yaml else ("--package-explore-index",)
        package_dir = self.run(tmp_path, package_args=package_args)
        (target,) = package_dir.glob("zircolite-package-*.zip")
        _, files = read_package(target)
        _, rows = parquet_rows(files["explore.parquet"], tmp_path, "SELECT EventID, Channel FROM t ORDER BY _zl_uid")
        assert rows == [(1, "Security"), (2, "Other")]

    def test_unified_working_database_is_released_before_package_build(self, tmp_path, monkeypatch, read_package):
        from zircolite.package import PackageBuilder

        working = tmp_path / "working"
        working.mkdir()
        build = PackageBuilder.build

        def build_after_close(builder, **kwargs):
            assert list(working.iterdir()) == []
            return build(builder, **kwargs)

        monkeypatch.setattr(PackageBuilder, "build", build_after_close)
        package_dir = self.run(tmp_path, "--unified-db", "--working-db", "disk", "--working-db-dir", str(working),
                               "--profile-rules")

        (target,) = package_dir.glob("zircolite-package-*.zip")
        assert read_package(target)[0]["totals"]["hits"] == 1

    def test_package_written_without_detections(self, tmp_path, read_package):
        package_dir = self.run(tmp_path, rules=[{**self.RULE, "rule": ["SELECT * FROM logs WHERE 0"]}])

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        assert manifest["totals"]["events"] == 2 and manifest["totals"]["hits"] == 0

    def test_package_turns_the_event_filter_off(self, tmp_path, read_package):
        security_only = {**self.RULE, "rule": ["SELECT * FROM logs WHERE Channel = 'Security' AND EventID = '1'"]}

        package_dir = self.run(tmp_path, rules=[security_only])

        (target,) = package_dir.glob("zircolite-package-*.zip")
        assert read_package(target)[0]["totals"]["events"] == 2
        assert "--package keeps every event" in (tmp_path / "test.log").read_text(encoding="utf-8")

    def test_package_with_csv_links_hits(self, tmp_path, read_package):
        package_dir = self.run(tmp_path, "--csv")

        (target,) = package_dir.glob("zircolite-package-*.zip")
        assert read_package(target)[0]["totals"]["hits"] == 1

    def test_missing_viewer_exits_before_processing(self, tmp_path, monkeypatch):
        from zircolite import package

        def missing():
            raise package.PackageError("the viewer is missing app.js")

        monkeypatch.setattr(package, "find_viewer", missing)
        self.run(tmp_path, expect_exit=1)

        assert not (tmp_path / "out.json").exists()

    def test_export_failure_exits_one_with_detections_written(self, tmp_path, monkeypatch):
        from zircolite.package_spool import PackageError, PartWriter

        def broken(self, connection, progress=None):
            raise PackageError("disk full")

        monkeypatch.setattr(PartWriter, "export_events", broken)
        package_dir = self.run(tmp_path, expect_exit=1)

        assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))[0]["title"] == "Test Rule"
        assert list(package_dir.iterdir()) == []

    def two_inputs(self, tmp_path, second):
        inputs = tmp_path / "inputs"
        inputs.mkdir()
        (inputs / "a.json").write_text(json.dumps(self.EVENTS[0]), encoding="utf-8")
        (inputs / "b.json").write_text(second, encoding="utf-8")
        return inputs

    @pytest.mark.parametrize("layout", ["sequential", "unified", "thread"])
    def test_an_input_read_in_part_is_marked_partial(self, tmp_path, read_package, layout):
        inputs = self.two_inputs(tmp_path, json.dumps(self.EVENTS[1]) + "\n{not json\n")

        package_dir = self.run(tmp_path, "--no-auto-mode", *self.LAYOUTS[layout], inputs=inputs)

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        parts = {tuple(Path(s).name for s in p["sources"]): (p["status"], [Path(s).name for s in p["unreadable"]])
                 for p in manifest["parts"]}
        if layout == "unified":
            assert parts == {("a.json", "b.json"): ("partial", ["b.json"])}
        else:
            assert parts == {("a.json",): ("complete", []), ("b.json",): ("partial", ["b.json"])}
        assert manifest["totals"]["events"] == 2
        assert manifest["failed_sources"] == []
        assert any(w.startswith("1 input(s) could be read only in part or not at all: ") and w.endswith("b.json")
                   for w in manifest["warnings"])

    def test_a_failed_worker_is_listed_as_a_failed_source(self, tmp_path, read_package, monkeypatch):
        from zircolite.core import ZircoliteCore

        streaming = ZircoliteCore.run_streaming

        def dies_on_b(self, log_files, *args, **kwargs):
            if Path(log_files[0]).name == "b.json":
                raise RuntimeError("worker died")
            return streaming(self, log_files, *args, **kwargs)

        monkeypatch.setattr(ZircoliteCore, "run_streaming", dies_on_b)
        inputs = self.two_inputs(tmp_path, json.dumps(self.EVENTS[1]))

        package_dir = self.run(tmp_path, "--no-auto-mode", *self.LAYOUTS["thread"], inputs=inputs)

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        assert [Path(source).name for source in manifest["failed_sources"]] == ["b.json"]
        assert "1 input(s) failed to process and are not in this package" in manifest["warnings"]
        assert manifest["totals"]["events"] == 1

    def databases(self, tmp_path):
        databases = tmp_path / "dbs"
        databases.mkdir()
        connection = sqlite3.connect(databases / "good.db")
        connection.execute("CREATE TABLE logs (row_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                           "CommandLine TEXT COLLATE NOCASE)")
        connection.executemany("INSERT INTO logs (CommandLine) VALUES (?)", [("powershell.exe",), ("cmd.exe",)])
        connection.commit()
        connection.close()
        return databases

    def test_an_unloadable_database_is_listed_as_a_failed_source(self, tmp_path, read_package):
        databases = self.databases(tmp_path)
        (databases / "bad.db").write_bytes(b"not a database " * 300)

        package_dir = self.run(tmp_path, inputs=databases, input_format="-D")

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        assert [Path(source).name for source in manifest["failed_sources"]] == ["bad.db"]
        assert "1 input(s) failed to process and are not in this package" in manifest["warnings"]
        assert manifest["totals"]["events"] == 2 and manifest["totals"]["hits"] == 1

    def test_database_input_records_the_time_range_as_not_applied(self, tmp_path, read_package):
        # A saved database is read whole: --after and --before are ignored for it.
        package_dir = self.run(tmp_path, "-A", "2030-01-01T00:00:00", inputs=self.databases(tmp_path),
                               input_format="-D")

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        assert (manifest["run"]["after"], manifest["run"]["before"]) == (None, None)
        assert manifest["run"]["mode"] == "database input"
        assert manifest["totals"]["events"] == 2

    def test_event_input_records_the_time_range(self, tmp_path, read_package):
        package_dir = self.run(tmp_path, "-A", "2001-01-01T00:00:00")

        (target,) = package_dir.glob("zircolite-package-*.zip")
        manifest, _ = read_package(target)
        assert manifest["run"]["after"] == "2001-01-01T00:00:00"
        assert manifest["run"]["before"] == "9999-12-12T23:59:59"

    def test_a_package_missing_ingested_events_fails_the_run(self, tmp_path, monkeypatch):
        from zircolite.package_spool import PartWriter

        export = PartWriter.export_events

        def loses_one(self, connection, progress=None):
            export(self, connection, progress)
            self.record.events -= 1

        monkeypatch.setattr(PartWriter, "export_events", loses_one)
        package_dir = self.run(tmp_path, expect_exit=1)

        assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))[0]["title"] == "Test Rule"
        assert list(package_dir.iterdir()) == []
        assert "1 events where the run ingested 2" in (tmp_path / "test.log").read_text(encoding="utf-8")

    def test_matches_are_not_held_in_memory_for_the_package(self, tmp_path, monkeypatch):
        seen = {}
        original = zircolite_script.ProcessingContext

        def capture(**kwargs):
            seen.update(kwargs)
            return original(**kwargs)

        monkeypatch.setattr(zircolite_script, "ProcessingContext", capture)
        self.run(tmp_path)

        assert seen["retain_results"] is False
        assert seen["event_filter"] is None


class TestCLINoLogOption:
    """Tests for no-log option."""

    def test_nolog_flag(self, tmp_path):
        """Test -n flag prevents log file creation (but also prevents output file)."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"
        log_file = tmp_path / "zircolite.log"

        # Change to tmp_path to check log file creation
        original_cwd = os.getcwd()
        try:
            os.chdir(tmp_path)

            with patch('sys.argv', [
                'zircolite.py',
                '-e', str(events_file),
                '-r', str(ruleset_file),
                '-c', str(config_file),
                '-j',
                '-o', str(output_file),
                '-n'
            ]):
                zircolite_script.main()

            # Log file should NOT exist
            assert not log_file.exists()
            # Note: output file also won't exist with -n flag (no_output=True)
        finally:
            os.chdir(original_cwd)

    def test_logfile_custom_path(self, tmp_path):
        """Test -l / --logfile writes log to the specified path."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        output_file = tmp_path / "out.json"
        custom_log = tmp_path / "custom.log"
        original_cwd = os.getcwd()
        try:
            os.chdir(tmp_path)
            with patch('sys.argv', [
                'zircolite.py',
                '-e', str(events_file),
                '-r', str(ruleset_file),
                '-c', str(config_file),
                '-j',
                '-o', str(output_file),
                '-l', str(custom_log)
            ]):
                zircolite_script.main()
            assert custom_log.exists()
            assert custom_log.read_text()
        finally:
            os.chdir(original_cwd)


class TestCLIAdvancedConfiguration:
    """Tests for Advanced Configuration options: --quiet, --debug, --timefield, --logs-encoding."""

    def test_timefield_used_for_filtering(self, tmp_path):
        """Test --timefield is used for time range filtering."""
        events_file = tmp_path / "events.json"
        events_file.write_text(json.dumps({
            "Event": {
                "System": {"EventID": 1},
                "EventData": {"CommandLine": "powershell.exe"},
                "@timestamp": "2020-06-15T12:00:00"
            }
        }))
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine",
                "Event.@timestamp": "timestamp"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        output_file = tmp_path / "out.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--timefield', 'timestamp', '-A', '2024-01-01T00:00:00', *get_log_arg(tmp_path)]):
            zircolite_script.main()
        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())
        # Event is from 2020, filter is after 2024 -> no detections
        assert len(detections) == 0

class TestCLIStrictEvtxParsing:
    """Tests for --strict EVTX parsing flag."""

    def test_strict_flag_default_false(self):
        """--strict defaults to False when not provided."""
        with patch('sys.argv', ['zircolite.py', '-v']):
            args = zircolite_script.parse_arguments()
            assert args.strict is False

    def test_strict_flag_sets_true(self):
        """--strict sets the strict attribute to True."""
        with patch('sys.argv', ['zircolite.py', '--strict', '-v']):
            args = zircolite_script.parse_arguments()
            assert args.strict is True


# Fixture files for Sysmon Linux, XML, EVTXtract, Auditd, and Winlogbeat (sanitized/cropped)
FIXTURES_DIR = WORKSPACE_ROOT / "tests" / "fixtures"
SYSMON_LINUX_FIXTURE = FIXTURES_DIR / "sysmon_linux_sample.log"
XML_EVENTS_FIXTURE = FIXTURES_DIR / "xml_events_sample.xml"
XML_USERDATA_NS_FIXTURE = FIXTURES_DIR / "xml_userdata_namespace_sample.xml"
EVTXTRACT_USERDATA_NS_FIXTURE = FIXTURES_DIR / "evtxtract_userdata_namespace_sample.log"
EVTXTRACT_FIXTURE = FIXTURES_DIR / "evtxtract_sample.log"
AUDITD_FIXTURE = FIXTURES_DIR / "audit_sample.log"
WINLOGBEAT_FIXTURE = FIXTURES_DIR / "winlogbeat_sysmon_sample.json"


def _minimal_config_for_events():
    """Minimal field mappings for Windows-style Event XML (Sysmon/XML/EVTXtract)."""
    return {
        "exclusions": [],
        "useless": [],
        "mappings": {
            "Event.System.EventID": "EventID",
            "Event.System.Channel": "Channel",
            "Event.System.Computer": "Computer",
            "Event.System.TimeCreated.#attributes.SystemTime": "SystemTime",
        },
        "alias": {},
        "split": {},
        "transforms_enabled": False,
        "transforms": {}
    }


class TestCLISysmonXmlEvtxtractInput:
    """Tests for -S/--sysmon-linux-input, -x/--xml-input, --evtxtract-input using fixtures."""

    @pytest.mark.parametrize(
        "fixture,flag,channel_field,marker",
        [
            (SYSMON_LINUX_FIXTURE, "-S", "Image", "%%"),
            (XML_EVENTS_FIXTURE, "-x", "Computer", "%%"),
            (EVTXTRACT_FIXTURE, "--evtxtract-input", "Computer", "%%"),
            (AUDITD_FIXTURE, "--auditd-input", "type", "%%"),
            (WINLOGBEAT_FIXTURE, "-j", "Computer", "%%"),
        ],
    )
    def test_each_input_format_ingests_and_matches(
        self, tmp_path, fixture, flag, channel_field, marker
    ):
        """Every format must ingest events and let a rule match them.

        These tests used to run with an empty ruleset and assert only that the
        output file existed, so they passed whether the format parsed or not --
        which is exactly how several silent ingestion bugs survived.
        """
        assert fixture.exists(), (
            f"missing tracked fixture {fixture}"
        )
        if flag == "-x":
            pytest.importorskip("lxml")

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Everything",
            "id": "match-all",
            "description": "matches any ingested event",
            "level": "high",
            "tags": [],
            "filename": "match_all.yml",
            "rule": [f'SELECT * FROM logs WHERE "{channel_field}" LIKE \'{marker}\''],
        }]))
        output_file = tmp_path / "out.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(fixture), '-r', str(ruleset_file), flag, '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        data = json.loads(output_file.read_text())
        assert data, f"{fixture.name} produced no detection: nothing was ingested"
        assert data[0]["count"] > 0
        assert data[0]["matches"], "a detection with no matching event is not a detection"

    @pytest.mark.parametrize(
        "fixture,flag",
        [
            # Event Viewer "Save As" export: events under an <Events> root
            (XML_USERDATA_NS_FIXTURE, "-x"),
            # EVTXtract output: the same records, concatenated
            (EVTXTRACT_USERDATA_NS_FIXTURE, "--evtxtract-input"),
        ],
    )
    def test_userdata_fields_match_despite_payload_namespace(self, tmp_path, fixture, flag):
        """UserData payloads carry their own xmlns (Security 1102's
        LogFileCleared, TerminalServices' EventXML). Their fields must get the
        same column names as from EVTX, or every rule on them silently misses.
        """
        assert fixture.exists(), (
            f"missing tracked fixture {fixture}"
        )
        pytest.importorskip("lxml")

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([
            {
                "title": "Security log cleared",
                "id": "userdata-1102",
                "description": "",
                "level": "high",
                "tags": [],
                "filename": "log_cleared.yml",
                "rule": ["SELECT * FROM logs WHERE EventID = 1102 AND SubjectUserName = 'bob'"],
            },
            {
                "title": "RDP logon",
                "id": "userdata-21",
                "description": "",
                "level": "high",
                "tags": [],
                "filename": "rdp_logon.yml",
                "rule": ["SELECT * FROM logs WHERE EventID = 21 AND Address = '10.0.0.5'"],
            },
        ]))
        output_file = tmp_path / "out.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(fixture), '-r', str(ruleset_file), flag, '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        data = json.loads(output_file.read_text())
        by_title = {d["title"]: d for d in data}
        assert set(by_title) == {"Security log cleared", "RDP logon"}
        cleared = by_title["Security log cleared"]["matches"][0]
        assert cleared["SubjectUserName"] == "bob"
        assert cleared["SubjectUserSid"] == "S-1-5-21-1111111111-2222222222-3333333333-1001"
        rdp = by_title["RDP logon"]["matches"][0]
        assert rdp["User"] == "LOCAL\\bob"
        for match in (cleared, rdp):
            assert not [k for k in match if "http" in k or "EventNS" in k], (
                f"namespace leaked into column names: {sorted(match)}"
            )

    def test_xml_without_root_element_is_read_whole(self, tmp_path):
        """The XML fixture holds two <Event> records and no element around them.

        Only the first one used to be ingested, so "count > 0" above kept
        passing while half the file went unread.
        """
        assert XML_EVENTS_FIXTURE.exists(), f"missing tracked fixture {XML_EVENTS_FIXTURE}"
        pytest.importorskip("lxml")
        records = XML_EVENTS_FIXTURE.read_text(encoding="utf-8").count("<Event ")
        assert records == 2

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Everything", "id": "match-all", "description": "", "level": "high",
            "tags": [], "filename": "match_all.yml", "rule": ["SELECT * FROM logs"],
        }]))
        output_file = tmp_path / "out.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(XML_EVENTS_FIXTURE), '-r', str(ruleset_file), '-x', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        data = json.loads(output_file.read_text())
        assert data[0]["count"] == records

    def test_real_evtx_file_end_to_end(self, tmp_path):
        """The default format had no end-to-end test at all.

        Every other EVTX test used non-existent files or a mocked parser, so
        nothing exercised the real pyevtx-rs reader through the CLI.
        """
        evtx = FIXTURES_DIR / "sample_bitsadmin.evtx"
        assert evtx.exists(), (
            f"missing tracked fixture {evtx}"
        )

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Sysmon process creation",
            "id": "evtx-e2e",
            "description": "",
            "level": "high",
            "tags": [],
            "filename": "e2e.yml",
            "rule": ["SELECT * FROM logs WHERE Channel LIKE '%Sysmon%' AND EventID = 1"],
        }]))
        output_file = tmp_path / "out.json"

        with patch('sys.argv', ['zircolite.py', '--evtx', str(evtx), '-r', str(ruleset_file), '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        data = json.loads(output_file.read_text())
        assert data, "the shipped EVTX fixture produced no detection"
        match = data[0]["matches"][0]
        # Real fields from the real parser, not a mock
        assert match["Channel"] == "Microsoft-Windows-Sysmon/Operational"
        assert str(match["EventID"]) == "1"
        assert "CommandLine" in match


class TestCLIFileExtension:
    """Tests for file extension handling."""

    def test_custom_file_extension(self, tmp_path):
        """Test --fileext option for custom file extensions."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create file with custom extension
        events_file = events_dir / "events.custom"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-f', 'custom', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()

    def test_file_pattern_filters_files(self, tmp_path):
        """Test -fp / --file-pattern restricts which files are processed."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        (events_dir / "a.json").write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        (events_dir / "b.json").write_text('{"Event": {"System": {"EventID": 2}, "EventData": {}}}')
        (events_dir / "other.txt").write_text("not json")
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        output_file = tmp_path / "out.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '-fp', 'a.json', *get_log_arg(tmp_path)]):
            zircolite_script.main()
        assert output_file.exists()
        # Only a.json should be processed (single file)
        with open(output_file) as f:
            data = json.load(f)
        assert isinstance(data, list)


class TestCLIYamlConfig:
    """Tests for --yaml-config / -Y option."""

    def test_yaml_config_loaded_and_merged(self, tmp_path):
        """Test -Y loads YAML config and run completes (CLI -e/-r used; YAML can override output etc.)."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        yaml_config = tmp_path / "run.yaml"
        output_file = tmp_path / "out.json"
        yaml_config.write_text(f"""
input:
  path: null
  format: evtx
rules:
  rulesets:
    - rules/rules_windows_generic.json
output:
  file: {output_file.as_posix()}
""")
        with patch('sys.argv', ['zircolite.py', '-Y', str(yaml_config), '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', *get_log_arg(tmp_path)]):
            zircolite_script.main()
        assert output_file.exists()


class TestCLISubprocessExecution:
    """End-to-end tests using subprocess."""

    def test_help_output(self):
        """Test --help displays usage information."""
        result = subprocess.run(
            [sys.executable, 'zircolite.py', '--help'],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(Path(__file__).parent.parent)
        )

        assert result.returncode == 0
        assert 'usage:' in result.stdout.lower() or 'Usage:' in result.stdout
        first_screen = result.stdout.splitlines()[:14]
        examples = [line.strip() for line in first_screen if 'python3 zircolite.py -e' in line]
        assert len(examples) == 3
        assert 'tests/fixtures/' in examples[0] and '-r ' in examples[1] and '--timeline' in examples[2]
        assert '--evtx' in result.stdout and '--working-db-dir' in result.stdout

    def test_version_output(self, tmp_path):
        """Test -v displays version."""
        result = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / 'zircolite.py'), '-v'],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(tmp_path)
        )

        assert result.returncode == 0
        # Version info should be in stderr (logging) or stdout
        assert 'Zircolite' in result.stdout or 'Zircolite' in result.stderr

    def test_missing_events_error_subprocess(self):
        """Test error message when events path is missing."""
        result = subprocess.run(
            [sys.executable, 'zircolite.py', '-n'],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(Path(__file__).parent.parent)
        )

        assert result.returncode == 2

    def test_pipeline_list_exits_zero(self, tmp_path):
        """Test -pl / --pipeline-list exits 0 and prints pipeline info."""
        result = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / 'zircolite.py'), '--pipeline-list'],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(tmp_path)
        )
        assert result.returncode == 0
        out = result.stdout + result.stderr
        assert 'pipeline' in out.lower() or 'sysmon' in out.lower() or 'sigma' in out.lower()

    def test_unknown_pipeline_exits_2_and_names_it(self, tmp_path):
        """A misspelt -p used to be logged and dropped, and the run went on to
        convert every rule without the conditions the pipeline adds."""
        rule = tmp_path / "rule.yml"
        rule.write_text(
            "title: Process creation\n"
            "id: 5f3c6c4e-8a4b-4c55-9a0e-6c2f0a6b7d11\n"
            "status: test\n"
            "logsource:\n"
            "    category: process_creation\n"
            "    product: windows\n"
            "detection:\n"
            "    selection:\n"
            "        Image|endswith: '\\\\bitsadmin.exe'\n"
            "    condition: selection\n"
            "level: high\n",
            encoding="utf-8",
        )

        result = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "zircolite.py"),
             "-r", str(rule), "-e", str(FIXTURES_DIR / "sample_bitsadmin.evtx"),
             "-p", "nope"],
            capture_output=True, text=True, encoding="utf-8", cwd=str(tmp_path),
        )

        assert result.returncode == 2, result.stdout + result.stderr
        assert "nope" in result.stdout + result.stderr
        assert not list(tmp_path.glob("detected_events*"))

    def test_generate_config_creates_file(self, tmp_path):
        """Test --generate-config creates a YAML config file and exits."""
        output_yaml = tmp_path / "generated_config.yaml"
        result = subprocess.run(
            [sys.executable, 'zircolite.py', '--generate-config', str(output_yaml)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(WORKSPACE_ROOT)
        )
        assert result.returncode == 0
        assert output_yaml.exists()
        content = output_yaml.read_text()
        assert 'input:' in content
        assert 'rules:' in content or 'output:' in content


class TestCLINoRecursion:
    """Tests for no-recursion option."""

    def test_no_recursion_flag(self, tmp_path):
        """Test --no-recursion only searches current directory."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        subdir = events_dir / "subdir"
        subdir.mkdir()

        # Create file in main dir
        (events_dir / "events.json").write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        # Create file in subdir (should be ignored with --no-recursion)
        (subdir / "subevents.json").write_text('{"Event": {"System": {"EventID": 2}, "EventData": {}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--no-recursion', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()


class TestCLIJsonArrayInput:
    """Tests for JSON array input mode."""

    def test_json_array_input(self, tmp_path):
        """Test --json-array-input processes JSON array format."""
        events_file = tmp_path / "events.json"
        events_file.write_text(json.dumps([
            {"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}},
            {"Event": {"System": {"EventID": 2}, "EventData": {"CommandLine": "cmd.exe"}}}
        ]))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '--json-array-input', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should detect the powershell event
        assert len(detections) >= 1


class TestCLIOutOfRangeIntegers:
    """Integers past SQLite's 64-bit range are rounded to the nearest float, and the run says so."""

    @pytest.mark.parametrize("fmt", ["--jsononly", "--json-array-input"])
    @pytest.mark.parametrize("mode", [
        ["--no-parallel"],
        ["--no-auto-mode", "--parallel-workers", "2", "--executor", "thread"],
    ])
    def test_rounded_and_reported(self, tmp_path, fmt, mode):
        inputs = tmp_path / "inputs"
        inputs.mkdir()
        rows = [{"Value": 1}, {"Value": 18446744073709551615}, {"Value": -9223372036854775809}]
        for name in ("a", "b"):
            if fmt == "--jsononly":
                text = "".join(json.dumps(row) + "\n" for row in rows)
            else:
                text = json.dumps(rows)
            (inputs / f"{name}.json").write_text(text)
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([
            {"title": "big", "rule": ["SELECT * FROM logs WHERE Value > 1e19"]},
            {"title": "negative", "rule": ["SELECT * FROM logs WHERE Value < 0"]},
        ]))
        config = tmp_path / "config.json"
        config.write_text(json.dumps({"exclusions": [], "useless": [], "mappings": {}, "alias": {}, "split": {}}))
        output = tmp_path / "out.json"
        log = tmp_path / "run.log"
        result = subprocess.run([
            sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(inputs), "-r", str(rules),
            "-c", str(config), "-o", str(output), "-l", str(log), fmt, *mode,
        ], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr
        # Compared by value, not type: SQLite 3.55 and later store the float -2**63 as an
        # integer in an INTEGER column, where older versions kept it REAL.
        rounded = {"big": float(rows[1]["Value"]), "negative": float(rows[2]["Value"])}
        counts = {}
        for rule in json.loads(output.read_text()):
            counts[rule["title"]] = counts.get(rule["title"], 0) + rule["count"]
            assert all(match["Value"] == rounded[rule["title"]] for match in rule["matches"])
        assert counts == {"big": 2, "negative": 2}
        assert "Integers outside the 64-bit range" in log.read_text()


class TestCLIUnifiedDatabase:
    """Tests for unified database mode (--unified-db)."""

    def test_unified_db_single_file(self, tmp_path):
        """Test --unified-db with a single file."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())
        assert len(detections) >= 1
        assert detections[0]["title"] == "Test Rule"

    def test_unified_db_multiple_files(self, tmp_path):
        """Test --unified-db with multiple files."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create multiple JSON files with different events
        (events_dir / "events_1.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe test1"}}
        }))
        (events_dir / "events_2.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe test2"}}
        }))
        (events_dir / "events_3.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "cmd.exe test3"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "PowerShell Detection",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should detect PowerShell events from both files (events_1 and events_2)
        assert len(detections) >= 1
        # In unified mode, all matching events are counted together
        total_matches = sum(d["count"] for d in detections)
        assert total_matches == 2  # Two PowerShell events from two different files

    def test_unified_db_streaming(self, tmp_path):
        """Test --unified-db with streaming mode."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create multiple JSON files
        (events_dir / "events_1.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe test1"}}
        }))
        (events_dir / "events_2.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe test2"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "PowerShell Detection",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Should have detections from both files in unified mode
        assert len(detections) >= 1
        total_matches = sum(d["count"] for d in detections)
        assert total_matches == 2

    def test_unified_db_cross_file_correlation(self, tmp_path):
        """Test that unified mode enables cross-file event correlation."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create files with events that should be correlated
        # File 1: Event from workstation1
        (events_dir / "events_1.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {
                "CommandLine": "powershell.exe",
                "Computer": "WORKSTATION1"
            }}
        }))
        # File 2: Event from workstation2 (same attack pattern)
        (events_dir / "events_2.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {
                "CommandLine": "powershell.exe",
                "Computer": "WORKSTATION2"
            }}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        # Rule that counts events across all systems
        ruleset_file.write_text(json.dumps([{
            "title": "Multi-System PowerShell Activity",
            "id": "test-001",
            "level": "critical",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine",
                "Event.EventData.Computer": "Computer"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "detected_events.json"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # In unified mode, both events should be in the same detection result
        assert len(detections) == 1
        assert detections[0]["count"] == 2
        # Verify we see events from both workstations
        computers = {m.get("Computer") for m in detections[0]["matches"]}
        assert "WORKSTATION1" in computers
        assert "WORKSTATION2" in computers

    def test_unified_db_save_to_disk(self, tmp_path):
        """Test --unified-db with -d saves a single unified database file."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        (events_dir / "events_1.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "test1"}}
        }))
        (events_dir / "events_2.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "test2"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"
        db_file = tmp_path / "unified.db"

        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', '-d', str(db_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        # Should create a single unified database file (not multiple per-file DBs)
        assert db_file.exists()
        # Should NOT create individual db files
        db_files = list(tmp_path.glob("unified_*.db"))
        assert len(db_files) == 0  # No per-file databases

    def test_perfile_dbfile_multiple_files_respects_directory(self, tmp_path):
        """Per-file mode with -d <dir>/db.db and multiple files writes DBs under that directory."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        (events_dir / "f1.json").write_text(
            json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "a"}}})
        )
        (events_dir / "f2.json").write_text(
            json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "b"}}})
        )
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        output_file = tmp_path / "output.json"
        db_dir = tmp_path / "out"
        db_file = db_dir / "db.db"

        with patch("sys.argv", ["zircolite.py", "-e", str(events_dir), "-r", str(ruleset_file), "-c", str(config_file), "-j", "-o", str(output_file), "--no-auto-mode", "--no-parallel", "-d", str(db_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert db_dir.is_dir()
        assert (db_dir / "db_f1.json.db").exists()
        assert (db_dir / "db_f2.json.db").exists()
        assert not list(tmp_path.glob("db_*.db"))

    def test_parallel_dbfile_fails_fast(self, tmp_path):
        """Parallel mode with multiple files and --dbfile exits with clear error (no silent failure)."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        (events_dir / "a.json").write_text(
            json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "x"}}})
        )
        (events_dir / "b.json").write_text(
            json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "y"}}})
        )
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))
        output_file = tmp_path / "output.json"
        db_file = tmp_path / "out.db"

        def fake_recommend(_file_list, *_, **__):
            return ("per-file", "Multiple files", {"parallel_recommended": True, "parallel_workers": 2,
                                                   "executor": "thread", "executor_reason": "test"})

        with patch.object(zircolite_script, "analyze_files_and_recommend_mode", side_effect=fake_recommend):
            with pytest.raises(SystemExit) as exc_info:
                with patch("sys.argv", ["zircolite.py", "-e", str(events_dir), "-r", str(ruleset_file), "-c", str(config_file), "-j", "-o", str(output_file), "--no-auto-mode", "-d", str(db_file), *get_log_arg(tmp_path)]):
                    zircolite_script.main()
        assert exc_info.value.code == 2
        assert not db_file.exists()

    def test_the_run_uses_the_executor_the_workload_panel_was_sized_for(self, tmp_path):
        events_dir = tmp_path / "events"
        events_dir.mkdir()
        for name in ("a", "b"):
            (events_dir / f"{name}.json").write_text(
                json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": name}}})
            )
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        requests = []
        analyze = zircolite_script.analyze_files_and_recommend_mode

        def fake_recommend(file_list, executor, *, auto_mode, max_workers):
            requests.append((executor, auto_mode, max_workers))
            _, reason, stats = analyze(file_list, executor, auto_mode=auto_mode, max_workers=max_workers)
            return ("per-file", reason, {
                **stats, "parallel_recommended": True, "parallel_workers": 2,
                "executor": "thread", "executor_reason": "resolved by the analysis",
            })

        with patch.object(zircolite_script, "analyze_files_and_recommend_mode", side_effect=fake_recommend), \
             patch("sys.argv", ["zircolite.py", "-e", str(events_dir), "-r", str(ruleset_file), "-j",
                                "-o", str(tmp_path / "output.json"), "-w", "2", *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert requests == [("auto", True, 2)]
        assert "Executor: thread (resolved by the analysis)" in (tmp_path / "test.log").read_text()

    def test_unified_db_vs_per_file_mode(self, tmp_path):
        """Test that unified mode produces different results than per-file mode."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create files with events
        (events_dir / "events_1.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}
        }))
        (events_dir / "events_2.json").write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "powershell.exe"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine"
            },
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        # First, run in unified mode (explicit)
        output_unified = tmp_path / "detected_unified.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_unified), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        # Then, run in per-file mode (disable auto-mode)
        output_perfile = tmp_path / "detected_perfile.json"
        with patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_dir),
            '-r', str(ruleset_file),
            '-c', str(config_file),
            '-j',
            '-o', str(output_perfile),
            '--no-auto-mode',  # Force per-file mode
            *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

        with open(output_unified) as f:
            unified_detections = json.loads(f.read())
        with open(output_perfile) as f:
            perfile_detections = json.loads(f.read())

        # Unified mode: 1 detection with count=2 (both events in one result)
        # Per-file mode: 2 detections with count=1 each (one result per file)
        assert len(unified_detections) == 1
        assert unified_detections[0]["count"] == 2

        assert len(perfile_detections) == 2
        assert all(d["count"] == 1 for d in perfile_detections)

    def test_unified_db_alias_all_in_one(self, tmp_path):
        """Test --all-in-one alias works same as --unified-db."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "test"}}}')

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        # Use the --all-in-one alias
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--all-in-one', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()


class TestCLIAutoMode:
    """Tests for auto-mode (default) and processing mode heuristics."""

    def test_default_auto_mode_many_small_files_selects_unified(self, tmp_path):
        """Test default auto-mode selects unified mode for many small files."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create 15 small files (should trigger unified mode)
        for i in range(15):
            events_file = events_dir / f"events_{i}.json"
            events_file.write_text(json.dumps({
                "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": f"test{i}"}}
            }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        # Auto-mode is now default - no flag needed
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # In unified mode, we should have 1 detection with count=15
        # (all events matched by "SELECT * FROM logs")
        assert len(detections) == 1
        assert detections[0]["count"] == 15

    def test_default_auto_mode_single_file_uses_per_file(self, tmp_path):
        """Test default auto-mode uses per-file mode for single file."""
        events_file = tmp_path / "events.json"
        events_file.write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "test"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        # Auto-mode is default, single file should use per-file mode
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()

    def test_no_auto_mode_disables_auto_selection(self, tmp_path):
        """Test --no-auto-mode disables automatic mode selection."""
        events_dir = tmp_path / "events"
        events_dir.mkdir()

        # Create 15 files (would normally trigger unified mode)
        for i in range(15):
            events_file = events_dir / f"events_{i}.json"
            events_file.write_text(json.dumps({
                "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": f"powershell.exe test{i}"}}
            }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"]
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        # With --no-auto-mode, should use per-file mode (default) even for many files
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--no-auto-mode', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()
        with open(output_file) as f:
            detections = json.loads(f.read())

        # Per-file mode: 15 separate detections (one per file)
        assert len(detections) == 15

    def test_unified_db_overrides_auto_mode(self, tmp_path):
        """Test --unified-db forces unified mode regardless of auto-mode recommendation."""
        events_file = tmp_path / "events.json"
        events_file.write_text(json.dumps({
            "Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": "test"}}
        }))

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [],
            "useless": [],
            "mappings": {"Event.System.EventID": "EventID", "Event.EventData.CommandLine": "CommandLine"},
            "alias": {},
            "split": {},
            "transforms_enabled": False,
            "transforms": {}
        }))

        output_file = tmp_path / "output.json"

        # Even for single file (which would auto-select per-file), --unified-db forces unified
        with patch('sys.argv', ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), '--unified-db', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert output_file.exists()


class TestSingleLargeEvtx:
    """One EVTX file holding two slices or more is read by worker processes."""

    FIXTURE = Path(__file__).parent / "fixtures" / "sample_bitsadmin.evtx"

    def _run(self, tmp_path, monkeypatch, *flags, worth_processes=False):
        from zircolite import parallel, processing
        from zircolite.evtx_slices import CHUNK_SIZE, HEADER_SIZE, slice_header

        if worth_processes:
            # The fixture is far under the 32 MiB that auto asks of a process pool.
            monkeypatch.setattr(parallel, "PROCESS_MIN_TOTAL_MIB", 0)
            memory = type("Memory", (), {"available": 16 * 1024**3, "total": 32 * 1024**3})()
            monkeypatch.setattr("zircolite.utils.psutil.virtual_memory", lambda: memory)
            monkeypatch.setattr("zircolite.utils.os.cpu_count", lambda: 4)

        data = self.FIXTURE.read_bytes()
        big = tmp_path / "big.evtx"
        big.write_bytes(slice_header(data[:HEADER_SIZE], 7) + data[HEADER_SIZE:HEADER_SIZE + CHUNK_SIZE] * 7)
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(json.dumps([{"title": "Every event", "id": "all", "level": "low", "tags": [],
                                        "rule": ["SELECT * FROM logs WHERE 1 = 1"]}]))
        output = tmp_path / "output.json"
        monkeypatch.setattr(processing, "SLICE_RECORDS", 2)
        with patch('sys.argv', ['zircolite.py', '-e', str(big), '-r', str(ruleset), '-o', str(output),
                                '--no-event-filter', *flags, *get_log_arg(tmp_path)]):
            zircolite_script.main()
        results = json.loads(output.read_text())
        return results, (tmp_path / "test.log").read_text(encoding="utf-8")

    def test_its_slices_go_to_process_workers(self, tmp_path, monkeypatch):
        results, log = self._run(tmp_path, monkeypatch, "--executor", "process", "-w", "2")
        assert "1 EVTX file(s) cut into 4 slices" in log
        assert [(result["title"], result["count"]) for result in results] == [("Every event", 7)]
        row_ids = [match["row_id"] for match in results[0]["matches"]]
        assert row_ids == sorted(set(row_ids)) and len(row_ids) == 7

    def test_auto_chooses_processes_for_them_by_itself(self, tmp_path, monkeypatch):
        results, log = self._run(tmp_path, monkeypatch, worth_processes=True)
        assert "1 EVTX file(s) cut into 4 slices" in log
        assert "Executor: process" in log
        assert [(result["title"], result["count"]) for result in results] == [("Every event", 7)]

    @pytest.mark.parametrize("flags", [
        ("--executor", "process", "--no-parallel"),
        ("--executor", "thread", "-w", "2"),
        ("--executor", "process", "-w", "2", "--strict"),
        ("--executor", "process", "-w", "2", "--profile-rules"),
        ("--executor", "process", "-w", "2", "--unified-db"),
        ("--executor", "process", "-w", "2", "--limit", "100"),
        ("--executor", "process", "-w", "2", "--dbfile", "saved.db"),
        # Left to itself, auto finds too little here to start processes for.
        (),
    ])
    def test_it_is_read_whole_where_slices_would_show_or_gain_nothing(self, tmp_path, monkeypatch, flags):
        flags = tuple(str(tmp_path / flag) if flag == "saved.db" else flag for flag in flags)
        results, log = self._run(tmp_path, monkeypatch, *flags)
        assert "cut into" not in log
        assert [(result["title"], result["count"]) for result in results] == [("Every event", 7)]
        assert [match["row_id"] for match in results[0]["matches"]] == list(range(1, 8))

    @pytest.mark.parametrize("flags", [("--no-auto-mode",), ("-w", "1")])
    def test_auto_reads_it_whole_without_a_process_pool(self, tmp_path, monkeypatch, flags):
        results, log = self._run(tmp_path, monkeypatch, *flags, worth_processes=True)
        assert "cut into" not in log and "read as" not in log
        assert [match["row_id"] for match in results[0]["matches"]] == list(range(1, 8))


class TestSliceSize:
    """--slice-size: how much of an EVTX file one slice spans."""

    FIXTURE = TestSingleLargeEvtx.FIXTURE
    CHUNKS = 40

    @pytest.mark.parametrize("given, expected", [
        (["--slice-size", "64"], 64), (["--slice-size", "auto"], "auto"), ([], None),
    ])
    def test_it_takes_auto_or_whole_mebibytes(self, given, expected):
        with patch('sys.argv', ['zircolite.py', '-e', 'test.evtx', *given]):
            assert zircolite_script.parse_arguments().slice_size == expected

    @pytest.mark.parametrize("value", ["0", "-4", "1.5", "big"])
    def test_anything_else_is_a_usage_error(self, value, capsys):
        with patch('sys.argv', ['zircolite.py', '-e', 'test.evtx', f'--slice-size={value}']), \
                pytest.raises(SystemExit) as raised:
            zircolite_script.parse_arguments()
        assert raised.value.code == 2
        assert "auto or a whole number of MiB, 1 or more" in capsys.readouterr().err

    def _run(self, tmp_path, *flags, second_file=False):
        from zircolite.evtx_slices import CHUNK_SIZE, HEADER_SIZE, slice_header

        data = self.FIXTURE.read_bytes()
        logs = tmp_path / "logs"
        logs.mkdir()
        bulky = logs / "bulky.evtx"
        bulky.write_bytes(slice_header(data[:HEADER_SIZE], self.CHUNKS)
                          + data[HEADER_SIZE:HEADER_SIZE + CHUNK_SIZE] * self.CHUNKS)
        if second_file:
            (logs / "small.evtx").write_bytes(data)
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(json.dumps([{"title": "Every event", "id": "all", "level": "low", "tags": [],
                                        "rule": ["SELECT * FROM logs WHERE 1 = 1"]}]))
        output, report = tmp_path / "output.json", tmp_path / "performance.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(logs if second_file else bulky), '-r', str(ruleset),
                                '-o', str(output),
                                '--no-event-filter', '--executor', 'process', '-w', '2',
                                '--performance-json', str(report), *flags, *get_log_arg(tmp_path)]):
            zircolite_script.main()
        return (json.loads(output.read_text()), (tmp_path / "test.log").read_text(encoding="utf-8"),
                json.loads(report.read_text()))

    def test_a_small_size_cuts_a_file_the_default_reads_whole(self, tmp_path):
        results, log, report = self._run(tmp_path, "--slice-size", "1")
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log
        assert [(result["title"], result["count"]) for result in results] == [("Every event", self.CHUNKS)]
        assert report["settings"]["slice_size_mib"] == 1
        assert len(report["files"]) == 3

    def test_the_configuration_file_sets_it_too(self, tmp_path):
        config = tmp_path / "run.yaml"
        config.write_text("parallel:\n  slice_size: 1\n")
        _, log, report = self._run(tmp_path, "--yaml-config", str(config))
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log
        assert report["settings"]["slice_size_mib"] == 1

    @pytest.mark.parametrize("cores, counted", [(6, 6), (None, 1)], ids=["known", "unknown"])
    def test_left_alone_the_run_sizes_slices_for_its_input_and_machine(self, tmp_path, monkeypatch, cores,
                                                                      counted):
        asked = []

        def sized(total, cpus, memory_mb):
            asked.append((total, cpus, memory_mb))
            return 16

        monkeypatch.setattr(zircolite_script, "slice_chunks_for", sized)
        monkeypatch.setattr("zircolite.cli.os.cpu_count", lambda: cores)
        monkeypatch.setattr(zircolite_script, "visible_memory", lambda: (24 * 1024**3, 3 * 1024**3))
        _, log, report = self._run(tmp_path)
        assert asked == [((tmp_path / "logs" / "bulky.evtx").stat().st_size, counted, 24 * 1024)]
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log
        assert report["settings"]["slice_size_mib"] == 1

    def test_memory_that_cannot_be_read_is_left_out(self, tmp_path, monkeypatch):
        asked = []

        def unreadable():
            raise RuntimeError("no memory counters here")

        monkeypatch.setattr(zircolite_script, "slice_chunks_for", lambda *given: asked.append(given) or 16)
        monkeypatch.setattr(zircolite_script, "visible_memory", unreadable)
        self._run(tmp_path)
        assert [memory_mb for _, _, memory_mb in asked] == [None]

    @staticmethod
    def _floor_a_test_file_can_hold(monkeypatch):
        """Eight cores and a floor of 1 MiB: left to itself, a run cuts the 40-chunk file in three."""
        monkeypatch.setattr("zircolite.evtx_slices.AUTO_MIN_CHUNKS", 16)
        monkeypatch.setattr("zircolite.parallel.AUTO_MIN_CHUNKS", 16)
        monkeypatch.setattr("zircolite.cli.os.cpu_count", lambda: 8)

    def test_a_file_too_small_for_its_cores_is_cut_at_the_floor(self, tmp_path, monkeypatch):
        self._floor_a_test_file_can_hold(monkeypatch)
        results, log, report = self._run(tmp_path)
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log
        assert [(result["title"], result["count"]) for result in results] == [("Every event", self.CHUNKS)]
        assert report["settings"]["slice_size_mib"] == 1

    @pytest.mark.parametrize("flags", [("--slice-size", "128"), ("--no-auto-mode",)])
    def test_a_set_size_or_no_auto_mode_keeps_the_run_from_choosing(self, tmp_path, monkeypatch, flags):
        self._floor_a_test_file_can_hold(monkeypatch)
        _, log, report = self._run(tmp_path, *flags)
        assert "cut into" not in log
        assert len(report["files"]) == 1

    @pytest.mark.parametrize("executor", ["thread", "auto"], ids=["asked for", "resolved to"])
    def test_a_thread_pool_keeps_the_standard_slice(self, tmp_path, monkeypatch, executor):
        """Slices are sized for processes: threads take them one after another, so more of them only cost.

        Left on auto, two files this small are not worth processes either.
        """
        self._floor_a_test_file_can_hold(monkeypatch)
        _, log, report = self._run(tmp_path, "--executor", executor, second_file=True)
        assert "Executor: thread" in log
        assert "cut into" not in log
        assert len(report["files"]) == 2

    def test_processes_cut_the_same_two_files(self, tmp_path, monkeypatch):
        self._floor_a_test_file_can_hold(monkeypatch)
        _, log, report = self._run(tmp_path, second_file=True)
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log
        assert len(report["files"]) == 4

    def test_several_files_are_judged_by_what_the_workers_are_handed(self, tmp_path, monkeypatch):
        """A file that is cut into slices is no reason to call the run too big for workers."""
        from zircolite import processing

        self._floor_a_test_file_can_hold(monkeypatch)
        analyze, plan = zircolite_script.analyze_files_and_recommend_mode, processing.plan_files
        handed, scans = [], []

        def judged(file_list, executor, **options):
            handed.append([str(item) for item in options.get("work_items") or ()])
            return analyze(file_list, executor, **options)

        def scanned(paths, **options):
            scans.append(len(paths))
            return plan(paths, **options)

        monkeypatch.setattr(zircolite_script, "analyze_files_and_recommend_mode", judged)
        monkeypatch.setattr(processing, "plan_files", scanned)
        _, log, _ = self._run(tmp_path, second_file=True)
        assert [len(items) for items in handed] == [4], "three slices and the small file"
        assert scans == [2], "the chunk headers are read once"
        assert "1 EVTX file(s) cut into 3 slices of up to 1 MiB" in log

    @pytest.mark.parametrize("flags", [("--no-parallel",), ("--unified-db",), ()], ids=["one at a time", "unified", "too small"])
    def test_a_run_that_cuts_nothing_reports_no_slice_size(self, tmp_path, flags):
        _, log, report = self._run(tmp_path, *flags, second_file=True)
        assert "cut into" not in log
        assert report["settings"]["slice_size_mib"] is None

    def test_input_that_is_not_evtx_is_not_sized(self, tmp_path, monkeypatch):
        def never(*_):
            raise AssertionError("slices were sized for input that has none")

        monkeypatch.setattr(zircolite_script, "slice_chunks_for", never)
        events = tmp_path / "events.json"
        events.write_text('{"EventID": 1, "Channel": "x"}\n')
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(json.dumps([{"title": "Every event", "id": "all", "level": "low", "tags": [],
                                        "rule": ["SELECT * FROM logs WHERE 1 = 1"]}]))
        output = tmp_path / "output.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events), '-j', '-r', str(ruleset), '-o', str(output),
                                '--no-event-filter', *get_log_arg(tmp_path)]):
            zircolite_script.main()
        assert json.loads(output.read_text())[0]["count"] == 1

    def test_left_alone_a_file_this_small_is_read_whole(self, tmp_path):
        results, log, report = self._run(tmp_path)
        assert "cut into" not in log
        assert [match["row_id"] for match in results[0]["matches"]] == list(range(1, self.CHUNKS + 1))
        assert len(report["files"]) == 1
        assert report["settings"]["slice_size_mib"] is None


class TestAnalyzeFilesAndRecommendMode:
    """Tests for the analyze_files_and_recommend_mode function."""

    def test_single_file_recommends_per_file(self, tmp_path):
        """Test single file recommends per-file mode."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"test": "data"}')

        mode, reason, stats = zircolite_script.analyze_files_and_recommend_mode([events_file])

        assert mode == 'per-file'
        assert 'Single file' in reason
        assert stats['file_count'] == 1

    def test_many_small_files_recommends_unified(self, tmp_path):
        """Test many small files recommends unified mode."""
        files = []
        for i in range(15):
            f = tmp_path / f"small_{i}.json"
            f.write_text('{"small": "data"}')  # ~20 bytes each
            files.append(f)

        mode, reason, stats = zircolite_script.analyze_files_and_recommend_mode(files)

        assert mode == 'unified'
        assert stats['file_count'] == 15

    def test_few_files_recommends_per_file(self, tmp_path):
        """Test few files (2-3) defaults to per-file without explicit conditions."""
        files = []
        for i in range(3):
            f = tmp_path / f"file_{i}.json"
            f.write_text('{"data": "value"}')
            files.append(f)

        mode, reason, stats = zircolite_script.analyze_files_and_recommend_mode(files)

        assert stats['file_count'] == 3

    def test_stats_contain_expected_fields(self, tmp_path):
        """Test stats dictionary contains all expected fields."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"test": "data" }')

        _, _, stats = zircolite_script.analyze_files_and_recommend_mode([events_file])

        expected_fields = [
            'file_count', 'total_size', 'total_size_fmt',
            'avg_size', 'avg_size_fmt', 'max_size', 'max_size_fmt',
            'min_size', 'min_size_fmt', 'available_ram', 'available_ram_fmt',
            'has_psutil'
        ]
        for field in expected_fields:
            assert field in stats, f"Missing field: {field}"


def _minimal_detection_args():
    """Build minimal args namespace with no format flags set (default evtx)."""
    return argparse.Namespace(
        json_input=False,
        json_array_input=False,
        xml_input=False,
        sysmon_linux_input=False,
        auditd_input=False,
        csv_input=False,
        evtxtract_input=False,
        db_input=False,
        timefield="SystemTime",
    )


class TestApplyDetectionResultUnknown:
    """Tests for _apply_detection_result when detection returns unknown."""

    def test_unknown_detection_with_known_input_type_uses_it(self):
        """When log_source is unknown but input_type is a known format (e.g. json), use it."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="unknown",
            confidence="low",
            details="Could not determine log type: No files to analyze",
        )

        input_type = zircolite_script._apply_detection_result(args, detection, logger)

        assert input_type == "json"
        assert getattr(args, "json_input", None) is True

    def test_unknown_detection_with_unknown_input_type_returns_evtx(self):
        """When log_source is unknown and input_type is not a known format, default to evtx."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="evtx",
            log_source="unknown",
            confidence="low",
            details="Could not determine log type",
        )

        input_type = zircolite_script._apply_detection_result(args, detection, logger)

        assert input_type == "evtx"
        assert getattr(args, "json_input", None) is not True

    def test_auto_detect_with_all_unknown_files_uses_unknown_result_input_type(self, tmp_path):
        """When all sampled files yield unknown detection, we still use the unknown result's input_type (json)."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        # Paths that do not exist: detect() returns unknown for each (_unknown_result gives input_type=json)
        file_list = [
            tmp_path / "nope1.json",
            tmp_path / "nope2.json",
            tmp_path / "nope3.json",
        ]

        input_type = zircolite_script.auto_detect_log_type(file_list, args, logger)

        assert input_type == "json"
        assert getattr(args, "json_input", None) is True


class TestApplyDetectionResultTimefieldSanitization:
    """Tests for timefield sanitization in _apply_detection_result.

    The streaming processor strips non-alphanumeric characters from field
    names when storing events in SQLite (e.g. '@timestamp' -> 'timestamp').
    _apply_detection_result must apply the same sanitization so that the
    timefield used for template rendering matches the actual column name.
    """

    def test_at_timestamp_sanitized(self):
        """@timestamp from ECS/Elastic detection must be sanitized to 'timestamp'."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="ecs_elastic",
            confidence="high",
            timestamp_field="@timestamp",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "timestamp"

    def test_at_time_sanitized(self):
        """'@time' field should be sanitized to 'time'."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="generic_json",
            confidence="medium",
            timestamp_field="@time",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "time"

    def test_plain_field_unchanged(self):
        """Plain alphanumeric fields like 'UtcTime' remain unchanged."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="sysmon_windows",
            confidence="high",
            timestamp_field="UtcTime",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "UtcTime"

    def test_systemtime_unchanged(self):
        """SystemTime stays SystemTime (no-op when detection matches default)."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="evtx",
            log_source="windows_evtx",
            confidence="high",
            timestamp_field="SystemTime",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "SystemTime"

    def test_underscore_field_sanitized(self):
        """'_time' (Splunk format) should be sanitized to 'time'."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="generic_json",
            confidence="medium",
            timestamp_field="_time",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "time"

    def test_user_override_not_clobbered(self):
        """When user explicitly sets --timefield, detection should not override it."""
        args = _minimal_detection_args()
        args.timefield = "MyCustomField"
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="ecs_elastic",
            confidence="high",
            timestamp_field="@timestamp",
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "MyCustomField"

    def test_none_timestamp_field_leaves_default(self):
        """When detection has no timestamp_field, the default is preserved."""
        args = _minimal_detection_args()
        logger = zircolite_script.init_logger(debug_mode=False)
        detection = DetectionResult(
            input_type="json",
            log_source="generic_json",
            confidence="low",
            timestamp_field=None,
        )

        zircolite_script._apply_detection_result(args, detection, logger)

        assert args.timefield == "SystemTime"




class TestFormatFlagExtension:
    """Tests for _format_flag_extension / get_file_extension (re-discovery fix)."""

    def _args(self, **kw):
        defaults = dict(
            fileext=None, json_input=False, json_array_input=False,
            sysmon_linux_input=False, auditd_input=False, xml_input=False,
            csv_input=False,
        )
        defaults.update(kw)
        return argparse.Namespace(**defaults)

    def test_flag_extension_ignores_fileext(self):
        """_format_flag_extension reflects format flags only, not args.fileext."""
        args = self._args(fileext="evtx", json_input=True)
        assert zircolite_script._format_flag_extension(args) == "json"
        # get_file_extension still honors the explicit/auto-derived fileext
        assert zircolite_script.get_file_extension(args) == "evtx"

    def test_flag_extension_defaults(self):
        assert zircolite_script._format_flag_extension(self._args()) == "evtx"
        assert zircolite_script._format_flag_extension(self._args(xml_input=True)) == "xml"
        assert zircolite_script._format_flag_extension(self._args(auditd_input=True)) == "log"
        assert zircolite_script._format_flag_extension(self._args(csv_input=True)) == "csv"


class TestTestRulesCLI:
    """Tests for --test-rules CLI flow."""

    def _write_ruleset(self, tmp_path, rules):
        ruleset_file = tmp_path / "rules.json"
        ruleset_file.write_text(json.dumps(rules))
        return str(ruleset_file)

    def test_test_rules_with_rulefilter_does_not_crash(self, tmp_path):
        """--test-rules combined with -R must not raise TypeError (flatten ordering)."""
        ruleset = self._write_ruleset(tmp_path, [
            {"title": "Noisy Rule", "id": "1", "rule": ["SELECT 1"]},
            {"title": "Kept Rule", "id": "2", "rule": ["SELECT 2"]},
        ])
        test_file = tmp_path / "tests.json"
        test_file.write_text(json.dumps([]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', ruleset,
            '--test-rules', str(test_file),
            '-R', 'Noisy', '-n',
        ]):
            zircolite_script.main()
        # No test cases for the rule left -> nothing failed
        assert exc_info.value.code == 0

    def test_test_rules_with_every_rule_filtered_out_fails(self, tmp_path):
        ruleset = self._write_ruleset(tmp_path, [
            {"title": "Noisy Rule", "id": "1", "rule": ["SELECT 1"]},
        ])
        test_file = tmp_path / "tests.json"
        test_file.write_text(json.dumps([]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', ruleset,
            '--test-rules', str(test_file),
            '-R', 'Noisy', '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_test_rules_exit_zero_on_pass(self, tmp_path):
        ruleset = self._write_ruleset(tmp_path, [
            {"title": "R", "id": "1",
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%cmd%' ESCAPE '\\'"]},
        ])
        test_file = tmp_path / "tests.json"
        test_file.write_text(json.dumps([
            {"title": "R",
             "true_positive": [{"CommandLine": "cmd.exe /c whoami"}],
             "true_negative": [{"CommandLine": "powershell.exe"}]},
        ]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', ruleset,
            '--test-rules', str(test_file), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 0

    def test_test_rules_exit_nonzero_on_failure(self, tmp_path):
        """Failing rule tests must produce a non-zero exit code (CI usage)."""
        ruleset = self._write_ruleset(tmp_path, [
            {"title": "R", "id": "1",
             "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%cmd%' ESCAPE '\\'"]},
        ])
        test_file = tmp_path / "tests.json"
        test_file.write_text(json.dumps([
            {"title": "R",
             "true_positive": [{"CommandLine": "definitely not matching"}],
             "true_negative": []},
        ]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', ruleset,
            '--test-rules', str(test_file), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1


class TestCLIValidation:
    """Regression tests for CLI argument validation fixes."""

    def test_template_output_without_template_errors(self, tmp_path):
        """-T without -t must exit with an error, not be silently ignored."""
        ruleset_file = tmp_path / "rules.json"
        ruleset_file.write_text(json.dumps([
            {"title": "R", "id": "1", "rule": ["SELECT 1"]}
        ]))
        events = tmp_path / "events.json"
        events.write_text(json.dumps({"EventID": 1}) + "\n")

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', str(ruleset_file),
            '-T', str(tmp_path / "out.json"), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_limit_zero_rejected(self, tmp_path):
        """--limit 0 would discard every detection: reject it."""
        ruleset_file = tmp_path / "rules.json"
        ruleset_file.write_text(json.dumps([
            {"title": "R", "id": "1", "rule": ["SELECT 1"]}
        ]))
        events = tmp_path / "events.json"
        events.write_text(json.dumps({"EventID": 1}) + "\n")

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', str(ruleset_file),
            '--limit', '0', '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_multiple_templates_per_flag_rejected(self, tmp_path):
        """-t a.tmpl b.tmpl must error (second template would be ignored)."""
        ruleset_file = tmp_path / "rules.json"
        ruleset_file.write_text(json.dumps([
            {"title": "R", "id": "1", "rule": ["SELECT 1"]}
        ]))
        events = tmp_path / "events.json"
        events.write_text(json.dumps({"EventID": 1}) + "\n")
        tmpl = tmp_path / "a.tmpl"
        tmpl.write_text("{{ data }}")
        tmpl2 = tmp_path / "b.tmpl"
        tmpl2.write_text("{{ data }}")

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', str(ruleset_file),
            '-t', str(tmpl), str(tmpl2),
            '-T', str(tmp_path / "out.json"), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_transform_list_missing_config_exits_nonzero(self, tmp_path):
        """--transform-list with a missing config must exit non-zero."""
        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '--transform-list',
            '-c', str(tmp_path / "nope.yaml"), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_transform_list_ok_exits_zero(self):
        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '--transform-list', '-n']):
                zircolite_script.main()
        assert exc_info.value.code == 0


class TestDbfileCollision:
    """Same-named input files in different dirs must not crash --dbfile."""

    def test_perfile_dbfile_same_basename_both_saved(self, tmp_path):
        dir1 = tmp_path / "dir1"
        dir2 = tmp_path / "dir2"
        dir1.mkdir()
        dir2.mkdir()
        for d, cmd in ((dir1, "a"), (dir2, "b")):
            (d / "same.json").write_text(
                json.dumps({"Event": {"System": {"EventID": 1}, "EventData": {"CommandLine": cmd}}})
            )
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.EventData.CommandLine": "CommandLine",
            },
            "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
        }))
        db_file = tmp_path / "out" / "db.db"

        with patch("sys.argv", ["zircolite.py", "-e", str(tmp_path), "-r", str(ruleset_file), "-c", str(config_file), "-j", "-o", str(tmp_path / "output.json"), "--no-auto-mode", "--no-parallel", "-d", str(db_file), "--file-pattern", "dir*/same.json", *get_log_arg(tmp_path)]):
            zircolite_script.main()

        db_dir = tmp_path / "out"
        saved = sorted(p.name for p in db_dir.glob("*.db"))
        assert len(saved) == 2  # no FileExistsError crash, no overwrite


class TestCLIRegressionFixes:
    """Regressions for CLI/code alignment defects."""

    @staticmethod
    def _fixture(tmp_path, *, events_name="events.json"):
        """Write a matching ruleset/config/event triplet and return the paths."""
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([{
            "title": "Test Rule", "id": "test-001", "level": "high", "tags": [],
            "rule": ["SELECT * FROM logs WHERE EventID = 4688"],
        }]))
        config = tmp_path / "config.json"
        config.write_text(json.dumps({
            "exclusions": [], "useless": [],
            "mappings": {
                "Event.System.EventID": "EventID",
                "Event.System.Channel": "Channel",
                "Event.EventData.CommandLine": "CommandLine",
            },
            "alias": {}, "split": {}, "transforms_enabled": False, "transforms": {},
        }))
        events = tmp_path / events_name
        events.write_text(json.dumps({
            "Event": {
                "System": {"EventID": 4688, "Channel": "Security"},
                "EventData": {"CommandLine": "powershell.exe"},
            }
        }) + "\n")
        return ruleset, config, events

    def test_limit_below_minus_one_rejected(self, tmp_path):
        """--limit -5 silently discarded every detection: reject it like 0."""
        ruleset, config, events = self._fixture(tmp_path)
        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', str(ruleset), '-c', str(config), '--limit', '-5', '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_limit_minus_one_still_allowed(self, tmp_path):
        """-1 is the documented 'no limit' value and must keep working."""
        ruleset, config, events = self._fixture(tmp_path)
        out = tmp_path / "out.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events), '-j', '-r', str(ruleset), '-c', str(config), '-o', str(out), '--limit', '-1', *get_log_arg(tmp_path)]):
            zircolite_script.main()
        assert len(json.loads(out.read_text())) == 1

    def test_directory_of_json_autodetects_without_fileext(self, tmp_path):
        """A directory of non-EVTX logs must not abort with 'No file found'."""
        ruleset, config, _ = self._fixture(tmp_path)
        events_dir = tmp_path / "logs"
        events_dir.mkdir()
        for name in ("a.json", "b.json"):
            (events_dir / name).write_text(json.dumps({
                "Event": {
                    "System": {"EventID": 4688, "Channel": "Security"},
                    "EventData": {"CommandLine": "powershell.exe"},
                }
            }) + "\n")

        out = tmp_path / "out.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-r', str(ruleset), '-c', str(config), '-o', str(out), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert out.exists()
        assert len(json.loads(out.read_text())) >= 1

    def test_explicit_fileext_still_wins_over_detection(self, tmp_path):
        """--fileext must not be overridden by the auto-detected extension."""
        ruleset, config, _ = self._fixture(tmp_path)
        events_dir = tmp_path / "logs"
        events_dir.mkdir()
        (events_dir / "a.ndjson").write_text(json.dumps({
            "Event": {
                "System": {"EventID": 4688, "Channel": "Security"},
                "EventData": {"CommandLine": "powershell.exe"},
            }
        }) + "\n")
        (events_dir / "ignored.json").write_text("{}\n")

        out = tmp_path / "out.json"
        with patch('sys.argv', ['zircolite.py', '-e', str(events_dir), '-f', 'ndjson', '-r', str(ruleset), '-c', str(config), '-o', str(out), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        detections = json.loads(out.read_text())
        assert len(detections) == 1
        assert detections[0]["count"] == 1

    def test_bundled_templates_resolve_from_any_cwd(self, tmp_path, monkeypatch):
        """--timesketch/--navigator-output must not depend on the working directory."""
        ruleset, config, events = self._fixture(tmp_path)
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()
        monkeypatch.chdir(workdir)

        with patch('sys.argv', ['zircolite.py', '-e', str(events), '-j', '-r', str(ruleset), '-c', str(config), '-o', str(tmp_path / "out.json"), '--timesketch', '--navigator-output', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert list(workdir.glob("timesketch-*.jsonl"))
        assert list(workdir.glob("navigator-*.json"))

    def test_a_local_timesketch_template_overrides_the_bundled_one(self, tmp_path, monkeypatch):
        """--config and --ruleset defaults let the CWD win; these templates must too."""
        ruleset, config, events = self._fixture(tmp_path)
        workdir = tmp_path / "elsewhere"
        (workdir / "templates").mkdir(parents=True)
        (workdir / "templates" / "exportForTimesketch.tmpl").write_text(
            "LOCAL-OVERRIDE", encoding="utf-8"
        )
        monkeypatch.chdir(workdir)

        with patch('sys.argv', ['zircolite.py', '-e', str(events), '-j', '-r', str(ruleset), '-c', str(config), '-o', str(tmp_path / "out.json"), '--timesketch', *get_log_arg(tmp_path)]):
            zircolite_script.main()

        produced = list(workdir.glob("timesketch-*.jsonl"))
        assert produced, "the --timesketch shortcut produced no output"
        assert "LOCAL-OVERRIDE" in produced[0].read_text(encoding="utf-8")

    def test_default_config_and_ruleset_resolve_from_any_cwd(self, tmp_path, monkeypatch):
        """The bundled default config/ruleset must be found outside the repo."""
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()
        monkeypatch.chdir(workdir)

        resolved_config = assets.resolve_default_path(
            "config/config.yaml", "config", "config.yaml"
        )
        assert Path(resolved_config).is_file()
        resolved_rules = assets.resolve_default_path(
            "rules/rules_windows_merged.json", "rules", "rules_windows_merged.json"
        )
        assert Path(resolved_rules).is_file()

    def test_merged_windows_ruleset_is_the_default(self, tmp_path, monkeypatch):
        """Without -r a run loads the merged ruleset, which covers Sysmon and the generic channels."""
        _, config, events = self._fixture(tmp_path)
        monkeypatch.chdir(tmp_path)
        loaded = []

        def stop_after_resolution(ruleset_config, **_):
            loaded.extend(ruleset_config.ruleset)
            raise SystemExit(0)

        with pytest.raises(SystemExit), patch(
            "zircolite.rules.RulesetHandler", side_effect=stop_after_resolution
        ), patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j', '-c', str(config),
            '-o', str(tmp_path / "out.json"), *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

        assert [Path(path).name for path in loaded] == ["rules_windows_merged.json"]
        assert Path(loaded[0]).is_file()

    def test_local_file_still_wins_over_bundled_default(self, tmp_path, monkeypatch):
        """A config/config.yaml in the CWD keeps priority over the bundled one."""
        workdir = tmp_path / "elsewhere"
        (workdir / "config").mkdir(parents=True)
        local = workdir / "config" / "config.yaml"
        local.write_text("mappings: {}\n")
        monkeypatch.chdir(workdir)

        resolved = assets.resolve_default_path(
            "config/config.yaml", "config", "config.yaml"
        )
        assert resolved == "config/config.yaml"

    SHADOW_WARNING = "from the working directory instead of the shipped"

    def _run_transform_list(self, tmp_path, workdir, monkeypatch, *extra):
        """Resolve --config from *workdir*; return the log text."""
        monkeypatch.chdir(workdir)
        log = tmp_path / "run.log"
        with patch('sys.argv', ['zircolite.py', '--transform-list', '-l', str(log), *extra]), \
                pytest.raises(SystemExit):
            zircolite_script.main()
        return log.read_text(encoding="utf-8") if log.exists() else ""

    @staticmethod
    def _local_config(workdir):
        (workdir / "config").mkdir(parents=True)
        local = workdir / "config" / "config.yaml"
        local.write_text("mappings: {}\ntransforms: {}\n")
        return local

    def test_a_local_default_config_is_announced_as_written(self, tmp_path, monkeypatch):
        """The CWD copy wins, but a planted config must not win silently, and a
        directory name that looks like markup must be shown as it is."""
        workdir = tmp_path / "[red]bundle[/]"
        local = self._local_config(workdir)

        from rich.text import Text

        log = self._run_transform_list(tmp_path, workdir, monkeypatch)

        [line] = [line for line in log.splitlines() if self.SHADOW_WARNING in line]
        # The file log keeps the markup; render it as the console does.
        assert str(local.resolve()) in Text.from_markup(line.split("WARNING", 1)[1]).plain

    def test_naming_the_config_silences_the_warning(self, tmp_path, monkeypatch):
        """`-c config/config.yaml` is the documented way to keep a local config;
        the hint the warning gives has to actually silence it."""
        workdir = tmp_path / "case"
        self._local_config(workdir)

        log = self._run_transform_list(tmp_path, workdir, monkeypatch, "-c", "config/config.yaml")

        assert self.SHADOW_WARNING not in log

    def test_the_shipped_config_is_not_announced(self, tmp_path, monkeypatch):
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()

        log = self._run_transform_list(tmp_path, workdir, monkeypatch)

        assert self.SHADOW_WARNING not in log

    @pytest.mark.parametrize("extra,announced", [((), True), (("-r", "rules/rules_windows_merged.json"), False)])
    def test_a_local_default_ruleset_is_announced(self, tmp_path, monkeypatch, extra, announced):
        """A planted rules/ hides detections just as a planted config changes mappings."""
        workdir = tmp_path / "case"
        (workdir / "rules").mkdir(parents=True)
        (workdir / "rules" / "rules_windows_merged.json").write_text(json.dumps(
            [{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}]))
        events = workdir / "events.json"
        events.write_text('{"EventID": 1}\n')
        monkeypatch.chdir(workdir)
        log = tmp_path / "run.log"
        argv = ['zircolite.py', '-e', str(events), '-j', '-o', str(tmp_path / "out.json"),
                '-l', str(log), *extra]

        with patch('sys.argv', argv):
            zircolite_script.main()

        assert (self.SHADOW_WARNING in log.read_text(encoding="utf-8")) is announced

    def test_an_explicit_relative_ruleset_resolves_from_the_install(self, tmp_path, monkeypatch):
        """`-r rules/...` used to work only when the CWD was Zircolite's own."""
        _, config, events = self._fixture(tmp_path)
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()
        monkeypatch.chdir(workdir)
        out = tmp_path / "out.json"

        with patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', 'rules/rules_linux.json',
            '-c', str(config), '-o', str(out), *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

    def test_a_ruleset_outside_rules_still_reports_itself_missing(self, tmp_path, monkeypatch):
        """The fallback must not turn a typo'd directory into the bundled ruleset."""
        _, config, events = self._fixture(tmp_path)
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()
        monkeypatch.chdir(workdir)

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j',
            '-r', 'myrules/rules_linux.json',
            '-c', str(config), '-o', str(tmp_path / "out.json"), *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

        assert exc_info.value.code != 0

    def test_a_relative_config_resolves_even_when_it_is_not_the_default_string(
        self, tmp_path, monkeypatch
    ):
        """The fallback was gated on the exact string, so `./config/config.yaml` failed."""
        workdir = tmp_path / "elsewhere"
        workdir.mkdir()
        monkeypatch.chdir(workdir)

        ruleset, _, events = self._fixture(tmp_path)
        out = tmp_path / "out.json"

        with patch('sys.argv', [
            'zircolite.py', '-e', str(events), '-j', '-r', str(ruleset),
            '-c', './config/config.yaml', '-o', str(out), *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

        assert out.exists()

    def test_warn_ignored_db_flags_lists_inert_flags(self):
        """DB-input mode must report every flag it silently ignores."""
        import logging
        from unittest.mock import MagicMock
        logger = MagicMock(spec=logging.Logger)
        args = argparse.Namespace(
            unified_db=False, no_auto_mode=False, no_parallel=False,
            add_index=[], remove_index=[],
            keepflat=True, dbfile="x.db", strict=True,
            archive_password="pw", no_event_filter=True, logs_encoding="utf-8",
            after="2024-01-01T00:00:00", before="2024-12-31T23:59:59",
        )
        zircolite_script._warn_ignored_db_flags(args, logger)

        assert logger.warning.called
        message = logger.warning.call_args[0][0]
        for flag in ("--keepflat", "--dbfile", "--strict",
                     "--archive-password", "--no-event-filter", "--logs-encoding",
                     "--after", "--before"):
            assert flag in message

    def test_warn_ignored_db_flags_ignores_default_time_range(self):
        """The default time range is not a user request, so it is not reported."""
        import logging
        from unittest.mock import MagicMock

        from zircolite.run_config import DEFAULTS
        logger = MagicMock(spec=logging.Logger)
        args = argparse.Namespace(
            unified_db=False, no_auto_mode=False, no_parallel=False,
            add_index=[], remove_index=[],
            keepflat=False, dbfile=None, strict=False,
            archive_password=None, no_event_filter=False, logs_encoding=None,
            after=DEFAULTS['after'], before=DEFAULTS['before'],
        )
        zircolite_script._warn_ignored_db_flags(args, logger)

        assert not logger.warning.called

    @pytest.mark.parametrize(("working_db", "package", "warned"), [
        ("memory", True, True),
        ("disk", True, False),
        ("disk", False, True),
    ])
    def test_warn_ignored_db_flags_reports_no_parallel_unless_the_package_copy_splits(
            self, working_db, package, warned):
        """Only a --package copy of a database on disk runs in several processes, which --no-parallel stops."""
        import logging
        from unittest.mock import MagicMock

        from zircolite.run_config import DEFAULTS
        logger = MagicMock(spec=logging.Logger)
        args = argparse.Namespace(
            unified_db=False, no_auto_mode=False, no_parallel=True,
            add_index=[], remove_index=[],
            keepflat=False, dbfile=None, strict=False,
            archive_password=None, no_event_filter=False, logs_encoding=None,
            after=DEFAULTS['after'], before=DEFAULTS['before'], package=package, working_db=working_db,
        )
        zircolite_script._warn_ignored_db_flags(args, logger)

        assert logger.warning.called is warned
        if warned:
            assert "--no-parallel" in logger.warning.call_args[0][0]

    @pytest.mark.parametrize(("no_parallel", "workers", "expected"), [
        (False, None, None),
        (False, 3, 3),
        (False, 0, None),
        (False, -2, 1),
        (True, None, 1),
        (True, 3, 1),
    ])
    def test_package_processes_follow_the_parallel_flags(self, tmp_path, test_logger, no_parallel, workers,
                                                         expected):
        """The processes copying a package part obey --no-parallel and --parallel-workers."""
        args = argparse.Namespace(package_dir=str(tmp_path), timefield="SystemTime", timestamp_format=None,
                                  no_parallel=no_parallel, parallel_workers=workers)

        spool = zircolite_script._prepare_package(args, [], test_logger)

        assert spool.max_processes == expected


class TestTestRulesOrphanCases:
    """A test case naming a rule that is not in the ruleset must fail the run."""

    @staticmethod
    def _ruleset(tmp_path):
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([{
            "title": "Detect PowerShell", "id": "ps-001", "level": "high", "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"],
        }]))
        return ruleset

    def test_matching_test_case_exits_zero(self, tmp_path):
        ruleset = self._ruleset(tmp_path)
        tests = tmp_path / "tests.json"
        tests.write_text(json.dumps([{
            "title": "Detect PowerShell",
            "true_positive": [{"CommandLine": "powershell.exe -c x"}],
            "true_negative": [{"CommandLine": "notepad.exe"}],
        }]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', str(ruleset),
            '--test-rules', str(tests), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 0

    def test_test_case_matching_no_rule_exits_nonzero(self, tmp_path):
        """A typo in the test file's rule title would otherwise pass CI silently."""
        ruleset = self._ruleset(tmp_path)
        tests = tmp_path / "tests.json"
        tests.write_text(json.dumps([{
            "title": "Detect PowerShel",  # typo: matches no rule
            "true_positive": [{"CommandLine": "powershell.exe -c x"}],
            "true_negative": [],
        }]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', str(ruleset),
            '--test-rules', str(tests), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1

    def test_failing_true_positive_exits_nonzero(self, tmp_path):
        ruleset = self._ruleset(tmp_path)
        tests = tmp_path / "tests.json"
        tests.write_text(json.dumps([{
            "title": "Detect PowerShell",
            "true_positive": [{"CommandLine": "notepad.exe"}],
            "true_negative": [],
        }]))

        with pytest.raises(SystemExit) as exc_info, patch('sys.argv', [
            'zircolite.py', '-r', str(ruleset),
            '--test-rules', str(tests), '-n',
        ]):
            zircolite_script.main()
        assert exc_info.value.code == 1


class TestYamlConfigTemplateValidation:
    """A malformed output.templates entry must fail with the validation message."""

    def test_template_entry_missing_output_is_fatal(self, tmp_path):
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([
            {"title": "R", "id": "1", "level": "high", "tags": [], "rule": ["SELECT 1"]}
        ]))
        events = tmp_path / "events.json"
        events.write_text(json.dumps({"EventID": 1}) + "\n")
        cfg = tmp_path / "cfg.yaml"
        cfg.write_text(
            "input:\n"
            f"  path: {events}\n"
            "  format: json\n"
            "rules:\n"
            f"  rulesets: [{ruleset}]\n"
            "output:\n"
            "  templates:\n"
            "    - template: templates/exportForSplunk.tmpl\n"
        )

        with pytest.raises(SystemExit) as exc_info:
            with patch('sys.argv', ['zircolite.py', '-Y', str(cfg), '-n']):
                zircolite_script.main()
        assert exc_info.value.code == 1


class TestGenerateConfigDoesNotClobber:
    """--dbfile already refuses to overwrite; --generate-config did not."""

    def test_refuses_to_overwrite_an_existing_file(self, tmp_path):
        from zircolite.config_loader import create_default_config_file

        target = tmp_path / "mine.yaml"
        target.write_text("# hand-written, do not lose me\n")

        with pytest.raises(FileExistsError):
            create_default_config_file(str(target))

        assert target.read_text() == "# hand-written, do not lose me\n"

    def test_writes_when_the_path_is_free(self, tmp_path):
        from zircolite.config_loader import create_default_config_file

        target = tmp_path / "fresh.yaml"
        create_default_config_file(str(target))

        assert target.exists()
        assert "input:" in target.read_text()

    def test_cli_exits_2_instead_of_clobbering(self, tmp_path):
        target = tmp_path / "existing.yaml"
        target.write_text("keep me\n")

        result = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "zircolite.py"),
             "--generate-config", str(target)],
            capture_output=True, text=True, encoding="utf-8", cwd=str(WORKSPACE_ROOT),
        )

        assert result.returncode == 2
        assert target.read_text() == "keep me\n"


class TestFlagsThatMustNotChangeDetections:
    """Flags that alter plumbing, not results.

    These replace eight near-identical tests whose only assertion was that
    the output file existed -- true even if nothing was detected. Each case
    now asserts the detection actually fired, plus whatever is specific to
    the flag.
    """

    EVENT = ('{"Event": {"System": {"EventID": 1}, '
             '"EventData": {"CommandLine": "powershell.exe"}}}')

    def _run(self, tmp_path, extra_args):
        events_file = tmp_path / "events.json"
        events_file.write_text(self.EVENT)

        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Test Rule",
            "id": "test-001",
            "level": "high",
            "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"],
        }]))

        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps({
            "exclusions": [], "useless": [],
            "mappings": {"Event.System.EventID": "EventID",
                         "Event.EventData.CommandLine": "CommandLine"},
            "alias": {}, "split": {},
            "transforms_enabled": False, "transforms": {},
        }))

        output_file = tmp_path / "out.json"
        argv = ['zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-c', str(config_file), '-j', '-o', str(output_file), *extra_args, *get_log_arg(tmp_path)]
        with patch('sys.argv', argv):
            zircolite_script.main()
        return output_file

    @pytest.mark.parametrize("extra_args", [
        pytest.param([], id="baseline"),
        pytest.param(['-f', 'json'], id="fileext"),
        pytest.param(['-q'], id="quiet"),
        pytest.param(['--debug'], id="debug"),
        pytest.param(['-LE', 'utf-8'], id="logs-encoding"),
        pytest.param(['--no-event-filter'], id="no-event-filter"),
        pytest.param(['-P'], id="no-parallel"),
        pytest.param(['--parallel-memory-limit', '50'], id="memory-limit"),
        pytest.param(['--no-auto-mode'], id="no-auto-mode"),
    ])
    def test_detection_is_unaffected(self, tmp_path, extra_args):
        output_file = self._run(tmp_path, extra_args)

        assert output_file.exists()
        detections = json.loads(output_file.read_text())
        assert len(detections) == 1
        assert detections[0]["title"] == "Test Rule"

    def test_debug_writes_debug_records_to_the_log(self, tmp_path):
        self._run(tmp_path, ['--debug'])

        log_files = list(tmp_path.glob("*.log"))
        assert log_files, "no log file was written"
        assert "DEBUG" in log_files[0].read_text()

    def test_quiet_suppresses_the_banner(self, tmp_path, capsys):
        self._run(tmp_path, ['-q'])

        assert "Zircolite" not in capsys.readouterr().out


def test_version_has_a_single_source(tmp_path):
    """The Taskfile greps zircolite/__init__.py, so nothing may duplicate it."""
    from zircolite import __version__

    # These carry the emoji argparse group names, which no single-byte locale
    # can decode; the encoding is named rather than left to the platform.
    for path in (WORKSPACE_ROOT / "zircolite.py", WORKSPACE_ROOT / "zircolite" / "cli.py"):
        assert 'version = "' not in path.read_text(encoding="utf-8"), (
            f"{path.name} must read __version__, not carry its own literal"
        )

    taskfile = (WORKSPACE_ROOT / "Taskfile.yml").read_text(encoding="utf-8")
    assert "zircolite/__init__.py" in taskfile

    # Tracked docs must not carry the literal either; tests/test_docs_sync.py
    # checks them. pyproject.toml is exempt -- there the version *is* the
    # package metadata.

    result = subprocess.run(
        [sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-v"],
        capture_output=True, text=True, encoding="utf-8", cwd=str(tmp_path),
    )
    assert __version__ in result.stdout


class TestCLIEmptyRuleset:
    """A run that loaded no rules analysed nothing and must say so in its exit code."""

    def test_zero_rules_exits_non_zero(self, tmp_path):
        """`No rules to execute` was logged at ERROR, then the run exited 0.

        The empty detected_events.json it leaves behind is indistinguishable
        from a clean run that genuinely found nothing, so any pipeline checking
        the exit code treats a totally failed run as a success.
        """
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        empty_ruleset = tmp_path / "ruleset.json"
        empty_ruleset.write_text("[]")

        with patch('sys.argv', [
            'zircolite.py',
            '-e', str(events_file),
            '-r', str(empty_ruleset),
            '-j',
            '-o', str(tmp_path / "output.json"),
            '-n',
        ]):
            with pytest.raises(SystemExit) as excinfo:
                zircolite_script.main()

        assert excinfo.value.code != 0, (
            "a run with no rules must not report success"
        )


class TestCLIConfigValidationIsFatal:
    """A configuration file that cannot be honoured stops the run.

    These were warnings, so a typo'd key, a missing ruleset or an invalid
    format left Zircolite running with something other than what the file
    asked for -- and exiting 0 while doing it.
    """

    def _run(self, tmp_path, config_body):
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        yaml_config = tmp_path / "run.yaml"
        yaml_config.write_text(config_body)

        with patch('sys.argv', [
            'zircolite.py', '-e', str(events_file), '-Y', str(yaml_config), '-n',
        ]):
            with pytest.raises(SystemExit) as excinfo:
                zircolite_script.main()
        return excinfo.value.code

    def test_unknown_key_is_fatal(self, tmp_path):
        assert self._run(tmp_path, "processing:\n  no_such_key: true\n") != 0

    def test_missing_ruleset_is_fatal(self, tmp_path):
        assert self._run(tmp_path, "rules:\n  rulesets:\n    - /nope/missing.json\n") != 0

    def test_invalid_input_format_is_fatal(self, tmp_path):
        """A typo'd format silently fell back to EVTX and found nothing."""
        assert self._run(tmp_path, "input:\n  format: jsonn\n") != 0

    @pytest.mark.parametrize("body", ["rules:\n  status: [draft]\n", "rules:\n  include_tags: ['a,b']\n",
                                      "rules:\n  exclude_tags: ['']\n"])
    def test_a_rule_selection_that_selects_nothing_is_fatal(self, tmp_path, body):
        assert self._run(tmp_path, body) == 1

    def test_invalid_time_filter_is_fatal(self, tmp_path):
        assert self._run(tmp_path, "time_filter:\n  after: not-a-date\n") != 0

    def test_a_valid_config_still_runs(self, tmp_path):
        """The gate must not fire on a file that is simply fine."""
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(NO_MATCH_RULESET)
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        yaml_config = tmp_path / "run.yaml"
        yaml_config.write_text(
            f"input:\n  format: json\nrules:\n  rulesets:\n    - {ruleset}\n"
        )
        with patch('sys.argv', [
            'zircolite.py', '-e', str(events_file), '-Y', str(yaml_config),
            '-o', str(tmp_path / "out.json"), '-n',
        ]):
            zircolite_script.main()


class TestCLIContradictoryTransformFlags:
    """--all-transforms already includes every category; both together is a mistake."""

    def test_all_transforms_with_a_category_is_rejected(self, tmp_path):
        """The category was silently dropped by an if/elif before."""
        events_file = tmp_path / "events.json"
        events_file.write_text('{"Event": {"System": {"EventID": 1}, "EventData": {}}}')
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(NO_MATCH_RULESET)

        with patch('sys.argv', [
            'zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-j',
            '--all-transforms', '--transform-category', 'powershell', '-n',
        ]):
            with pytest.raises(SystemExit) as excinfo:
                zircolite_script.main()
        assert excinfo.value.code == 2


class TestCLIPackageFailureIsReported:
    """A package the user asked for and did not get is a failed run."""

    def test_missing_package_dir_exits_non_zero(self, tmp_path):
        """--package-dir used to fall back to the current directory silently."""
        events_file = tmp_path / "events.json"
        events_file.write_text(
            '{"Event": {"System": {"EventID": 1}, "EventData": '
            '{"CommandLine": "powershell.exe"}}}'
        )
        ruleset_file = tmp_path / "ruleset.json"
        ruleset_file.write_text(json.dumps([{
            "title": "Any event", "id": "pkg-001", "level": "high", "tags": [],
            "rule": ["SELECT * FROM logs"],
        }]))

        original_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            with patch('sys.argv', [
                'zircolite.py', '-e', str(events_file), '-r', str(ruleset_file), '-j',
                '-o', str(tmp_path / "out.json"),
                '--package', '--package-dir', str(tmp_path / "nope"),
                *get_log_arg(tmp_path),
            ]):
                with pytest.raises(SystemExit) as excinfo:
                    zircolite_script.main()
            assert excinfo.value.code != 0
            assert not (tmp_path / "out.json").exists()
        finally:
            os.chdir(original_cwd)


class TestSummaryCountsDistinctRules:
    """The panel must count a rule once, however many files it fired in.

    Per-file, parallel and multi---dbfile modes each append one result entry
    per file, so a rule matching in three files was counted three times:
    `3/1 rules matched (300.0%)`, and Top Hits listed it three times.
    """

    def _results(self):
        return [
            {"title": "Noisy rule", "id": "r-1", "rule_level": "high", "count": 2},
            {"title": "Noisy rule", "id": "r-1", "rule_level": "high", "count": 3},
            {"title": "Noisy rule", "id": "r-1", "rule_level": "high", "count": 1},
            {"title": "Other rule", "id": "r-2", "rule_level": "low", "count": 4},
        ]

    def test_entries_are_collapsed_by_rule_identity(self):
        collapsed = zircolite_script.collapse_results_by_rule(self._results())

        assert len(collapsed) == 2
        by_id = {r["id"]: r for r in collapsed}
        assert by_id["r-1"]["count"] == 6, "per-file counts must be summed"
        assert by_id["r-2"]["count"] == 4

    def test_a_rule_without_an_id_falls_back_to_its_title(self):
        collapsed = zircolite_script.collapse_results_by_rule([
            {"title": "No id", "rule_level": "low", "count": 1},
            {"title": "No id", "rule_level": "low", "count": 2},
        ])
        assert len(collapsed) == 1
        assert collapsed[0]["count"] == 3

    def test_default_scan_renders_setup_without_legacy_prefixes(self, tmp_path):
        fixture = WORKSPACE_ROOT / "tests/external/scenarios/csv_output/input"
        result = subprocess.run(
            [sys.executable, str(WORKSPACE_ROOT / "zircolite.py"), "-e", str(fixture / "events.jsonl"),
             "-r", str(fixture / "ruleset.json"), "--nolog"],
            cwd=tmp_path, capture_output=True, text=True, check=True,
        )
        setup, summary = result.stdout.split("Summary", 1)
        assert "Setup" in setup and "Workload" in setup
        assert "[+]" not in setup and "[>]" not in setup
        assert "Stage times" in summary and "Sampled peak RSS" in summary
        assert "2 HIGH" in summary and "PowerShell or Whoami" not in summary
        assert "ATT&CK Coverage" in summary and "🗺" not in summary

    def test_full_summary_counts_matches_without_repeating_rule_titles(self, capsys):
        from zircolite.utils import MemoryTracker

        # A second in the past: Windows' clock can make an instant run last 0.0s, which has no throughput.
        zircolite_script.print_stats(
            MemoryTracker(logger=logging.getLogger("test")), time.time() - 1,
            all_results=[
                {"title": "Common", "rule_level": "medium", "count": 12},
                {"title": "Rare", "rule_level": "critical", "count": 1, "result_type": "correlation"},
            ], files_processed=1, total_events=15, total_rules=3, outfile="report.json",
        )
        out = capsys.readouterr().out
        assert "Scan complete" in out and "report.json" in out
        assert "Rare" not in out and "Common" not in out and "Top Hits" not in out
        assert "1 CRIT" in out and "12 MED" in out
        assert "1 correlation alert" in out and "12 event matches" in out
        assert "Throughput" in out and "Duration" in out and "Coverage" in out

    def test_coverage_cannot_exceed_one_hundred_percent(self, capsys):
        from zircolite.utils import MemoryTracker

        zircolite_script.print_stats(
            MemoryTracker(logger=logging.getLogger("test")),
            start_time=time.time() - 1,
            all_results=self._results(),
            files_processed=3,
            total_events=10,
            total_rules=2,
        )
        out = capsys.readouterr().out
        assert "2/2 rules matched (100.0%)" in out, out
        assert "300.0%" not in out
        assert "6 HIGH" in out and "4 LOW" in out
        assert "Noisy rule" not in out

    def test_many_outputs_of_one_kind_collapse_into_one_summary_row(self, capsys):
        """A per-file --dbfile run over 500 files writes 500 databases; the summary counts them."""
        from zircolite.utils import MemoryTracker

        databases = [("Database", f"dbs/events{i}.db") for i in range(500)]
        exports = [("Export", "splunk.json"), ("Export", "elk.json")]
        zircolite_script.print_stats(MemoryTracker(logger=logging.getLogger("test")), time.time(),
                                     files_processed=500, total_events=10, reports=databases + exports)

        out = capsys.readouterr().out
        assert out.count("Database") == 1
        assert "500 files in" in out and "dbs" in out
        assert "events0.db" not in out
        assert "splunk.json" in out and "elk.json" in out

    @pytest.mark.parametrize("scope", ["all", "detections"])
    def test_summary_accents_values_and_keeps_metric_icons_monochrome(self, monkeypatch, scope):
        from rich.color import Color
        from rich.console import Console
        from rich.text import Text

        from zircolite.console import ZIRCOLITE_THEME
        from zircolite.timeline import TimelineStats
        from zircolite.utils import MemoryTracker

        monkeypatch.setenv("TERM", "xterm-256color")
        terminal = Console(theme=ZIRCOLITE_THEME, force_terminal=True, color_system="standard",
                           no_color=False, highlight=False, width=100)
        monkeypatch.setattr(zircolite_script, "console", terminal)
        performance = {
            "wall_seconds": 2, "status": "complete", "stage_seconds": {},
            "settings": {"executor_selected": "sequential"},
            "files": [{"flattening": {"requested": "auto", "selected": "python"},
                       "prefilter": [{"applied_queries": 3, "eligible_queries": 4, "broad_bypasses": 0}]}],
        }
        timeline = TimelineStats(rows=20, events=17, matched_events=9, direct_matches=12,
                                 correlations=3, unlinked=0, unresolved=6, unparsed=2, duplicates=5)
        with terminal.capture() as output:
            zircolite_script.print_stats(MemoryTracker(), time.time(), files_processed=321, total_events=4321,
                                        filtered_events=4000, time_filtered_events=321, performance=performance,
                                        timeline=("-", timeline, False), timeline_scope=scope)
        summary = Text.from_ansi(output.get())

        accents = [
            ("321", "cyan"), ("4,321", "magenta"), ("◷ Duration", None), ("▤ Files", None),
            ("3 queries filtered", "cyan"), ("4 eligible", "cyan"), ("0 broad bypasses", "cyan"),
            ("4,000 events filtered", "magenta"), ("50.0%", "cyan"), ("321 events outside", "magenta"),
            ("python", "cyan"), ("sequential", "cyan"), ("20 rows", "magenta"),
            ("2 without a parseable time", "magenta"),
        ]
        if scope == "all":
            accents.extend((phrase, "magenta") for phrase in (
                "17 source rows", "9 with direct matches", "12 direct matches", "3 correlation rows",
                "0 unlinked results", "6 unresolved evidence references",
            ))
        else:
            accents.append(("5 duplicate(s) dropped", "magenta"))
        for text, color in accents:
            style = summary.get_style_at_offset(terminal, summary.plain.index(text))
            if color:
                assert style.color and style.color.number == Color.parse(color).number, text
            else:
                assert style.color is None, text


class TestPerFileDbfilePreflight:
    """--dbfile in per-file mode writes derived names, so those are what to check.

    The pre-flight tested the literal path, which per-file mode never writes:
    it writes `<stem>_<file><suffix>`. Run 1 succeeded, run 2 passed the check
    and wrote differently-named databases without saying the name had changed,
    and run 3 died on an uncaught FileExistsError.
    """

    def _corpus(self, tmp_path):
        corpus = tmp_path / "in"
        corpus.mkdir()
        for name in ("a.json", "b.json"):
            (corpus / name).write_text(
                '{"Event": {"System": {"EventID": 1}, "EventData": {}}}'
            )
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(NO_MATCH_RULESET)
        return corpus, ruleset

    def _run(self, tmp_path, corpus, ruleset, dbfile):
        with patch('sys.argv', [
            'zircolite.py', '-e', str(corpus), '-r', str(ruleset), '-j',
            '-o', str(tmp_path / "out.json"), '--dbfile', str(dbfile),
            '--no-parallel', '--no-auto-mode', *get_log_arg(tmp_path),
        ]):
            zircolite_script.main()

    def test_names_are_stable_and_a_rerun_is_a_clean_error(self, tmp_path):
        corpus, ruleset = self._corpus(tmp_path)
        dbfile = tmp_path / "save.db"

        self._run(tmp_path, corpus, ruleset, dbfile)
        first = sorted(p.name for p in tmp_path.glob("save*.db"))
        assert first == ["save_a.json.db", "save_b.json.db"], first

        # Re-running must not quietly invent new names, and must not traceback
        with pytest.raises(SystemExit) as excinfo:
            self._run(tmp_path, corpus, ruleset, dbfile)
        assert excinfo.value.code != 0

        assert sorted(p.name for p in tmp_path.glob("save*.db")) == first, (
            "a failed re-run must not leave extra databases behind"
        )

    def test_inputs_sharing_a_basename_still_get_distinct_databases(self, tmp_path):
        corpus = tmp_path / "in"
        (corpus / "one").mkdir(parents=True)
        (corpus / "two").mkdir(parents=True)
        for sub in ("one", "two"):
            (corpus / sub / "events.json").write_text(
                '{"Event": {"System": {"EventID": 1}, "EventData": {}}}'
            )
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(NO_MATCH_RULESET)

        self._run(tmp_path, corpus, ruleset, tmp_path / "save.db")
        written = sorted(p.name for p in tmp_path.glob("save*.db"))
        assert len(written) == 2, written


class TestEvidenceNamesPrintAsWritten:
    """File names come from the evidence and must not be read as Rich markup."""

    def test_markup_in_a_file_name(self, tmp_path, capsys):
        import shutil

        evidence = tmp_path / "evidence"
        evidence.mkdir()
        shutil.copy(FIXTURES_DIR / "sample_bitsadmin.evtx", evidence / "[bold]x.evtx")

        with patch('sys.argv', ['zircolite.py', '-e', str(evidence),
                                '-r', str(FIXTURES_DIR / "sample_ruleset.json"),
                                '-o', str(tmp_path / "out.json"), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert "[bold]x.evtx" in capsys.readouterr().out

    def test_markup_in_an_auto_detected_timestamp_field(self, tmp_path):
        """The timestamp field can be picked from the log's own keys, so a key
        that closes a markup tag must be printed as written, not end the run
        with MarkupError before any file is processed."""
        events = tmp_path / "events.json"
        events.write_text('{"log[/]time": "2024-01-01T10:00:00Z", "EventID": 1}\n')

        with patch('sys.argv', ['zircolite.py', '-e', str(events),
                                '-r', str(FIXTURES_DIR / "sample_ruleset.json"),
                                '-o', str(tmp_path / "out.json"), *get_log_arg(tmp_path)]):
            zircolite_script.main()

        assert "Auto-detected timestamp field" in (tmp_path / "test.log").read_text(encoding="utf-8")
        assert (tmp_path / "out.json").exists()


@pytest.mark.requires_sigma
@pytest.mark.skipif(__import__("sqlite3").sqlite_version_info < (3, 38), reason="correlation plans need SQLite 3.38")
class TestCorrelationsNeedOneDatabase:
    """A correlation only sees the events of its database; per-file and
    parallel modes give every file a database of its own."""

    BASE: ClassVar[dict] = {"title": "base", "name": "base", "logsource": {"product": "windows"},
            "detection": {"s": {"EventID": 1}, "condition": "s"}}
    BURST: ClassVar[dict] = {"title": "burst", "level": "high", "correlation": {
        "type": "event_count", "rules": ["base"], "group-by": ["Host"],
        "timespan": "5s", "condition": {"gte": 2}}}

    def _run(self, tmp_path, *extra, stamps=("2024-01-01T00:00:00Z", "2024-01-01T00:00:01Z")):
        import yaml

        logs = tmp_path / "logs"
        logs.mkdir()
        for i, stamp in enumerate(stamps):
            (logs / f"{i}.json").write_text(json.dumps({"SystemTime": stamp, "Host": "h", "EventID": 1}) + "\n")
        base = tmp_path / "base.yml"
        burst = tmp_path / "burst.yml"
        base.write_text(yaml.safe_dump(self.BASE))
        burst.write_text(yaml.safe_dump(self.BURST))
        output = tmp_path / "detections.json"
        argv = ["zircolite.py", "-e", str(logs), "-j", "-r", str(burst), str(base), "-o", str(output),
                "--timefield", "SystemTime", *get_log_arg(tmp_path), *extra]
        with patch("sys.argv", argv):
            zircolite_script.main()
        return json.loads(output.read_text()), (tmp_path / "test.log").read_text()

    def test_files_are_correlated_in_one_database(self, tmp_path):
        results, log = self._run(tmp_path)

        [result] = results
        assert result["alert_count"] == 1
        assert result["event_count"] == 2
        assert {e["event"]["OriginalLogfile"] for e in result["matches"][0]["evidence"]} == {"0.json", "1.json"}
        assert "correlation rule(s) need every file in one database" in log

    @pytest.mark.parametrize(("working_db", "package", "warned"), [
        ("memory", True, True),
        ("disk", True, False),
        ("disk", False, True),
    ])
    def test_parallel_workers_is_reported_ignored_unless_it_bounds_the_package_copy(
            self, tmp_path, working_db, package, warned):
        """The unified database leaves -w no file workers to bound, only a --package copy from disk."""
        extra = ["-w", "2", "--working-db", working_db]
        if package:
            extra += ["--package", "--package-dir", str(tmp_path)]

        results, log = self._run(tmp_path, *extra)

        assert len(results) == 1
        assert ("--parallel-workers ignored" in log) is warned

    @pytest.mark.parametrize("fmt,stamps", [
        ("unix", (1704067200, 1704067201)),
        ("unix_ms", (1704067200000, 1704067201000)),
        ("unix_us", ("1704067200000000", "1704067201000000")),
    ])
    def test_numeric_timestamps_need_their_format(self, tmp_path, fmt, stamps):
        results, _ = self._run(tmp_path, "--timestamp-format", fmt, stamps=stamps)

        [result] = results
        assert result["alert_count"] == 1
        assert result["matches"][0]["SystemTime"] == "2024-01-01T00:00:01.000Z"

    def test_numeric_timestamps_read_as_iso_are_reported(self, tmp_path):
        results, log = self._run(tmp_path, stamps=(1704067200, 1704067201))

        assert results == []
        assert "2 event(s) without a valid timestamp" in log

    def test_no_auto_mode_keeps_files_apart_and_says_so(self, tmp_path):
        results, log = self._run(tmp_path, "--no-auto-mode")

        assert results == []
        assert "see one file at a time" in log

    def test_an_explicit_process_executor_is_reported_as_ignored(self, tmp_path):
        results, log = self._run(tmp_path, "--executor", "process")

        assert results[0]["alert_count"] == 1
        assert "--executor process ignored" in log


class TestTimestampFormatOption:
    def test_an_unknown_format_is_refused(self, tmp_path):
        with patch("sys.argv", ["zircolite.py", "-e", str(tmp_path), "--timestamp-format", "epoch"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.parse_arguments()
        assert exc.value.code == 2

    def test_it_is_said_to_do_nothing_for_json_rulesets(self, tmp_path):
        events = tmp_path / "events.json"
        events.write_text('{"EventID": 1}\n')
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}]))
        argv = ["zircolite.py", "-e", str(events), "-j", "-r", str(ruleset), "--timestamp-format", "unix",
                "-o", str(tmp_path / "out.json"), *get_log_arg(tmp_path)]

        with patch("sys.argv", argv):
            zircolite_script.main()

        assert "--timestamp-format only applies" in (tmp_path / "test.log").read_text()


class TestUpdateRulesExitStatus:
    @pytest.mark.parametrize("installed,code", [(True, 0), (False, 1)])
    @pytest.mark.usefixtures("in_tmp_cwd")
    def test_a_failed_update_fails_the_command(self, tmp_path, installed, code):
        """An image build running -U must not ship stale rulesets quietly."""
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir(exist_ok=True)
        (rules_dir / "rules_tiny.json").write_text(
            json.dumps([{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}]),
            encoding="utf-8",
        )
        with patch("sys.argv", ["zircolite.py", "-U"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=installed):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == code


class TestMinLevelOption:
    def test_only_rules_at_the_level_or_above_run(self, tmp_path):
        events = tmp_path / "events.json"
        events.write_text('{"EventID": 1}\n')
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([
            {"title": "loud", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]},
            {"title": "quiet", "level": "low", "rule": ["SELECT * FROM logs WHERE EventID=1"]},
        ]))
        output = tmp_path / "out.json"
        argv = ["zircolite.py", "-e", str(events), "-j", "-r", str(ruleset), "--min-level", "medium",
                "-o", str(output), *get_log_arg(tmp_path)]

        with patch("sys.argv", argv):
            zircolite_script.main()

        assert [result["title"] for result in json.loads(output.read_text())] == ["loud"]

    def test_an_unknown_level_is_refused(self, tmp_path):
        with patch("sys.argv", ["zircolite.py", "-e", str(tmp_path), "--min-level", "severe"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.parse_arguments()
        assert exc.value.code == 2


class TestCorrelationRuleCount:
    def test_counts_the_correlation_rules(self):
        # -R has already removed its rules when the ruleset gets here.
        rules = [{"title": "burst", "correlation": True}, {"title": "noise", "correlation": True}, {"title": "plain"}]

        assert zircolite_script._correlation_rule_count(rules) == 2

    def test_several_databases_are_said_to_stay_apart(self, caplog):
        logger = logging.getLogger("correlation-databases")
        with caplog.at_level(logging.WARNING, logger="correlation-databases"):
            zircolite_script._warn_correlations_across_databases(2, 3, logger)
            zircolite_script._warn_correlations_across_databases(2, 1, logger)
            zircolite_script._warn_correlations_across_databases(0, 3, logger)

        assert len(caplog.records) == 1
        assert "3 databases" in caplog.text


# ---------------------------------------------------------------------------
# Mapped timestamp fields
# ---------------------------------------------------------------------------


ROOT = Path(__file__).resolve().parent.parent


def test_nested_timestamp_mapping_works_for_auto_correlations(tmp_path):
    import yaml
    source = tmp_path / 'events.jsonl'
    source.write_text(''.join(json.dumps({'Event': {'System': {
        'EventID': 1, 'Computer': 'host',
        'TimeCreated': {'#attributes': {'SystemTime': f'2026-01-01T00:00:0{i}Z'}}
    }}}) + '\n' for i in range(2)))
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'mappings': {
        'Event.System.TimeCreated.#attributes.SystemTime': 'RecordedAt'
    }}))
    rules = tmp_path / 'rules.yml'
    rules.write_text(yaml.safe_dump_all([
        {'title': 'proc', 'name': 'proc', 'logsource': {'product': 'windows', 'category': 'test'},
         'detection': {'s': {'EventID': 1}, 'condition': 's'}},
        {'title': 'burst', 'correlation': {'type': 'event_count', 'rules': ['proc'],
         'group-by': ['Computer'], 'timespan': '5m', 'condition': {'gte': 2}}},
    ]))
    output = tmp_path / 'results.json'
    def run(*options):
        result = subprocess.run([sys.executable, str(ROOT/'zircolite.py'), '-e', str(source),
            '-c', str(config), '-r', str(rules), '-o', str(output), '-l', str(tmp_path/'run.log'),
            '--quiet', *options], cwd=tmp_path, capture_output=True, text=True, timeout=120)
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads(output.read_text())
    assert run('--timefield', 'RecordedAt')[0]['alert_count'] == 1
    assert sum(r.get('alert_count', 0) for r in run()) == 1


@pytest.mark.parametrize('kind', ['evtx', 'xml', 'sysmon_json', 'nested_json'])
def test_timestamp_detection_preserves_nested_source_path(tmp_path, kind):
    import logging
    from argparse import Namespace

    from zircolite.cli import _apply_detection_result
    from zircolite.detector import LogTypeDetector
    detector = LogTypeDetector()
    if kind == 'evtx':
        source = tmp_path / 'events.evtx'
        source.write_bytes(b'ElfFile\x00' + b'\x00' * 8)
        detection = detector.detect(source)
        path = 'Event.System.TimeCreated.#attributes.SystemTime'
    elif kind == 'xml':
        detection = detector._check_xml('<Event><System><EventID>1</EventID></System></Event>')
        path = 'Event.System.TimeCreated.#attributes.SystemTime'
    else:
        event = {'Event': {'System': {'Channel': 'Microsoft-Windows-Sysmon/Operational'},
                           'EventData': {'UtcTime': '2026-01-01T00:00:00Z'}}} if kind == 'sysmon_json' else {
            'outer': {'logged_at': '2026-01-01T00:00:00Z'}}
        path = 'Event.EventData.UtcTime' if kind == 'sysmon_json' else 'outer.logged_at'
        source = tmp_path / 'events.json'
        source.write_text(json.dumps(event))
        detection = detector.detect(source)
    args = Namespace(timefield='SystemTime')
    _apply_detection_result(args, detection, logging.getLogger(__name__), {'mappings': {path: 'RecordedAt'}})
    assert args.timefield == 'RecordedAt'


# ---------------------------------------------------------------------------
# Directory discovery
# ---------------------------------------------------------------------------


def discovery_args(path, **overrides):
    values = dict(
        evtx=str(path), fileext=None, file_pattern=None, no_recursion=False,
        select=None, avoid=None,
    )
    values.update(overrides)
    values['_explicit'] = set(overrides)
    return argparse.Namespace(**values)


@pytest.mark.parametrize('second_name', [
    'b.jsonl', 'b.ndjson', 'b.json.gz', 'b.jsonl.bz2', 'b.JSONL.GZ',
])
def test_autodetected_directory_processes_equivalent_json_files(tmp_path, second_name):
    """Rediscovery must not silently discard a second supported JSON input."""
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'a.json').write_text('{"Value":"first"}\n')
    content = b'{"Value":"second"}\n'
    if second_name.lower().endswith('.gz'):
        content = gzip.compress(content)
    elif second_name.lower().endswith('.bz2'):
        content = bz2.compress(content)
    (inputs / second_name).write_bytes(content)
    config = tmp_path / 'config.json'
    config.write_text('{}')
    rules = tmp_path / 'rules.json'
    rules.write_text(json.dumps([{'title': 'All events', 'rule': ['SELECT * FROM logs']}]))
    output = tmp_path / 'results.json'

    result = subprocess.run(
        [sys.executable, str(ROOT / 'zircolite.py'), '-e', str(inputs),
         '-r', str(rules), '-c', str(config), '-o', str(output),
         '-l', str(tmp_path / 'run.log'), '--quiet', '--no-parallel'],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    matches = [event for rule in json.loads(output.read_text()) for event in rule['matches']]
    assert {event['Value'] for event in matches} == {'first', 'second'}


@pytest.mark.parametrize('format_flags,names', [
    ({}, {'a.evtx', 'b.EVTX', 'c.evtx.gz', 'd.evtx.bz2'}),
    ({'json_input': True}, {'a.json', 'b.JSONL', 'c.ndjson.gz', 'd.json.bz2', 'e.json.zip'}),
    ({'json_array_input': True}, {'a.json', 'b.JSON', 'c.json.gz'}),
    ({'csv_input': True}, {'a.csv', 'b.tsv', 'c.TSV.BZ2'}),
    ({'xml_input': True}, {'a.xml', 'b.XML.GZ'}),
    ({'auditd_input': True}, {'a.log', 'b.LOG.BZ2'}),
])
def test_default_discovery_includes_format_aliases_and_compression(tmp_path, format_flags, names):
    for name in names | {'ignored.txt', 'ignored.log.1'}:
        (tmp_path / name).touch()
    found = discover_files(discovery_args(tmp_path, **format_flags), logging.getLogger(__name__))
    assert {path.name for path in found} == names


def test_default_discovery_does_not_expand_to_other_formats_when_evtx_exists(tmp_path):
    for name in ('events.evtx', 'detections.json', 'run.log'):
        (tmp_path / name).touch()
    found = discover_files(discovery_args(tmp_path), logging.getLogger(__name__))
    assert {path.name for path in found} == {'events.evtx'}


@pytest.mark.parametrize('overrides,expected', [
    ({'fileext': 'json'}, {'a.json'}),
    ({'fileext': 'jsonl'}, {'b.jsonl'}),
    ({'file_pattern': '*.json'}, {'a.json'}),
    ({'fileext': 'json', 'file_pattern': '*.jsonl'}, {'b.jsonl'}),
    ({'file_pattern': '*'}, {'a.json', 'b.jsonl', 'c.json.gz'}),
])
def test_explicit_discovery_filters_stay_exact_and_exclude_directories(tmp_path, overrides, expected):
    for name in ('a.json', 'b.jsonl', 'c.json.gz'):
        (tmp_path / name).touch()
    (tmp_path / 'directory.json').mkdir()
    (tmp_path / 'directory.jsonl').mkdir()
    args = discovery_args(tmp_path, json_input=True, **overrides)
    found = discover_files(args, logging.getLogger(__name__))
    assert {path.name for path in found} == expected


@pytest.mark.parametrize('no_recursion,expected', [
    (False, {'keep.json', 'nested/keep.jsonl.gz'}),
    (True, {'keep.json'}),
])
def test_expanded_discovery_respects_recursion_selection_and_exclusion(tmp_path, no_recursion, expected):
    (tmp_path / 'nested').mkdir()
    for name in ('keep.json', 'nested/keep.jsonl.gz', 'keep_skip.ndjson', 'other.json'):
        (tmp_path / name).touch()
    args = discovery_args(
        tmp_path, json_input=True, no_recursion=no_recursion, select=[['keep']], avoid=[['skip']],
    )
    found = discover_files(args, logging.getLogger(__name__))
    assert {path.relative_to(tmp_path).as_posix() for path in found} == expected


@pytest.mark.parametrize('overrides', [{}, {'file_pattern': '*.json'}, {'no_recursion': True}])
def test_discovery_order_does_not_follow_the_filesystem(tmp_path, monkeypatch, overrides):
    (tmp_path / 'nested').mkdir()
    for name in ('b.json', 'a.json', 'nested/c.json'):
        (tmp_path / name).touch()
    # ext4 lists a directory in hash order; reversing the sorted listing stands in for it.
    for method in ('glob', 'rglob'):
        listing = getattr(Path, method)
        monkeypatch.setattr(Path, method, lambda self, *args, listing=listing, **kwargs: iter(
            sorted(listing(self, *args, **kwargs), reverse=True)))

    found = discover_files(discovery_args(tmp_path, json_input=True, **overrides), logging.getLogger(__name__))

    names = [path.relative_to(tmp_path).as_posix() for path in found]
    assert names == sorted(names) and names[:2] == ['a.json', 'b.json']


def test_discovery_keeps_content_detection_fallback_for_unrecognized_suffixes(tmp_path):
    (tmp_path / 'events.data').touch()
    (tmp_path / 'nested').mkdir()
    found = discover_files(discovery_args(tmp_path), logging.getLogger(__name__))
    assert {path.name for path in found} == {'events.data'}


# ---------------------------------------------------------------------------
# Timestamp field resolution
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


@pytest.mark.parametrize('raw,mapped', [('timestamp', 'SystemTime'), ('@timestamp', 'Recorded_At')])
def test_correlation_auto_timestamp_uses_mapped_name(tmp_path, raw, mapped):
    config = write_json(tmp_path / 'config.json', {'mappings': {raw: mapped}})
    source = tmp_path / 'events.jsonl'
    source.write_text(''.join(json.dumps({
        raw: f'2026-01-01T00:00:0{i}Z', 'EventID': 1, 'Computer': 'host',
    }) + '\n' for i in range(2)))
    rules = tmp_path / 'rules.yml'
    rules.write_text(yaml.safe_dump_all([
        {'title': 'proc', 'name': 'proc',
         'logsource': {'product': 'windows', 'category': 'test'},
         'detection': {'s': {'EventID': 1}, 'condition': 's'}},
        {'title': 'burst', 'level': 'high', 'correlation': {
            'type': 'event_count', 'rules': ['proc'], 'group-by': ['Computer'],
            'timespan': '5m', 'condition': {'gte': 2},
        }},
    ]))
    control = run_cli(tmp_path, source, rules, '-c', config, '--timefield', mapped)
    assert control[0]['alert_count'] == 1
    actual = run_cli(tmp_path, source, rules, '-c', config)
    assert sum(rule.get('alert_count', 0) for rule in actual) == 1


@pytest.mark.parametrize('kind', ['json', 'sysmon_json', 'evtx', 'xml', 'evtxtract'])
def test_conventional_timestamp_is_not_remapped_as_a_top_level_field(tmp_path, kind):
    detector = LogTypeDetector()
    if kind == 'json':
        detection = detector._classify_json_event({'Event': {'System': {'EventID': 1}}}, False)
    elif kind == 'sysmon_json':
        detection = detector._classify_json_event({'Event': {'System': {
            'Channel': 'Microsoft-Windows-Sysmon/Operational', 'EventID': 1,
        }}}, False)
    elif kind == 'evtx':
        source = tmp_path / 'events.evtx'
        source.write_bytes(b'ElfFile\x00' + b'\x00' * 8)
        detection = detector.detect(source)
    elif kind == 'xml':
        detection = detector._check_xml('<Event><System><EventID>1</EventID></System></Event>')
    else:
        detection = detector._check_evtxtract('Found at offset 0\nRecord number 1\n<Event><System/></Event>')
    assert detection is not None
    config = write_json(tmp_path / 'config.json', {
        'mappings': {
            'SystemTime': 'Recorded_At', 'UtcTime': 'Recorded_At',
            'Event.System.TimeCreated.#attributes.SystemTime': 'SystemTime',
            'Event.EventData.UtcTime': 'UtcTime',
        },
    })
    args = Namespace(timefield='SystemTime')
    _apply_detection_result(args, detection, logging.getLogger(__name__), json.loads(config.read_text()))
    processor = StreamingEventProcessor(str(config), Namespace(json_input=True))
    flattened = processor._flatten_event({'Event': {
        'System': {'TimeCreated': {'#attributes': {'SystemTime': '2026-01-01T00:00:00Z'}}},
        'EventData': {'UtcTime': '2026-01-01T00:00:00Z'},
    }}, 'source')
    assert args.timefield == ('UtcTime' if kind == 'sysmon_json' else 'SystemTime')
    assert flattened[args.timefield] == '2026-01-01T00:00:00Z'


@pytest.mark.parametrize('event,expected', [
    ({'logged_at': '2026-01-01T00:00:00Z'}, 'Recorded_At'),
    ({'outer': {'logged_at': '2026-01-01T00:00:00Z'}}, 'loggedat'),
    ({'outer': {'logged_at': '2026-01-01T00:00:00Z'},
      'logged_at': 'recorded on 2026-01-01T00:00:00Z'}, 'loggedat'),
])
def test_regex_timestamp_maps_only_a_confirmed_raw_field(tmp_path, event, expected):
    config = write_json(tmp_path / 'config.json', {'mappings': {'logged_at': 'Recorded_At'}})
    source = write_json(tmp_path / 'events.json', event)
    detection = LogTypeDetector().detect(source)
    args = Namespace(timefield='SystemTime')
    _apply_detection_result(args, detection, logging.getLogger(__name__), json.loads(config.read_text()))
    processor = StreamingEventProcessor(str(config), Namespace(json_input=True))
    flattened = processor._flatten_event(event, 'source')
    assert args.timefield == expected
    assert flattened[expected] == '2026-01-01T00:00:00Z'


@pytest.mark.parametrize('event,raw,expected', [
    ({'Channel': 'Security', 'EventID': 1,
      'TimeCreated': {'SystemTime': '2026-01-01T00:00:00Z'}}, 'SystemTime', 'SystemTime'),
    ({'Channel': 'Microsoft-Windows-Sysmon/Operational', 'EventID': 1,
      'EventData': {'UtcTime': '2026-01-01T00:00:00Z'}}, 'UtcTime', 'UtcTime'),
    ({'event': {'module': 'winlogbeat'},
      'outer': {'@timestamp': '2026-01-01T00:00:00Z'}}, '@timestamp', 'timestamp'),
    ({'event': {'module': 'winlogbeat'}, 'winlog': {'channel': 'Security'},
      'outer': {'@timestamp': '2026-01-01T00:00:00Z'}}, '@timestamp', 'timestamp'),
    ({'type': 'SYSCALL', 'outer': {'timestamp': '2026-01-01T00:00:00Z'}}, 'timestamp', 'timestamp'),
])
def test_inferred_json_timestamp_ignores_unrelated_top_level_mapping(tmp_path, event, raw, expected):
    config = write_json(tmp_path / 'config.json', {'mappings': {raw: 'Recorded_At'}})
    source = write_json(tmp_path / 'events.json', event)
    detection = LogTypeDetector().detect(source)
    args = Namespace(timefield='SystemTime')
    _apply_detection_result(args, detection, logging.getLogger(__name__), json.loads(config.read_text()))
    processor = StreamingEventProcessor(str(config), Namespace(json_input=True))
    flattened = processor._flatten_event(event, 'source')
    assert args.timefield == expected
    assert flattened[args.timefield] == '2026-01-01T00:00:00Z'


class TestArchivePasswordChannels:
    """The archive password can reach Zircolite without going through argv.

    argv is readable by every local user through /proc/<pid>/cmdline and
    ps, so --archive-password stays for compatibility but warns, and a
    prompt and an environment variable are offered instead.
    """

    @staticmethod
    def _args(**overrides):
        values = {"archive_password": None, "ask_archive_password": False}
        values.update(overrides)
        return argparse.Namespace(**values)

    @staticmethod
    def _logger():
        import logging
        from unittest.mock import MagicMock
        return MagicMock(spec=logging.Logger)

    def test_argv_password_is_used_and_warned_about(self, monkeypatch):
        monkeypatch.delenv(zircolite_script.ARCHIVE_PASSWORD_ENV, raising=False)
        args, logger = self._args(archive_password="pw"), self._logger()

        zircolite_script.resolve_archive_password(args, logger)

        assert args.archive_password == "pw"
        assert args.archive_unlock_channel == "argv"
        assert "process list" in logger.warning.call_args[0][0]

    def test_environment_variable_is_used_without_warning(self, monkeypatch):
        monkeypatch.setenv(zircolite_script.ARCHIVE_PASSWORD_ENV, "from-env")
        args, logger = self._args(), self._logger()

        zircolite_script.resolve_archive_password(args, logger)

        assert args.archive_password == "from-env"
        assert args.archive_unlock_channel == "env"
        assert not logger.warning.called

    def test_prompt_is_used_and_beats_the_environment(self, monkeypatch):
        import getpass

        monkeypatch.setenv(zircolite_script.ARCHIVE_PASSWORD_ENV, "from-env")
        prompts = []

        def fake_getpass(prompt=""):
            prompts.append(prompt)
            return "typed"

        monkeypatch.setattr(getpass, "getpass", fake_getpass)
        args, logger = self._args(ask_archive_password=True), self._logger()

        zircolite_script.resolve_archive_password(args, logger)

        assert args.archive_password == "typed"
        assert args.archive_unlock_channel == "prompt"
        assert len(prompts) == 1
        assert not logger.warning.called

    def test_empty_prompt_answer_means_no_password(self, monkeypatch):
        import getpass

        monkeypatch.delenv(zircolite_script.ARCHIVE_PASSWORD_ENV, raising=False)
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": "")
        args = self._args(ask_archive_password=True)

        zircolite_script.resolve_archive_password(args, self._logger())

        assert args.archive_password is None

    def test_argv_beats_the_environment(self, monkeypatch):
        monkeypatch.setenv(zircolite_script.ARCHIVE_PASSWORD_ENV, "from-env")
        args = self._args(archive_password="pw")

        zircolite_script.resolve_archive_password(args, self._logger())

        assert args.archive_password == "pw"

    def test_nothing_given_leaves_no_password(self, monkeypatch):
        monkeypatch.delenv(zircolite_script.ARCHIVE_PASSWORD_ENV, raising=False)
        args = self._args()

        zircolite_script.resolve_archive_password(args, self._logger())

        assert args.archive_password is None

    def test_password_flag_and_prompt_flag_are_exclusive(self):
        with pytest.raises(SystemExit), patch('sys.argv', [
            'zircolite.py', '--archive-password', 'pw', '--ask-archive-password',
        ]):
            zircolite_script.parse_arguments()

    def test_prompt_flag_parses(self):
        with patch('sys.argv', ['zircolite.py', '--ask-archive-password']):
            args = zircolite_script.parse_arguments()
        assert args.ask_archive_password is True
        assert args.archive_password is None

    def test_db_input_does_not_blame_a_flag_for_an_environment_password(self):
        logger = self._logger()
        args = argparse.Namespace(
            unified_db=False, no_auto_mode=False, no_parallel=False,
            add_index=[], remove_index=[],
            keepflat=False, dbfile=None, strict=False,
            archive_password="from-env", archive_unlock_channel="env",
            no_event_filter=False, logs_encoding=None,
            after=None, before=None,
        )

        zircolite_script._warn_ignored_db_flags(args, logger)

        assert not logger.warning.called


class TestEmptyValueRuleWarning:
    RULES: ClassVar[list[dict]] = [
        {"title": "empty parent", "rule": ["SELECT * FROM logs WHERE ParentCommandLine=''"]},
        {"title": "user exists", "rule": ["SELECT * FROM logs WHERE User IS NOT NULL"]},
        {"title": "plain", "rule": ["SELECT * FROM logs WHERE Image LIKE '%a.exe'"]},
        {"title": "burst", "correlation": True, "rule": ["SELECT * FROM logs WHERE X=''"]},
    ]

    def _warnings(self, caplog, field_config, rules):
        logger = logging.getLogger("empty-values")
        with caplog.at_level(logging.WARNING, logger="empty-values"):
            zircolite_script._warn_empty_value_rules(field_config, rules, "old.yaml", logger)
        return caplog.records

    def test_warns_once_naming_the_rules(self, caplog):
        records = self._warnings(caplog, {"useless": [None, ""]}, self.RULES)
        assert len(records) == 1
        assert "2 rule(s)" in caplog.text
        # Filters on '' over-match rather than miss, so "cannot match" would be wrong for them.
        assert "may evaluate empty fields differently than written" in caplog.text
        assert "a filter on '' stops excluding" in caplog.text
        assert "empty parent" in caplog.text and "user exists" in caplog.text
        assert "burst" not in caplog.text and "plain" not in caplog.text

    @pytest.mark.parametrize("field_config", [None, {"useless": [None]}, {"useless": []}])
    def test_silent_unless_the_config_drops_empty_values(self, caplog, field_config):
        assert not self._warnings(caplog, field_config, self.RULES)

    def test_silent_when_no_rule_is_affected(self, caplog):
        assert not self._warnings(caplog, {"useless": [None, ""]}, self.RULES[2:])

    @pytest.mark.parametrize(("count", "hinted"), [(3, False), (4, True)])
    def test_points_to_the_full_list_when_it_names_only_some(self, caplog, count, hinted):
        rules = [{"title": f"empty {i}", "rule": [f"SELECT * FROM logs WHERE F{i}=''"]} for i in range(count)]
        self._warnings(caplog, {"useless": [None, ""]}, rules)
        assert (f"(--debug writes all {count} to the log file)" in caplog.text) is hinted


class TestDetectedTimeFieldAnnouncement:
    """The detected time field is announced when the run uses it, and only then."""

    def _run(self, tmp_path, *options):
        events = tmp_path / "events.json"
        events.write_text('{"logged_at": "2024-01-01T10:00:00Z", "Recorded": "2024-01-01T10:00:00Z", "EventID": 1}\n')
        with patch('sys.argv', ['zircolite.py', '-e', str(events),
                                '-r', str(FIXTURES_DIR / "sample_ruleset.json"),
                                '-o', str(tmp_path / "out.json"), *get_log_arg(tmp_path), *options]):
            zircolite_script.main()
        return (tmp_path / "test.log").read_text(encoding="utf-8")

    def test_detected_time_field_is_announced_when_it_is_used(self, tmp_path):
        assert "Auto-detected timestamp field" in self._run(tmp_path)

    def test_detected_time_field_is_not_announced_when_timefield_is_given(self, tmp_path):
        log = self._run(tmp_path, "--timefield", "Recorded")

        assert "Auto-detected log type" in log
        assert "Auto-detected timestamp field" not in log


class TestKeepflatFile:
    """--keepflat names its file when given one, and keeps the generated name otherwise."""

    RULES = ({'title': 'all', 'rule': ['SELECT * FROM logs']},)

    def _inputs(self, tmp_path, files=1, events=3):
        inputs = tmp_path / 'inputs'
        inputs.mkdir()
        for index in range(files):
            (inputs / f'events{index}.json').write_text(
                ''.join(json.dumps({'EventID': 1, 'Value': f'{index}-{n}'}) + '\n' for n in range(events)))
        (tmp_path / 'rules.json').write_text(json.dumps(self.RULES))
        return inputs

    def _run(self, tmp_path, source, *options):
        return subprocess.run(
            [sys.executable, str(ROOT / 'zircolite.py'), '-e', str(source), '--json-input',
             '-r', str(tmp_path / 'rules.json'), '-l', str(tmp_path / 'run.log'), '--quiet', *map(str, options)],
            cwd=tmp_path, capture_output=True, text=True, timeout=120,
        )

    @staticmethod
    def _generated(tmp_path):
        return sorted(tmp_path.glob('flattened_events_*.json'))

    def test_keepflat_takes_a_file(self, tmp_path):
        inputs = self._inputs(tmp_path)
        (tmp_path / 'out').mkdir()
        flat = tmp_path / 'out' / 'flat.jsonl'

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat', flat)

        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert [json.loads(line)['Value'] for line in flat.read_text().splitlines()] == ['0-0', '0-1', '0-2']
        assert not self._generated(tmp_path)

    def test_bare_keepflat_keeps_the_generated_name(self, tmp_path):
        inputs = self._inputs(tmp_path)

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat')

        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert len(self._generated(tmp_path)) == 1

    def test_keepflat_before_another_option_is_bare(self, tmp_path):
        inputs = self._inputs(tmp_path)

        completed = self._run(tmp_path, inputs, '--keepflat', '-o', tmp_path / 'd.json')

        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert len(self._generated(tmp_path)) == 1
        assert json.loads((tmp_path / 'd.json').read_text())[0]['count'] == 3

    def test_keepflat_file_holds_every_part_of_a_process_run(self, tmp_path):
        inputs = self._inputs(tmp_path, files=3, events=40)
        flat = tmp_path / 'flat.jsonl'

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat', flat,
                              '--executor', 'process', '--parallel-workers', 2)

        assert completed.returncode == 0, completed.stdout + completed.stderr
        values = sorted(json.loads(line)['Value'] for line in flat.read_text().splitlines())
        assert values == sorted(f'{index}-{n}' for index in range(3) for n in range(40))

    def test_keepflat_replaces_an_existing_file(self, tmp_path):
        inputs = self._inputs(tmp_path)
        flat = tmp_path / 'flat.jsonl'
        flat.write_text('left over from another run\n')

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat', flat)

        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert len(flat.read_text().splitlines()) == 3 and 'left over' not in flat.read_text()

    @pytest.mark.parametrize('target', ['input_file', 'ruleset', 'outfile', 'inside_input_dir', 'missing_dir', 'dash'])
    def test_keepflat_path_conflict_exits_2(self, tmp_path, target):
        inputs = self._inputs(tmp_path)
        source = inputs / 'events0.json' if target == 'input_file' else inputs
        flat = {
            'input_file': inputs / 'events0.json',
            'ruleset': tmp_path / 'rules.json',
            'outfile': tmp_path / 'd.json',
            'inside_input_dir': inputs / 'flat.jsonl',
            'missing_dir': tmp_path / 'nowhere' / 'flat.jsonl',
            'dash': '-',
        }[target]
        before = (tmp_path / 'rules.json').read_bytes()

        completed = self._run(tmp_path, source, '-o', tmp_path / 'd.json', '--keepflat', flat)

        assert completed.returncode == 2, completed.stdout + completed.stderr
        assert 'Invalid Output Path' in completed.stdout + completed.stderr
        assert (tmp_path / 'rules.json').read_bytes() == before

    def test_keepflat_naming_a_template_leaves_it_untouched(self, tmp_path):
        inputs = self._inputs(tmp_path)
        template = tmp_path / 'export.tmpl'
        template.write_bytes((ROOT / 'templates' / 'exportForSplunk.tmpl').read_bytes())
        before = template.read_bytes()

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat', template,
                              '--template', template, '--templateOutput', tmp_path / 'splunk.json')

        assert completed.returncode == 2, completed.stdout + completed.stderr
        assert template.read_bytes() == before

    def test_keepflat_naming_a_hard_link_of_the_ruleset_leaves_it_untouched(self, tmp_path):
        inputs = self._inputs(tmp_path)
        before = (tmp_path / 'rules.json').read_bytes()
        os.link(tmp_path / 'rules.json', tmp_path / 'other-name.json')

        completed = self._run(tmp_path, inputs, '-o', tmp_path / 'd.json', '--keepflat', tmp_path / 'other-name.json')

        assert completed.returncode == 2, completed.stdout + completed.stderr
        assert (tmp_path / 'rules.json').read_bytes() == before


class TestOutputsCannotReplaceTheRuleset:
    """The detections file and a template output are refused when they name the ruleset."""

    def _run(self, tmp_path, *options):
        events = tmp_path / 'events.json'
        events.write_text(json.dumps({'EventID': 1, 'Value': 'x'}) + '\n')
        rules = tmp_path / 'rules.json'
        rules.write_text(json.dumps([{'title': 'all', 'rule': ['SELECT * FROM logs']}]))
        before = rules.read_bytes()
        completed = subprocess.run(
            [sys.executable, str(ROOT / 'zircolite.py'), '-e', str(events), '--json-input', '-r', str(rules),
             '-l', str(tmp_path / 'run.log'), '--quiet', *map(str, options)],
            cwd=tmp_path, capture_output=True, text=True, timeout=120,
        )
        return completed, rules.read_bytes() == before

    def test_detections_file_naming_the_ruleset_is_refused(self, tmp_path):
        completed, untouched = self._run(tmp_path, '-o', tmp_path / 'rules.json')

        assert completed.returncode == 2, completed.stdout + completed.stderr
        assert 'Invalid Output Path' in completed.stdout + completed.stderr
        assert untouched

    def test_template_output_naming_the_ruleset_is_refused(self, tmp_path):
        completed, untouched = self._run(
            tmp_path, '-o', tmp_path / 'd.json',
            '--template', ROOT / 'templates' / 'exportForSplunk.tmpl', '--templateOutput', tmp_path / 'rules.json')

        assert completed.returncode == 2, completed.stdout + completed.stderr
        assert untouched

    def test_detections_file_beside_the_ruleset_is_written(self, tmp_path):
        completed, untouched = self._run(tmp_path, '-o', tmp_path / 'd.json')

        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert untouched and json.loads((tmp_path / 'd.json').read_text())[0]['count'] == 1


class TestTask4CliUxEnhancements:
    """Read-only info commands, log errors, fail-fast checks, .ext, and YAML override."""

    @pytest.mark.parametrize("flag", [["--version"], ["--version", "-q"], ["--transform-list"], ["--pipeline-list"]])
    def test_read_only_commands_succeed_in_read_only_cwd(self, tmp_path, flag):
        ro_dir = tmp_path / "readonly"
        ro_dir.mkdir()
        ro_dir.chmod(0o555)
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                pytest.skip("root ignores directory write permissions")
            result = subprocess.run(
                [sys.executable, str(ROOT / "zircolite.py"), *flag],
                cwd=ro_dir, capture_output=True, text=True, timeout=60,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert not (ro_dir / "zircolite.log").exists()
            if "--version" in flag:
                assert f"Zircolite - v{zircolite_script.__version__}" in result.stdout
        finally:
            ro_dir.chmod(0o755)

    def test_unwritable_log_file_shows_error_panel_and_exits_2(self, tmp_path):
        bad_log = tmp_path / "missing_dir" / "z.log"
        result = subprocess.run(
            [sys.executable, str(ROOT / "zircolite.py"), "-l", str(bad_log), "--ruleset", str(tmp_path / "r.json")],
            cwd=tmp_path, capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 2
        combined = result.stdout + result.stderr
        assert "Cannot Open Log File" in combined
        assert "Traceback" not in combined

    @pytest.mark.parametrize("extra_args,expected_code", [
        (["-r", "rules/rules_windows_merged.json"], 2),
        (["-e", "logs", "--after", "bad-date"], 1),
        (["-e", "logs", "--csv", "--csv-delimiter", "[["], 2),
    ])
    def test_trivial_cli_errors_fail_before_ruleset_handler(self, tmp_path, monkeypatch, extra_args, expected_code):
        monkeypatch.chdir(tmp_path)
        called = False

        def boom(*a, **kw):
            nonlocal called
            called = True
            raise AssertionError("RulesetHandler should not run on invalid CLI flags")

        with patch("zircolite.rules.RulesetHandler", side_effect=boom):
            with patch("sys.argv", ["zircolite.py", "-n", *extra_args]):
                with pytest.raises(SystemExit) as exc:
                    zircolite_script.main()

        assert exc.value.code == expected_code
        assert not called

    def test_fileext_with_leading_dot_discovers_files(self, tmp_path):
        events = tmp_path / "sample.json"
        events.write_text('{"EventID": 1}\n')
        args = Namespace(
            evtx=str(tmp_path), fileext=".json", file_pattern=None,
            no_recursion=False, select=None, avoid=None,
            json_input=False, json_array_input=False, db_input=False,
            sysmon_linux_input=False, auditd_input=False, xml_input=False,
            evtxtract_input=False, csv_input=False, _explicit={"fileext"},
        )
        found = zircolite_script.discover_files(args, logging.getLogger("test_dot_ext"))
        assert found == [events]

    def test_yaml_stale_input_path_allows_cli_override(self, tmp_path):
        events = tmp_path / "events.json"
        events.write_text('{"EventID": 1}\n')
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
        cfg = tmp_path / "cfg.yaml"
        cfg.write_text(f"input:\n  path: /nonexistent/old_logs\nrules:\n  rulesets:\n    - {rules}\n")
        result = subprocess.run(
            [
                sys.executable, str(ROOT / "zircolite.py"),
                "-Y", str(cfg), "-e", str(events), "--json-input",
                "-o", str(tmp_path / "out.json"), "-l", str(tmp_path / "run.log"), "-q",
            ],
            cwd=tmp_path, capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr


class TestBuildRuleCacheOption:
    """Tests for the --build-rule-cache CLI flag."""

    @staticmethod
    def _write_ruleset(path: Path, rules: list[dict]) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rules), encoding="utf-8")
        return path

    def test_flag_is_parsed_with_false_default(self):
        with patch("sys.argv", ["zircolite.py"]):
            assert zircolite_script.parse_arguments().build_rule_cache is False
        with patch("sys.argv", ["zircolite.py", "--build-rule-cache"]):
            assert zircolite_script.parse_arguments().build_rule_cache is True

    def test_default_seeds_bundled_rules_without_creating_log(self, tmp_path, monkeypatch):
        rules_dir = tmp_path / "rules"
        self._write_ruleset(
            rules_dir / "rules_sample.json",
            [{"title": "sample", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=4688"]}],
        )
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1
        assert not (tmp_path / "zircolite.log").exists()

    def test_empty_local_rules_dir_falls_back_to_shipped_rules(self, tmp_path, monkeypatch):
        work = tmp_path / "case"
        (work / "rules").mkdir(parents=True)
        shipped_rules = tmp_path / "shipped" / "rules"
        self._write_ruleset(
            shipped_rules / "rules_shipped.json",
            [{"title": "shipped", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(work)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))
        monkeypatch.setattr(zircolite_script, "bundled_path", lambda *parts: shipped_rules)

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1

    def test_explicit_json_ruleset_seeds_only_that_ruleset(self, tmp_path, monkeypatch):
        from zircolite import analysis_cache, prefilter, sqlscan

        query = "SELECT * FROM logs WHERE EventID=7045 AND Image LIKE '%svc.exe'"
        ruleset = self._write_ruleset(
            tmp_path / "custom.json",
            [{"title": "svc", "level": "high", "rule": [query]}],
        )
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(ruleset)]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1
        sqlscan.clear_scan_cache()
        prefilter.clear_prepared_rules()
        analysis_cache.enable(cache_dir)
        assert analysis_cache.warm([{"rule": [query]}]) is True

    def test_explicit_sigma_yaml_with_pipeline_seeds_converted_rules(self, tmp_path, monkeypatch):
        from zircolite import analysis_cache, prefilter, sqlscan
        from zircolite.rules import RulesetHandler

        sigma_dir = ROOT / "tests" / "fixtures" / "sigma"
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(sigma_dir), "-p", "sysmon"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1

        converted = RulesetHandler(
            zircolite_script.RulesetConfig(ruleset=[str(sigma_dir)], pipeline=[["sysmon"]])
        ).rulesets
        assert converted
        sqlscan.clear_scan_cache()
        prefilter.clear_prepared_rules()
        analysis_cache.enable(cache_dir)
        assert analysis_cache.warm(converted) is True

    def test_yaml_config_in_readonly_cwd_with_missing_input_and_save_ruleset(self, tmp_path, monkeypatch):
        sigma_dir = ROOT / "tests" / "fixtures" / "sigma"
        cache_dir = tmp_path / "cache"
        ro_cwd = tmp_path / "readonly"
        ro_cwd.mkdir()
        cfg = tmp_path / "scan.yaml"
        cfg.write_text(
            f"input:\n  path: /nonexistent/logs\n"
            f"rules:\n  rulesets:\n    - {sigma_dir}\n"
            f"  pipelines:\n    - sysmon\n"
            f"  save_ruleset: true\n",
            encoding="utf-8",
        )
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))
        monkeypatch.chdir(ro_cwd)
        if os.name != "nt":
            ro_cwd.chmod(0o555)
        try:
            with patch("sys.argv", ["zircolite.py", "-Y", str(cfg), "--build-rule-cache"]):
                with pytest.raises(SystemExit) as exc:
                    zircolite_script.main()
        finally:
            if os.name != "nt":
                ro_cwd.chmod(0o755)

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1
        assert list(ro_cwd.iterdir()) == []

    def test_no_cache_env_exits_1(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("ZIRCOLITE_NO_CACHE", "1")
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 1

    def test_partial_load_failure_and_empty_selection_exit_1(self, tmp_path, monkeypatch):
        valid = self._write_ruleset(
            tmp_path / "valid.json",
            [{"title": "low rule", "level": "low", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(valid), str(tmp_path / "missing.json")]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()
        assert exc.value.code == 1
        assert not cache_dir.exists() or not list(cache_dir.glob("analysis-*.json"))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(valid), "--min-level", "critical"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()
        assert exc.value.code == 1
        assert not cache_dir.exists() or not list(cache_dir.glob("analysis-*.json"))

    def test_unknown_pipeline_and_invalid_tag_exit_2(self, tmp_path, monkeypatch, capsys):
        valid = self._write_ruleset(
            tmp_path / "valid.json",
            [{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        sigma_dir = ROOT / "tests" / "fixtures" / "sigma"
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(sigma_dir), "-p", "nonexistent_pipeline"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()
        assert exc.value.code == 2
        out = capsys.readouterr()
        assert "Unknown Pipeline" in (out.out + out.err)

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(valid), "--include-tag", "attack.t1059,attack.t1055"]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()
        assert exc.value.code == 2
        out = capsys.readouterr()
        assert "Invalid Rule Selection" in (out.out + out.err)

    def test_explicit_logfile_is_honored(self, tmp_path, monkeypatch):
        valid = self._write_ruleset(
            tmp_path / "valid.json",
            [{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        cache_dir = tmp_path / "cache"
        log_file = tmp_path / "seed.log"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(valid), "-l", str(log_file)]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert log_file.is_file()

    def test_explicit_ruleset_reseed_skips_sql_scanning_and_event_filter(self, tmp_path, monkeypatch):
        from zircolite import prefilter, sqlscan

        ruleset = self._write_ruleset(
            tmp_path / "custom.json",
            [{"title": "svc", "level": "high", "rule": [
                "SELECT * FROM logs WHERE Channel='Security' AND EventID=7045 AND Image LIKE '%svc.exe'"
            ]}],
        )
        cache_dir = tmp_path / "cache"
        log_file = tmp_path / "reseed.log"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(ruleset)]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()
        assert exc.value.code == 0

        sqlscan.clear_scan_cache()
        prefilter.clear_prepared_rules()
        monkeypatch.setattr(
            sqlscan, "iter_tokens",
            lambda sql: (_ for _ in ()).throw(AssertionError(f"lexed SQL on warm cache: {sql}")),
        )

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(ruleset), "-l", str(log_file)]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert "Event filter enabled" not in log_file.read_text(encoding="utf-8")

    def test_partial_load_failure_writes_no_cache_even_with_env_directory_set(self, tmp_path, monkeypatch):
        valid = self._write_ruleset(
            tmp_path / "valid.json",
            [{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))
        monkeypatch.setenv("ZIRCOLITE_ANALYSIS_CACHE", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-r", str(valid), str(tmp_path / "missing.json")]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 1
        assert not cache_dir.exists() or not list(cache_dir.glob("analysis-*.json"))

    def test_local_rules_dir_shadowing_shipped_rules_warns(self, tmp_path, monkeypatch):
        case_dir = tmp_path / "case"
        self._write_ruleset(
            case_dir / "rules" / "rules_local.json",
            [{"title": "local", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}],
        )
        cache_dir = tmp_path / "cache"
        log_file = tmp_path / "shadow.log"
        monkeypatch.chdir(case_dir)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "--build-rule-cache", "-l", str(log_file)]):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert "from the working directory instead of the shipped" in log_file.read_text(encoding="utf-8")


class TestUpdateRulesAutoSeed:
    """Tests for automatic rule-cache seeding after -U / --update-rules."""

    @staticmethod
    def _prepare_rules(tmp_path: Path) -> Path:
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "rules_test.json").write_text(
            json.dumps([{"title": "t", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]}]),
            encoding="utf-8",
        )
        return rules_dir

    def test_update_rules_seeds_cache_automatically(self, tmp_path, monkeypatch):
        rules_dir = self._prepare_rules(tmp_path)
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))

        with patch("sys.argv", ["zircolite.py", "-U", "-n"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=True):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert len(list(cache_dir.glob("analysis-*.json"))) == 1

    def test_update_rules_skips_seed_when_no_cache_set(self, tmp_path, monkeypatch):
        rules_dir = self._prepare_rules(tmp_path)
        cache_dir = tmp_path / "cache"
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("ZIRCOLITE_NO_CACHE", "1")
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(cache_dir))
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)

        with patch("sys.argv", ["zircolite.py", "-U", "-n"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=True):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert not cache_dir.exists()

        with patch("sys.argv", ["zircolite.py", "-U", "--build-rule-cache", "-n"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=True):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 1

    def test_update_rules_warns_without_failing_on_unwritable_cache(self, tmp_path, monkeypatch):
        rules_dir = self._prepare_rules(tmp_path)
        blocked = tmp_path / "blocked"
        blocked.write_bytes(b"")
        log_file = tmp_path / "update.log"
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.delenv("ZIRCOLITE_ANALYSIS_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(blocked))

        with patch("sys.argv", ["zircolite.py", "-U", "-l", str(log_file)]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=True):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 0
        assert "rule analysis cache" in log_file.read_text(encoding="utf-8").lower()

        with patch("sys.argv", ["zircolite.py", "-U", "--build-rule-cache", "-n"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=True):
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 1

    def test_failed_update_does_not_seed(self, tmp_path, monkeypatch):
        rules_dir = self._prepare_rules(tmp_path)
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
        monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(tmp_path / "cache"))

        with patch("sys.argv", ["zircolite.py", "-U", "-n"]), \
                patch("zircolite.rules.RulesUpdater._install_rules_dir", return_value=rules_dir), \
                patch("zircolite.rules.RulesUpdater.run", return_value=False), \
                patch("zircolite.analysis_cache.seed") as mock_seed:
            with pytest.raises(SystemExit) as exc:
                zircolite_script.main()

        assert exc.value.code == 1
        mock_seed.assert_not_called()

