"""
Tests for the RulesetHandler and RulesUpdater classes in zircolite/rules.py.
"""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest
import requests
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))

from datetime import UTC

from zircolite import ProcessingConfig, ZircoliteCore
from zircolite.config import RulesetConfig
from zircolite.rules import RulesetHandler, RulesUpdateError, RulesUpdater, UnknownPipelineError
from zircolite.sqlscan import column_refs, rebalance_sql

WORKSPACE_ROOT = Path(__file__).parent.parent


def test_compiled_ruleset_loads_without_sigma_or_http_client():
    script = """
import sys
import zircolite.cli  # noqa: F401
from zircolite import RulesetConfig, RulesetHandler
handler = RulesetHandler(RulesetConfig(ruleset=['tests/fixtures/sample_ruleset.json']))
assert handler.rulesets
assert 'sigma' not in sys.modules
assert 'requests' not in sys.modules
"""
    subprocess.run([sys.executable, "-c", script], cwd=WORKSPACE_ROOT, check=True)


@pytest.mark.parametrize("kind", ["json", "yaml-file", "yaml-directory"])
def test_ruleset_input_is_read_once(tmp_path, monkeypatch, kind):
    """Validation and conversion must share the bytes/documents they read."""
    import builtins

    path = tmp_path / ("rules.json" if kind == "json" else "rule.yml")
    if kind == "json":
        path.write_text(json.dumps([{"title": "Once", "rule": ["SELECT * FROM logs WHERE EventID=1"]}]))
    else:
        path.write_text("title: Once\nlogsource: {product: windows}\n"
                        "detection: {selection: {EventID: 1}, condition: selection}\n")
    original_open = builtins.open
    reads = []

    def counted_open(file, *args, **kwargs):
        if isinstance(file, (str, Path)) and Path(file) == path:
            reads.append(file)
        return original_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counted_open)
    source = tmp_path if kind == "yaml-directory" else path
    handler = RulesetHandler(RulesetConfig(ruleset=[str(source)]))
    assert [r["title"] for r in handler.rulesets] == ["Once"]
    assert len(reads) == 1


def test_sigma_loading_uses_safe_loader_with_python_fallback(tmp_path, monkeypatch):
    from zircolite import utils

    path = tmp_path / "rule.yml"
    path.write_text("title: Safe\nlogsource: {product: windows}\n"
                    "detection: {selection: {CommandLine: 'café <&>'}, condition: selection}\n")
    converted = RulesetHandler(RulesetConfig(ruleset=[str(path)])).rulesets
    monkeypatch.setattr(utils, "SafeLoader", yaml.SafeLoader)
    fallback = RulesetHandler(RulesetConfig(ruleset=[str(path)])).rulesets
    assert fallback == converted


class TestIsValidSigmaRule:
    """Tests for the is_valid_sigma_rule method."""

    def test_valid_sigma_rule(self, tmp_path, test_logger):
        """Test that a valid Sigma rule with all required fields is accepted."""
        valid_rule = tmp_path / "valid_rule.yml"
        valid_rule.write_text("""
title: Test Rule
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 1
    condition: selection
level: high
""")

        # Create handler with empty ruleset to test the method
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(valid_rule) is True

    def test_invalid_sigma_rule_missing_title(self, tmp_path, test_logger):
        """Test that a Sigma rule missing title is rejected."""
        invalid_rule = tmp_path / "missing_title.yml"
        invalid_rule.write_text("""
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
""")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_missing_logsource(self, tmp_path, test_logger):
        """Test that a Sigma rule missing logsource is rejected."""
        invalid_rule = tmp_path / "missing_logsource.yml"
        invalid_rule.write_text("""
title: Test Rule
detection:
    selection:
        EventID: 1
    condition: selection
""")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_missing_detection(self, tmp_path, test_logger):
        """Test that a Sigma rule missing detection is rejected."""
        invalid_rule = tmp_path / "missing_detection.yml"
        invalid_rule.write_text("""
title: Test Rule
logsource:
    product: windows
""")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_not_dict(self, tmp_path, test_logger):
        """Test that a YAML file that doesn't contain a dict is rejected."""
        invalid_rule = tmp_path / "not_dict.yml"
        invalid_rule.write_text("""
- item1
- item2
- item3
""")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_malformed_yaml(self, tmp_path, test_logger):
        """Test that a malformed YAML file is rejected."""
        invalid_rule = tmp_path / "malformed.yml"
        invalid_rule.write_text("""
title: Test Rule
logsource: [invalid
detection: }malformed
""")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_empty_file(self, tmp_path, test_logger):
        """Test that an empty YAML file is rejected."""
        invalid_rule = tmp_path / "empty.yml"
        invalid_rule.write_text("")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(invalid_rule) is False

    def test_invalid_sigma_rule_nonexistent_file(self, tmp_path, test_logger):
        """Test that a nonexistent file is rejected."""
        nonexistent = tmp_path / "nonexistent.yml"

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        assert handler.is_valid_sigma_rule(nonexistent) is False

    def test_is_valid_sigma_rule_exception_returns_false(self, tmp_path, test_logger):
        """is_valid_sigma_rule returns False on any Exception (e.g. read error)."""
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        with patch("builtins.open", side_effect=OSError("read error")):
            assert handler.is_valid_sigma_rule(tmp_path / "any.yml") is False

    def test_valid_correlation_rule_document(self, tmp_path, test_logger):
        """YAML containing only a Sigma correlation rule is accepted."""
        corr = tmp_path / "corr.yml"
        corr.write_text("""
title: Correlation Only
id: 11111111-1111-1111-1111-111111111111
correlation:
  type: event_count
  rules:
    - other_rule
  condition:
    gte: 10
level: high
""")
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger,
            )
        assert handler.is_valid_sigma_rule(corr) is True

    def test_valid_multi_document_standard_and_correlation(self, tmp_path, test_logger):
        """Multi-document YAML with base rule and correlation is accepted."""
        multi = tmp_path / "multi.yml"
        multi.write_text("""
---
title: Base Rule
name: base_ref
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
level: high
---
title: Correlation
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
correlation:
  type: event_count
  rules:
    - base_ref
  condition:
    gte: 2
level: high
""")
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger,
            )
        assert handler.is_valid_sigma_rule(multi) is True

    def test_is_yaml_accepts_multi_document_stream(self, tmp_path, test_logger):
        """is_yaml must accept multi-document YAML (safe_load fails on those)."""
        multi = tmp_path / "multi.yml"
        multi.write_text("""
---
a: 1
---
b: 2
""")
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger,
            )
        assert handler.is_yaml(multi) is True


class TestDuplicateRemovalBySqlQuery:
    """Tests for duplicate rule removal based on SQL query."""

    def test_removes_duplicates_with_same_sql_query(self, test_logger):
        """Test that rules with identical SQL queries are deduplicated."""
        # Mock ruleset with duplicate SQL queries but different titles
        mock_rules = [
            {
                "title": "Rule A",
                "id": "rule-a",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            },
            {
                "title": "Rule B",
                "id": "rule-b",
                "level": "medium",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]  # Same query
            },
            {
                "title": "Rule C",
                "id": "rule-c",
                "level": "low",
                "rule": ["SELECT * FROM logs WHERE EventID = 2"]  # Different query
            }
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # Should have 2 rules after deduplication (Rule A and Rule C)
        assert len(handler.rulesets) == 2
        # Verify both unique queries are present
        queries = [tuple(r['rule']) for r in handler.rulesets]
        assert ("SELECT * FROM logs WHERE EventID = 1",) in queries
        assert ("SELECT * FROM logs WHERE EventID = 2",) in queries

    def test_keeps_first_rule_when_duplicates_found(self, test_logger):
        """Test that the first rule is kept when duplicates are found."""
        mock_rules = [
            {
                "title": "First Rule",
                "id": "first",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            },
            {
                "title": "Second Rule",
                "id": "second",
                "level": "medium",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            }
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # Should keep the first rule (higher level wins after sorting)
        assert len(handler.rulesets) == 1
        assert handler.rulesets[0]['title'] == "First Rule"

    def test_handles_multiple_sql_queries_per_rule(self, test_logger):
        """Test deduplication with rules containing multiple SQL queries."""
        mock_rules = [
            {
                "title": "Rule A",
                "id": "rule-a",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1", "SELECT * FROM logs WHERE EventID = 2"]
            },
            {
                "title": "Rule B",
                "id": "rule-b",
                "level": "medium",
                "rule": ["SELECT * FROM logs WHERE EventID = 1", "SELECT * FROM logs WHERE EventID = 2"]  # Same
            },
            {
                "title": "Rule C",
                "id": "rule-c",
                "level": "low",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]  # Different (only one query)
            }
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # Should have 2 rules (A and C)
        assert len(handler.rulesets) == 2

    def test_handles_rules_without_rule_field(self, test_logger):
        """Test that rules without 'rule' field are skipped."""
        mock_rules = [
            {
                "title": "Rule A",
                "id": "rule-a",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            },
            {
                "title": "Malformed Rule",
                "id": "malformed",
                "level": "medium"
                # Missing 'rule' field
            }
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # Should only have 1 rule (the valid one)
        assert len(handler.rulesets) == 1
        assert handler.rulesets[0]['title'] == "Rule A"

    def test_no_duplicates_when_all_unique(self, test_logger):
        """Test that no rules are removed when all have unique queries."""
        mock_rules = [
            {
                "title": "Rule A",
                "id": "rule-a",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            },
            {
                "title": "Rule B",
                "id": "rule-b",
                "level": "medium",
                "rule": ["SELECT * FROM logs WHERE EventID = 2"]
            },
            {
                "title": "Rule C",
                "id": "rule-c",
                "level": "low",
                "rule": ["SELECT * FROM logs WHERE EventID = 3"]
            }
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # All 3 rules should be present
        assert len(handler.rulesets) == 3

    def test_event_filter_survives_a_correlation_rule_naming_its_channel(
        self, test_logger
    ):
        """A correlation rule whose SQL names its channel must not disable filtering."""
        mock_rules = [
            {
                "title": "Base",
                "rule": [
                    "SELECT * FROM logs WHERE Channel='Security' AND EventID=4625"
                ],
                "level": "high",
                "channel": ["Security"],
                "eventid": [4625],
            },
            {
                "title": "Correlation",
                "rule": [
                    "SELECT u, COUNT(*) AS c FROM (SELECT * FROM logs WHERE "
                    "Channel='Security' AND EventID=4625) AS subquery "
                    "GROUP BY u HAVING c >= 5"
                ],
                "level": "high",
                "correlation": True,
            },
        ]
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger,
            )
        assert handler.event_filter is not None
        assert handler.event_filter.is_enabled is True


class TestRulesetSortingByLevel:
    """Tests for ruleset sorting by severity level."""

    def test_sorts_by_level_critical_first(self, test_logger):
        """Test that rules are sorted with critical level first."""
        mock_rules = [
            {"title": "Low Rule", "level": "low", "rule": ["SELECT 1"]},
            {"title": "Critical Rule", "level": "critical", "rule": ["SELECT 2"]},
            {"title": "High Rule", "level": "high", "rule": ["SELECT 3"]},
            {"title": "Medium Rule", "level": "medium", "rule": ["SELECT 4"]},
            {"title": "Info Rule", "level": "informational", "rule": ["SELECT 5"]},
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        levels = [r['level'] for r in handler.rulesets]
        assert levels == ["critical", "high", "medium", "low", "informational"]

    def test_handles_missing_level(self, test_logger):
        """Test that rules without level are sorted last."""
        mock_rules = [
            {"title": "No Level Rule", "rule": ["SELECT 1"]},
            {"title": "Critical Rule", "level": "critical", "rule": ["SELECT 2"]},
        ]

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[mock_rules]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )

        # Critical should be first, no-level last
        assert handler.rulesets[0]['level'] == "critical"
        assert handler.rulesets[1].get('level') is None


class TestRulesetJsonParsing:
    """Tests for JSON ruleset parsing."""

    def test_loads_valid_json_ruleset(self, tmp_path, test_logger):
        """Test loading a valid JSON ruleset file."""
        ruleset_file = tmp_path / "test_ruleset.json"
        ruleset_data = [
            {
                "title": "Test Rule",
                "id": "test-001",
                "level": "high",
                "rule": ["SELECT * FROM logs WHERE EventID = 1"]
            }
        ]
        ruleset_file.write_text(json.dumps(ruleset_data))

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(ruleset_file)]),
            logger=test_logger
        )

        assert len(handler.rulesets) == 1
        assert handler.rulesets[0]['title'] == "Test Rule"

    def test_handles_empty_ruleset_file(self, tmp_path, test_logger):
        """Test handling of empty ruleset file."""
        ruleset_file = tmp_path / "empty_ruleset.json"
        ruleset_file.write_text("[]")

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(ruleset_file)]),
            logger=test_logger
        )

        assert len(handler.rulesets) == 0


@pytest.mark.requires_sigma
class TestSigmaRulesToRulesetBranches:
    """Tests for sigma_rules_to_ruleset code paths (directory, skipped invalid, saveRuleset)."""

    def test_sigma_rules_to_ruleset_directory_and_skipped_invalid(self, tmp_path, test_logger):
        """sigma_rules_to_ruleset with a directory and mixed valid/invalid YAML hits dir branch and skipped count."""
        sigma_dir = tmp_path / "sigma_rules"
        sigma_dir.mkdir()
        (sigma_dir / "valid.yml").write_text("""
title: Valid Rule
id: 5fce3e2a-5b3d-4c8e-9a1b-2c3d4e5f6a7b
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 1
    condition: selection
level: high
""")
        (sigma_dir / "invalid_no_detection.yml").write_text("""
title: No detection
logsource:
    product: windows
""")
        with patch.object(test_logger, "debug") as mock_debug:
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(
                    ruleset=[str(sigma_dir)],
                    pipeline=[["sysmon"]],
                ),
                logger=test_logger,
            )
        assert len(handler.rulesets) >= 1
        # Should have logged skipped invalid if invalid_no_detection was skipped
        debug_calls = " ".join(str(c) for c in mock_debug.call_args_list)
        assert "invalid" in debug_calls.lower() or "Skipped" in debug_calls or len(handler.rulesets) == 1

    def test_sigma_rules_to_ruleset_save_ruleset_writes_file(self, tmp_path, test_logger):
        """When save_ruleset is True, sigma_rules_to_ruleset writes a JSON file."""
        sigma_dir = tmp_path / "sigma"
        sigma_dir.mkdir()
        (sigma_dir / "one.yml").write_text("""
title: One
id: a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d
logsource: { product: windows, service: sysmon }
detection:
    selection: { EventID: 1 }
    condition: selection
level: high
""")
        import os
        old_cwd = os.getcwd()
        os.chdir(str(tmp_path))
        try:
            with patch.object(test_logger, "info"):
                handler = RulesetHandler(
                    ruleset_config=RulesetConfig(
                        ruleset=[str(sigma_dir)],
                        pipeline=[["sysmon"]],
                        save_ruleset=True,
                    ),
                    logger=test_logger,
                )
            assert len(handler.rulesets) >= 1
            saved = list(tmp_path.glob("ruleset-*.json"))
            assert len(saved) >= 1
            content = saved[0].read_text()
            assert "One" in content or "rule" in content.lower()
        finally:
            os.chdir(old_cwd)

    def test_sigma_rules_to_ruleset_conversion_errors_in_summary(self, tmp_path, test_logger):
        """When some rules fail to convert, summary includes 'X failed' (covers conversion_errors branch)."""
        sigma_dir = tmp_path / "sigma"
        sigma_dir.mkdir()
        for i in range(2):
            (sigma_dir / f"r{i}.yml").write_text(f"""
title: Rule {i}
id: a1b2c3d4-e5f6-4a5b-8c9d-00000000000{i}
logsource: {{ product: windows, service: sysmon }}
detection:
    selection: {{ EventID: {i + 1} }}
    condition: selection
level: high
""")
        with patch.object(test_logger, "info") as mock_info:
            with patch.object(RulesetHandler, "convert_sigma_rules", side_effect=[{"rule": ["SELECT 1"], "level": "high"}, None]):
                handler = RulesetHandler(
                    ruleset_config=RulesetConfig(
                        ruleset=[str(sigma_dir)],
                        pipeline=[["sysmon"]],
                    ),
                    logger=test_logger,
                )
        assert len(handler.rulesets) == 1
        info_calls = " ".join(str(c) for c in mock_info.call_args_list)
        assert "failed" in info_calls

    def test_rules_that_fail_conversion_are_named_in_a_warning(self, tmp_path, test_logger):
        sigma_dir = tmp_path / "sigma"
        sigma_dir.mkdir()
        (sigma_dir / "good.yml").write_text("""
title: Good
id: a1b2c3d4-e5f6-4a5b-8c9d-000000000100
logsource: { product: windows, service: sysmon }
detection:
    selection: { EventID: 1 }
    condition: selection
level: high
""")
        for i in range(4):
            (sigma_dir / f"broken{i}.yml").write_text(f"""
title: Broken {i}
id: a1b2c3d4-e5f6-4a5b-8c9d-00000000020{i}
logsource: {{ product: windows, service: sysmon }}
detection:
    selection: {{ EventID: {i + 1} }}
    condition: selection and missing
level: high
""")

        with patch.object(test_logger, "warning") as warning:
            handler = RulesetHandler(ruleset_config=RulesetConfig(ruleset=[str(sigma_dir)]), logger=test_logger)

        assert [rule["title"] for rule in handler.rulesets] == ["Good"]
        named = [str(call.args[0]) for call in warning.call_args_list if "could not be converted" in str(call.args[0])]
        assert len(named) == 1
        assert "4 rule(s) could not be converted" in named[0]
        assert sum(f"Broken {i}" in named[0] for i in range(4)) == 3
        assert "..." in named[0]


@pytest.mark.requires_sigma
class TestSigmaListCondition:
    """A Sigma `condition:` may be a YAML list, which converts to several queries."""

    RULE = """
title: Two conditions
id: cccccccc-cccc-cccc-cccc-cccccccccccc
logsource:
  product: windows
  service: security
detection:
  selection_a:
    EventID: 4624
  selection_b:
    EventID: 4688
  condition:
    - selection_a
    - selection_b
level: high
"""

    def test_every_branch_of_a_list_condition_is_kept(self, tmp_path, test_logger):
        """pySigma returns one query per condition; dropping the tail loses detections.

        The Zircolite format is a list of SELECTs per rule and execute_rule ORs
        them, so the branches belong together in one rule rather than being
        thrown away.
        """
        rule_file = tmp_path / "multi.yml"
        rule_file.write_text(self.RULE)

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(rule_file)], pipeline=[]),
            logger=test_logger,
        )

        assert len(handler.rulesets) == 1
        queries = handler.rulesets[0]["rule"]
        joined = " ".join(queries)
        assert "4624" in joined, "the first condition must survive"
        assert "4688" in joined, (
            "the second condition was dropped, so those events are never detected"
        )

    def test_metadata_covers_every_branch(self, tmp_path, test_logger):
        """--save-ruleset wrote only the first branch's eventid list."""
        rule_file = tmp_path / "multi.yml"
        rule_file.write_text(self.RULE)

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(rule_file)], pipeline=[]),
            logger=test_logger,
        )

        assert sorted(handler.rulesets[0]["eventid"]) == [4624, 4688]

    def test_a_branch_without_a_value_frees_the_rule(self):
        merged = RulesetHandler._merge_converted_queries([
            {"rule": ["a"], "channel": ["Security"], "eventid": [4624]},
            {"rule": ["b"], "channel": ["System"], "eventid": []},
        ])

        assert merged["rule"] == ["a", "b"]
        assert merged["channel"] == ["Security", "System"]
        assert merged["eventid"] == []


@pytest.mark.requires_sigma
class TestSigmaMetadataLineBreaks:
    """pySigma deletes control characters from rule metadata, gluing lines together."""

    RULE = """
title: "Line\\nbreaks"
id: dddddddd-dddd-dddd-dddd-dddddddddddd
description: |
  First line.
  Second line.
falsepositives:
  - "Admin\\r\\ntools"
  - Plain
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
  condition: selection
level: high
"""

    def test_breaks_fold_to_single_spaces(self, tmp_path, test_logger):
        """Folded as Zircolite-Rules-v2 does, so native and published rules read alike."""
        rule_file = tmp_path / "breaks.yml"
        rule_file.write_text(self.RULE)

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(rule_file)], pipeline=[]),
            logger=test_logger,
        )

        rule = handler.rulesets[0]
        assert rule["description"] == "First line. Second line."
        assert rule["falsepositives"] == ["Admin tools", "Plain"]
        assert rule["title"] == "Line breaks"

    @pytest.mark.parametrize(("value", "folded"), [
        ("one\ntwo", "one two"),
        ("one  \r\n\t two", "one two"),
        ("\n edge \n", "edge"),
        ("one\u2028two\x85three", "one two three"),
        (["a\nb", "c"], ["a b", "c"]),
        (7, 7),
    ])
    def test_fold_breaks(self, value, folded):
        from zircolite.rules import fold_breaks

        assert fold_breaks(value) == folded


@pytest.mark.requires_sigma
class TestSigmaCorrelationConversion:
    """End-to-end conversion of multi-document Sigma rules with correlation."""

    def test_multi_doc_correlation_produces_zircolite_rule(self, tmp_path, test_logger):
        """Base + correlation in one YAML file converts to one correlation rule with SQL."""
        rules_yml = tmp_path / "rules.yml"
        rules_yml.write_text("""
---
title: Process Create
name: proc_create
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
level: high
---
title: Many process creates
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
correlation:
  type: event_count
  rules:
    - proc_create
  group-by:
    - Image
  timespan: 5m
  condition:
    gte: 3
level: high
""")
        handler = RulesetHandler(
            ruleset_config=RulesetConfig(
                ruleset=[str(rules_yml)],
                pipeline=[["sysmon"]],
            ),
            logger=test_logger,
        )
        assert len(handler.rulesets) == 1
        corr = handler.rulesets[0]
        assert corr.get("correlation") is True
        assert corr["result_type"] == "correlation"
        assert corr["correlation_plan"]["event_id_field"] == "row_id"
        assert "EventID" in corr["rule"][0]

    def test_correlation_event_count_plan_runs_through_the_core(self, tmp_path, test_logger, field_mappings_file):
        """The converted plan runs on a logs table and reports one alert per burst."""
        rules_yml = tmp_path / "rules.yml"
        rules_yml.write_text("""
---
title: Process Create
name: proc_create
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
level: high
---
title: Many process creates
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
correlation:
  type: event_count
  rules:
    - proc_create
  group-by:
    - Image
  timespan: 5m
  condition:
    gte: 3
level: high
""")
        handler = RulesetHandler(
            ruleset_config=RulesetConfig(
                ruleset=[str(rules_yml)],
                pipeline=[["sysmon"]],
            ),
            logger=test_logger,
        )
        core = ZircoliteCore(field_mappings_file, ProcessingConfig(no_output=True), logger=test_logger)
        try:
            core.create_db("SystemTime TEXT COLLATE NOCASE, Channel TEXT COLLATE NOCASE, EventID INTEGER, Image TEXT COLLATE NOCASE")
            core.insert_data_to_db([
                {"SystemTime": f"2026-01-01T00:00:0{i}Z", "Channel": "Microsoft-Windows-Sysmon/Operational",
                 "EventID": 1, "Image": "C:\\Windows\\System32\\cmd.exe"}
                for i in range(3)
            ])
            result = core.execute_rule(handler.rulesets[0])
        finally:
            core.close()
        assert result["count"] == 1
        assert result["event_count"] == 3
        alert = result["matches"][0]
        # Group keys are folded to lower case; the evidence keeps the original
        assert alert["group_keys"] == {"Image": "c:\\windows\\system32\\cmd.exe"}
        assert alert["evidence"][0]["event"]["Image"] == "C:\\Windows\\System32\\cmd.exe"

    def test_temporal_correlation_uses_configured_time_field(self, tmp_path, test_logger):
        """Temporal correlation SQL references the time_field from RulesetConfig, not 'timestamp'."""
        rules_yml = tmp_path / "temporal.yml"
        rules_yml.write_text("""
---
title: Process Create
name: proc_create
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
level: high
---
title: Other Rule
name: other_rule
id: cccccccc-cccc-cccc-cccc-cccccccccccc
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 5
  condition: selection
level: high
---
title: Temporal test
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
correlation:
  type: temporal
  rules:
    - proc_create
    - other_rule
  group-by:
    - Image
  timespan: 5m
  condition:
    gte: 2
level: high
""")
        handler = RulesetHandler(
            ruleset_config=RulesetConfig(
                ruleset=[str(rules_yml)],
                pipeline=[["sysmon"]],
                time_field="UtcTime",
            ),
            logger=test_logger,
        )
        assert len(handler.rulesets) >= 1
        corr = [r for r in handler.rulesets if r.get("correlation")]
        assert len(corr) == 1
        sql = corr[0]["rule"][0]
        assert "UtcTime" in sql
        assert "UtcTime" in corr[0]["correlation_plan"]["required_fields"]["logs"]
        assert "timestamp" not in sql.lower().split("utctime")[0]

    def test_event_count_correlation_uses_custom_time_field(self, tmp_path, test_logger):
        """event_count correlation with non-default time_field propagates to backend."""
        rules_yml = tmp_path / "rules.yml"
        rules_yml.write_text("""
---
title: Process Create
name: proc_create
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
level: high
---
title: Many process creates
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
correlation:
  type: event_count
  rules:
    - proc_create
  group-by:
    - Image
  timespan: 5m
  condition:
    gte: 3
level: high
""")
        handler = RulesetHandler(
            ruleset_config=RulesetConfig(
                ruleset=[str(rules_yml)],
                pipeline=[["sysmon"]],
                time_field="SystemTime",
            ),
            logger=test_logger,
        )
        assert len(handler.rulesets) == 1
        assert handler.rulesets[0].get("correlation") is True

    def test_default_time_field_is_system_time(self, test_logger):
        """RulesetConfig defaults time_field to SystemTime."""
        cfg = RulesetConfig()
        assert cfg.time_field == "SystemTime"


@pytest.mark.requires_sigma
class TestPipelineOrderPreserved:
    """Tests that user-specified pipeline order is preserved when converting Sigma rules."""

    def test_resolve_called_with_pipeline_names_in_user_order(self, tmp_path, test_logger):
        """Resolve must be called with pipeline names in the same order as -p sysmon -p windows-logsources."""
        wmi_rule = tmp_path / "wmi_event_subscription.yml"
        wmi_rule.write_text("""
title: WMI Event Subscription
id: 0d7c7c2a-6a4e-4d0a-9a53-2f1d1b8f3c01
status: test
logsource:
    product: windows
    category: wmi_event
detection:
    selection:
        EventID: [19, 20, 21]
    condition: selection
level: medium
""")
        resolve_calls = []

        def capture_resolve(self_resolver, pipeline_specs, target=None):
            resolve_calls.append(list(pipeline_specs))
            from sigma.processing.pipeline import ProcessingPipeline
            return ProcessingPipeline(name="combined", priority=0, items=[])

        with patch(
            "sigma.processing.resolver.ProcessingPipelineResolver.resolve",
            capture_resolve,
        ):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(
                    ruleset=[str(wmi_rule)],
                    pipeline=[["sysmon"], ["windows-logsources"]],
                ),
                logger=test_logger,
            )

        assert len(resolve_calls) == 1, "resolve() should be called exactly once"
        names_passed = resolve_calls[0]
        assert isinstance(names_passed, list), "resolve() should be called with a list, not a dict"
        assert len(names_passed) == 2, "two pipelines should be passed"
        # User order is sysmon first, windows-logsources second
        assert names_passed[0] == handler.pipelines[0].name
        assert names_passed[1] == handler.pipelines[1].name

    def test_pipeline_priorities_restored_after_conversion(self, tmp_path, test_logger):
        """Pipeline priority values must be restored after sigma_rules_to_ruleset (no permanent mutation)."""
        wmi_rule = tmp_path / "wmi_event_subscription.yml"
        wmi_rule.write_text("""
title: WMI Event Subscription
id: test-wmi-002
status: test
logsource:
    product: windows
    category: wmi_event
detection:
    selection:
        EventID: 19
    condition: selection
level: medium
""")
        with patch(
            "sigma.processing.resolver.ProcessingPipelineResolver.resolve",
            lambda self_resolver, pipeline_specs, target=None: __import__(
                "sigma.processing.pipeline", fromlist=["ProcessingPipeline"]
            ).ProcessingPipeline(name="combined", priority=0, items=[]),
        ):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(
                    ruleset=[str(wmi_rule)],
                    pipeline=[["sysmon"], ["windows-logsources"]],
                ),
                logger=test_logger,
            )

        # Record the actual priorities that exist after construction (the restored values).
        # Each pipeline object has a .priority attribute set by pySigma during loading;
        # all we assert is that no two pipelines have been mutated to the same temporary value
        # and that priorities remain distinct from 0 (the sentinel used during conversion).
        for p in handler.pipelines:
            assert p.priority != 0, (
                f"Pipeline '{p.name}' priority was not restored after conversion "
                f"(still has the temporary sentinel value 0)"
            )

    PROCESS_CREATION = """
title: Cmd
id: 0d7c7c2a-6a4e-4d0a-9a53-2f1d1b8f3c03
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\cmd.exe'
    condition: selection
level: medium
"""

    @pytest.mark.parametrize(("pipelines", "channel"), [
        # sysmon (priority 5) runs before windows-logsources (10) either way
        ([["sysmon"], ["windows-logsources"]], "Microsoft-Windows-Sysmon/Operational"),
        ([["windows-logsources"], ["sysmon"]], "Microsoft-Windows-Sysmon/Operational"),
        # Both at priority 10: the command-line order decides, as documented
        ([["windows-audit"], ["windows-logsources"]], "Security"),
    ])
    def test_pipelines_run_by_priority_then_as_given(self, tmp_path, test_logger, pipelines, channel):
        """Applied out of order, windows-logsources finds no log source to add a Channel to."""
        rule = tmp_path / "cmd.yml"
        rule.write_text(self.PROCESS_CREATION)

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(rule)], pipeline=pipelines),
            logger=test_logger,
        )

        assert f"Channel='{channel}'" in handler.rulesets[0]["rule"][0]


class TestRulesUpdater:
    """Tests for RulesUpdater (download, unzip, checkIfNewerAndMove, clean, run)."""

    def test_download_mocked(self, test_logger, tmp_path):
        """Download writes file when requests.get is mocked."""
        mock_resp = MagicMock()
        mock_resp.headers.get.return_value = "100"
        mock_resp.iter_content.return_value = [b"x" * 50, b"y" * 50]

        with patch("requests.get", return_value=mock_resp):
            updater = RulesUpdater(logger=test_logger)
            updater.tempFile = str(tmp_path / "tmp-rules-abc.zip")
            updater.tmpDir = str(tmp_path / "tmp-rules-dir")
            updater.download()
            assert Path(updater.tempFile).exists()
            assert Path(updater.tempFile).stat().st_size == 100
            updater.clean()
            assert not Path(updater.tempFile).exists()

    def test_unzip_mocked(self, test_logger, tmp_path):
        """Unzip calls shutil.unpack_archive with temp file and dir."""
        zip_path = tmp_path / "rules.zip"
        zip_path.write_bytes(b"fake zip")
        dir_path = tmp_path / "out"
        dir_path.mkdir()

        updater = RulesUpdater(logger=test_logger)
        updater.tempFile = str(zip_path)
        updater.tmpDir = str(dir_path)
        with patch("zircolite.rules.shutil.unpack_archive") as mock_unpack:
            updater.unzip()
            mock_unpack.assert_called_once_with(str(zip_path), str(dir_path), "zip")

    def test_clean_removes_file_and_dir(self, test_logger, tmp_path):
        """Clean removes temp file and temp dir."""
        f = tmp_path / "tmp-rules-abc1.zip"
        d = tmp_path / "tmp-rules-xyz2"
        f.write_text("x")
        d.mkdir()

        updater = RulesUpdater(logger=test_logger)
        updater.tempFile = str(f)
        updater.tmpDir = str(d)
        updater.clean()

        assert not f.exists()
        assert not d.exists()

    def test_run_calls_clean_on_exception(self, test_logger):
        """Run calls clean in finally when download raises."""
        with patch.object(RulesUpdater, "download", side_effect=RuntimeError("network error")):
            with patch.object(RulesUpdater, "clean") as mock_clean:
                updater = RulesUpdater(logger=test_logger)
                updater.run()
                mock_clean.assert_called_once()

    @staticmethod
    def _release(tmp_path, files, *, manifest=True, statuses=None):
        """An unpacked branch archive: one top folder holding the repository."""
        import hashlib

        root = tmp_path / "unpacked" / "Zircolite-Rules-v2-main"
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        if manifest:
            artifacts = {
                name: hashlib.sha256(content.encode()).hexdigest()
                for name, content in files.items()
                if not name.startswith(("reports/", "tests/")) and name != "sources.json"
            }
            sources = {"sigmahq": {"artifacts": artifacts, "status": "current", "revision": "a" * 40}}
            for name, status in (statuses or {}).items():
                sources[name] = {"artifacts": {}, "status": status, "revision": "b" * 40,
                                 "last_success": "2026-09-01T00:00:00+00:00"}
            (root / "release-manifest.json").write_text(json.dumps({"schema_version": 1, "sources": sources}))
        return tmp_path / "unpacked"

    FILES: ClassVar[dict] = {
        "rules_windows_merged.json": '[{"title": "Merged"}]',
        "rules_tsale_windows_merged.json": '[{"title": "Community"}]',
        "experimental/rules_x_correlation.json": '[{"title": "Correlation"}]',
        "licenses/tsale.txt": "GPL",
        "provenance/tsale.json": "{}",
        "reports/tsale.json": "{}",
        "sources.json": "{}",
        "tests/fixture.json": "{}",
    }

    def _install(self, test_logger, tmp_path, unpacked, rules_dir=None):
        updater = RulesUpdater(logger=test_logger, rules_dir=rules_dir or tmp_path / "rules")
        updater.tmpDir = str(unpacked)
        updater.install()
        return updater

    def test_rulesets_licences_and_manifest_are_installed_nothing_else(self, test_logger, tmp_path):
        updater = self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))

        installed = sorted(p.relative_to(tmp_path / "rules").as_posix()
                           for p in (tmp_path / "rules").rglob("*") if p.is_file())
        assert installed == [
            "experimental/rules_x_correlation.json",
            "licenses/tsale.txt",
            "release-manifest.json",
            "rules_tsale_windows_merged.json",
            "rules_windows_merged.json",
        ]
        assert len(updater.updated_rulesets) == 5

    def test_the_manifest_is_installed_last_and_not_counted_as_a_ruleset(self, test_logger,
                                                                         tmp_path, caplog):
        """A release packaged from rules/ credits each ruleset's licence from it."""
        with caplog.at_level("INFO"):
            updater = self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))

        assert Path(updater.updated_rulesets[-1]).name == "release-manifest.json"
        assert "3 rulesets updated" in caplog.text
        manifest = json.loads((tmp_path / "rules" / "release-manifest.json").read_text())
        assert "rules_tsale_windows_merged.json" in manifest["sources"]["sigmahq"]["artifacts"]

    def test_a_newer_manifest_alone_is_not_a_ruleset_update(self, test_logger, tmp_path, caplog):
        self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))
        again = tmp_path / "again"
        again.mkdir()
        unpacked = self._release(again, self.FILES, statuses={"hayabusa": "stale"})

        with caplog.at_level("INFO"):
            updater = self._install(test_logger, again, unpacked, rules_dir=tmp_path / "rules")

        assert [Path(p).name for p in updater.updated_rulesets] == ["release-manifest.json"]
        assert "No newer rulesets" in caplog.text

    def test_a_ruleset_combining_several_sources_is_installed(self, test_logger, tmp_path):
        """rules_windows_all.json is listed under the manifest's aggregates, not a source."""
        import hashlib

        unpacked = self._release(tmp_path, self.FILES)
        root = unpacked / "Zircolite-Rules-v2-main"
        (root / "rules_windows_all.json").write_text("[]")
        manifest = json.loads((root / "release-manifest.json").read_text())
        manifest["aggregates"] = {"windows_all": {"status": "current", "artifacts": {
            "rules_windows_all.json": hashlib.sha256(b"[]").hexdigest()}}}
        (root / "release-manifest.json").write_text(json.dumps(manifest))

        updater = self._install(test_logger, tmp_path, unpacked)

        assert (tmp_path / "rules" / "rules_windows_all.json").is_file()
        assert len(updater.updated_rulesets) == 6

    def test_unchanged_files_are_left_alone(self, test_logger, tmp_path):
        self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))
        again = tmp_path / "again"
        again.mkdir()

        updater = self._install(test_logger, again, self._release(again, self.FILES), rules_dir=tmp_path / "rules")

        assert updater.updated_rulesets == []

    def test_a_file_that_differs_from_the_manifest_installs_nothing(self, test_logger, tmp_path):
        unpacked = self._release(tmp_path, self.FILES)
        (unpacked / "Zircolite-Rules-v2-main" / "rules_tsale_windows_merged.json").write_text("[]")

        with pytest.raises(RulesUpdateError, match="do not match"):
            self._install(test_logger, tmp_path, unpacked)
        assert not (tmp_path / "rules").exists() or not any((tmp_path / "rules").iterdir())

    def test_a_ruleset_the_manifest_does_not_name_installs_nothing(self, test_logger, tmp_path):
        unpacked = self._release(tmp_path, self.FILES)
        (unpacked / "Zircolite-Rules-v2-main" / "rules_extra.json").write_text("[]")

        with pytest.raises(RulesUpdateError, match=r"rules_extra\.json"):
            self._install(test_logger, tmp_path, unpacked)

    def test_a_listed_file_missing_from_the_archive_installs_nothing(self, test_logger, tmp_path):
        unpacked = self._release(tmp_path, self.FILES)
        (unpacked / "Zircolite-Rules-v2-main" / "licenses" / "tsale.txt").unlink()

        with pytest.raises(RulesUpdateError, match="missing"):
            self._install(test_logger, tmp_path, unpacked)

    def test_a_newer_manifest_asks_for_a_newer_zircolite(self, test_logger, tmp_path):
        unpacked = self._release(tmp_path, self.FILES)
        (unpacked / "Zircolite-Rules-v2-main" / "release-manifest.json").write_text('{"schema_version": 2}')

        with pytest.raises(RulesUpdateError, match="update Zircolite"):
            self._install(test_logger, tmp_path, unpacked)

    def test_stale_and_unavailable_sources_are_reported(self, test_logger, tmp_path, caplog):
        unpacked = self._release(tmp_path, self.FILES, statuses={"hayabusa": "stale", "joesecurity": "unavailable"})

        with caplog.at_level("WARNING"):
            self._install(test_logger, tmp_path, unpacked)

        assert "could not refresh 1 of its 3 sources" in caplog.text
        assert "hayabusa" in caplog.text and "bbbbbbbbbbbb" in caplog.text
        assert "(2026-09-01 00:00 UTC)" in caplog.text
        assert "no joesecurity rulesets have been published yet" in caplog.text

    def test_sources_failing_for_one_reason_are_reported_together(self, test_logger, tmp_path, caplog):
        """A rate-limited build marks every source stale; that is one notice, not one per source."""
        unpacked = self._release(tmp_path, self.FILES, statuses={"hayabusa": "stale", "tsale": "stale"})
        path = unpacked / "Zircolite-Rules-v2-main" / "release-manifest.json"
        manifest = json.loads(path.read_text())
        for name, source in manifest["sources"].items():
            source.update(status="stale", last_success="2026-09-01T00:00:00+00:00",
                          error=f"403 Client Error: rate limit exceeded for url: https://api.github.com/repos/{name}")
        path.write_text(json.dumps(manifest))

        with caplog.at_level("WARNING"):
            self._install(test_logger, tmp_path, unpacked)

        warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == 1
        assert "could not refresh any of its 3 sources (403 Client Error: rate limit exceeded)" in warnings[0]
        assert "api.github.com" not in warnings[0]
        assert all(name in warnings[0] for name in ("hayabusa", "sigmahq", "tsale"))

    def test_a_release_of_one_source_says_so(self, test_logger, tmp_path, caplog):
        unpacked = self._release(tmp_path, self.FILES)
        path = unpacked / "Zircolite-Rules-v2-main" / "release-manifest.json"
        manifest = json.loads(path.read_text())
        manifest["sources"]["sigmahq"]["status"] = "stale"
        path.write_text(json.dumps(manifest))

        with caplog.at_level("WARNING"):
            self._install(test_logger, tmp_path, unpacked)

        assert "could not refresh its only source" in caplog.text

    def test_sources_failing_for_different_reasons_each_give_theirs(self, test_logger, tmp_path, caplog):
        unpacked = self._release(tmp_path, self.FILES, statuses={"hayabusa": "stale", "tsale": "stale"})
        path = unpacked / "Zircolite-Rules-v2-main" / "release-manifest.json"
        manifest = json.loads(path.read_text())
        manifest["sources"]["hayabusa"]["error"] = "clone failed"
        manifest["sources"]["tsale"]["error"] = "3 unexpected failures; see reports/tsale.json"
        path.write_text(json.dumps(manifest))

        with caplog.at_level("WARNING"):
            self._install(test_logger, tmp_path, unpacked)

        lines = caplog.text.splitlines()
        assert any("hayabusa" in line and "clone failed" in line for line in lines)
        assert any("tsale" in line and "3 unexpected failures" in line for line in lines)

    def test_the_outcome_comes_before_the_upstream_notice(self, test_logger, tmp_path, caplog):
        """The stale notice read as the update's own failure when it came first."""
        self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))
        again = tmp_path / "again"
        again.mkdir()
        unpacked = self._release(again, self.FILES, statuses={"hayabusa": "stale"})

        with caplog.at_level("INFO"):
            self._install(test_logger, again, unpacked, rules_dir=tmp_path / "rules")

        messages = [r.getMessage() for r in caplog.records]
        outcome = next(i for i, m in enumerate(messages) if "No newer rulesets" in m)
        notice = next(i for i, m in enumerate(messages) if "could not refresh" in m)
        assert outcome < notice

    def test_updated_rulesets_are_counted(self, test_logger, tmp_path, caplog):
        with caplog.at_level("INFO"):
            self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))

        assert "3 rulesets updated" in caplog.text
        assert "No newer rulesets" not in caplog.text

    def test_a_licence_alone_is_not_reported_as_a_ruleset_update(self, test_logger, tmp_path, caplog):
        self._install(test_logger, tmp_path, self._release(tmp_path, self.FILES))
        (tmp_path / "rules" / "licenses" / "tsale.txt").write_text("older")
        again = tmp_path / "again"
        again.mkdir()

        with caplog.at_level("INFO"):
            updater = self._install(test_logger, again, self._release(again, self.FILES),
                                    rules_dir=tmp_path / "rules")

        assert [Path(p).name for p in updater.updated_rulesets] == ["tsale.txt"]
        assert "No newer rulesets" in caplog.text

    @pytest.mark.parametrize(("timestamp", "expected"), [
        ("2026-09-26T17:11:28+00:00", "1 hour ago (2026-09-26 17:11 UTC)"),
        ("2026-09-26T19:05:00Z", "1 minute ago (2026-09-26 19:05 UTC)"),
        ("2026-09-26T21:06:00+02:00", "less than a minute ago (2026-09-26 19:06 UTC)"),
        ("2026-09-04T19:06:00+00:00", "22 days ago (2026-09-04 19:06 UTC)"),
        ("yesterday", "yesterday"),
        (None, "at an unknown date"),
    ])
    def test_build_times_read_as_an_age(self, timestamp, expected):
        from datetime import datetime

        now = datetime(2026, 9, 26, 19, 6, 30, tzinfo=UTC)

        assert RulesUpdater._built(timestamp, now) == expected

    def test_a_release_without_a_manifest_installs_its_top_level_rulesets(self, test_logger, tmp_path, caplog):
        unpacked = self._release(tmp_path, self.FILES, manifest=False)

        with caplog.at_level("WARNING"):
            updater = self._install(test_logger, tmp_path, unpacked)

        assert sorted(Path(p).name for p in updater.updated_rulesets) == [
            "rules_tsale_windows_merged.json", "rules_windows_merged.json"]
        assert "unverified" in caplog.text

    def test_run_installs_from_a_downloaded_archive(self, test_logger, tmp_path):
        import shutil as _shutil

        unpacked = self._release(tmp_path, self.FILES)
        archive = _shutil.make_archive(str(tmp_path / "branch"), "zip", unpacked)
        updater = RulesUpdater(logger=test_logger, rules_dir=tmp_path / "rules")
        updater.tempFile = str(tmp_path / "download.zip")
        updater.tmpDir = str(tmp_path / "extracted")

        with patch.object(RulesUpdater, "download", lambda self: _shutil.copy(archive, self.tempFile)):
            assert updater.run() is True

        assert (tmp_path / "rules" / "experimental" / "rules_x_correlation.json").is_file()
        assert not Path(updater.tempFile).exists() and not Path(updater.tmpDir).exists()

    def test_run_reports_a_refused_release(self, test_logger, tmp_path):
        with patch.object(RulesUpdater, "download"), patch.object(RulesUpdater, "unzip"), \
                patch.object(RulesUpdater, "install", side_effect=RulesUpdateError("files do not match")):
            updater = RulesUpdater(logger=test_logger, rules_dir=tmp_path / "rules")
            with patch.object(test_logger, "error") as mock_error:
                assert updater.run() is False
        assert "Rulesets not updated" in str(mock_error.call_args)

    def test_rules_are_installed_where_a_run_will_look_for_them(self, test_logger, tmp_path, monkeypatch):
        """-U used to write ./rules, which a run from anywhere else never reads."""
        monkeypatch.chdir(tmp_path)

        updater = RulesUpdater(logger=test_logger)

        assert Path(updater.rules_dir).resolve() == (WORKSPACE_ROOT / "rules").resolve()
        assert Path(updater.rules_dir) != Path("rules")

    def test_rules_fall_back_to_the_cwd_when_the_install_cannot_be_written(
        self, test_logger, tmp_path, monkeypatch
    ):
        """A binary unpacked somewhere unwritable must still be able to update."""
        # A missing parent stands in for an unwritable one: permissions are not
        # a reliable test signal because CI containers run as root.
        unreachable = tmp_path / "does-not-exist" / "rules"
        monkeypatch.setattr(
            "zircolite.rules.bundled_dir", lambda *parts: unreachable
        )

        updater = RulesUpdater(logger=test_logger)

        assert Path(updater.rules_dir) == Path("rules")

    def test_run_exception_in_unzip(self, test_logger):
        """run() logs error and calls clean when unzip raises."""
        with patch.object(RulesUpdater, "download"):
            with patch.object(RulesUpdater, "unzip", side_effect=RuntimeError("bad zip")):
                with patch.object(RulesUpdater, "clean") as mock_clean:
                    updater = RulesUpdater(logger=test_logger)
                    updater.run()
                    mock_clean.assert_called_once()

    def test_run_logs_error_on_exception(self, test_logger):
        """run() logs the exception message when download raises."""
        with patch.object(RulesUpdater, "download", side_effect=RuntimeError("network error")):
            with patch.object(RulesUpdater, "clean"):
                updater = RulesUpdater(logger=test_logger)
                with patch.object(test_logger, "error") as mock_error:
                    updater.run()
                    mock_error.assert_called_once()
                    assert "network error" in str(mock_error.call_args)

    @pytest.mark.parametrize("exc_class,msg", [
        (requests.exceptions.ConnectionError, "network failed"),
        (requests.exceptions.Timeout, ""),
        (requests.exceptions.HTTPError, "502 Bad Gateway"),
    ])
    def test_run_download_exception_calls_clean(self, test_logger, exc_class, msg):
        """run() calls clean when download raises a requests exception."""
        with patch.object(RulesUpdater, "download", side_effect=exc_class(msg)):
            with patch.object(RulesUpdater, "clean") as mock_clean:
                updater = RulesUpdater(logger=test_logger)
                updater.run()
                mock_clean.assert_called_once()


class TestMinimumLevel:
    """--min-level replaces the _medium/_high ruleset variants the rules repository retired."""

    RULES: ClassVar[list] = [
        {"title": "crit", "level": "critical", "rule": ["SELECT * FROM logs WHERE a=1"]},
        {"title": "high", "level": "High", "rule": ["SELECT * FROM logs WHERE a=2"]},
        {"title": "medium", "level": "medium", "rule": ["SELECT * FROM logs WHERE a=3"]},
        {"title": "low", "level": "low", "rule": ["SELECT * FROM logs WHERE a=4"]},
        {"title": "unrated", "rule": ["SELECT * FROM logs WHERE a=5"]},
    ]

    def _titles(self, tmp_path, test_logger, level):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(self.RULES))
        handler = RulesetHandler(RulesetConfig(ruleset=[str(path)], min_level=level), logger=test_logger)
        return sorted(rule["title"] for rule in handler.rulesets)

    @pytest.mark.parametrize("level,expected", [
        (None, ["crit", "high", "low", "medium", "unrated"]),
        ("informational", ["crit", "high", "low", "medium", "unrated"]),
        ("medium", ["crit", "high", "medium"]),
        ("high", ["crit", "high"]),
        ("critical", ["crit"]),
    ])
    def test_rules_below_the_level_are_left_out(self, tmp_path, test_logger, level, expected):
        assert self._titles(tmp_path, test_logger, level) == expected

    def test_the_count_left_out_is_reported(self, tmp_path, test_logger):
        with patch.object(test_logger, "info") as mock_info:
            self._titles(tmp_path, test_logger, "high")
        assert "3 rule(s) below level high left out" in " ".join(str(c) for c in mock_info.call_args_list)


class TestRuleFilter:
    """-R is applied once, at load time, before anything is derived from the rules."""

    def _handler(self, rules, test_logger, rule_filters, **config):
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[rules]):
            return RulesetHandler(
                RulesetConfig(ruleset=[], rule_filters=rule_filters, **config), logger=test_logger
            )

    def test_a_rule_sharing_sql_with_a_removed_one_still_runs(self, test_logger):
        # Duplicate removal keeps the higher level; filtering after it lost both.
        rules = [
            {"title": "Kept by dedup", "level": "high", "rule": ["SELECT * FROM logs WHERE EventID=1"]},
            {"title": "Same SQL", "level": "medium", "rule": ["SELECT * FROM logs WHERE EventID=1"]},
        ]
        handler = self._handler(rules, test_logger, ["Kept by dedup"])
        assert [rule["title"] for rule in handler.rulesets] == ["Same SQL"]

    def test_matching_is_a_case_sensitive_title_substring(self, test_logger):
        rules = [
            {"title": "Noisy PowerShell", "level": "high", "rule": ["SELECT * FROM logs WHERE a=1"]},
            {"title": "noisy cmd", "level": "high", "rule": ["SELECT * FROM logs WHERE a=2"]},
            {"title": "Quiet", "level": "high", "rule": ["SELECT * FROM logs WHERE a=3"]},
        ]
        handler = self._handler(rules, test_logger, ["Noisy"])
        assert sorted(rule["title"] for rule in handler.rulesets) == ["Quiet", "noisy cmd"]

    def test_the_count_removed_is_reported(self, test_logger):
        rules = [
            {"title": "Noisy", "level": "high", "rule": ["SELECT * FROM logs WHERE a=1"]},
            {"title": "Quiet", "level": "high", "rule": ["SELECT * FROM logs WHERE a=2"]},
        ]
        with patch.object(test_logger, "info") as mock_info:
            self._handler(rules, test_logger, ["Noisy"])
        assert "1 rule(s) removed by --rulefilter" in " ".join(str(c) for c in mock_info.call_args_list)

    def test_combines_with_min_level(self, test_logger):
        rules = [
            {"title": "Noisy", "level": "high", "rule": ["SELECT * FROM logs WHERE a=1"]},
            {"title": "Low", "level": "low", "rule": ["SELECT * FROM logs WHERE a=2"]},
            {"title": "Kept", "level": "high", "rule": ["SELECT * FROM logs WHERE a=3"]},
        ]
        handler = self._handler(rules, test_logger, ["Noisy"], min_level="medium")
        assert [rule["title"] for rule in handler.rulesets] == ["Kept"]

    def test_a_removed_rule_does_not_widen_the_event_filter(self, test_logger):
        rules = [
            {"title": "Logons", "level": "high",
             "rule": ["SELECT * FROM logs WHERE Channel='Security' AND EventID=4624"]},
            {"title": "Services", "level": "high",
             "rule": ["SELECT * FROM logs WHERE Channel='System' AND EventID=7045"]},
        ]
        handler = self._handler(rules, test_logger, ["Services"])
        assert handler.event_filter is not None
        assert handler.event_filter.should_process_event("Security", 4624) is True
        assert handler.event_filter.should_process_event("System", 7045) is False

    def test_a_removed_correlation_rule_leaves_the_event_filter_on(self, test_logger):
        rules = [
            {"title": "Logons", "level": "high",
             "rule": ["SELECT * FROM logs WHERE Channel='Security' AND EventID=4624"]},
            {"title": "Burst", "level": "high", "rule": ["SELECT 1"], "correlation": True,
             "correlation_plan": {"type": "event_count"}},
        ]
        handler = self._handler(rules, test_logger, ["Burst"])
        assert [rule["title"] for rule in handler.rulesets] == ["Logons"]
        assert handler.event_filter is not None
        assert handler.event_filter.is_enabled is True

    def test_removing_every_rule_leaves_none(self, test_logger):
        rules = [{"title": "Noisy", "level": "high", "rule": ["SELECT * FROM logs WHERE a=1"]}]
        handler = self._handler(rules, test_logger, ["Noisy"])
        assert handler.rulesets == []
        assert handler.loaded_rule_count == 1


class TestRuleSelectionAtLoad:
    """--rule-status and the tag options apply where -R does: at load time, before dedup."""

    def _handler(self, rules, test_logger, **config):
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[rules]):
            return RulesetHandler(RulesetConfig(ruleset=[], **config), logger=test_logger)

    def test_a_rule_sharing_sql_with_a_deselected_one_still_runs(self, test_logger):
        rules = [
            {"title": "Kept by dedup", "level": "high", "status": "experimental",
             "rule": ["SELECT * FROM logs WHERE EventID=1"]},
            {"title": "Same SQL", "level": "medium", "status": "stable",
             "rule": ["SELECT * FROM logs WHERE EventID=1"]},
        ]
        handler = self._handler(rules, test_logger, statuses=["stable"])
        assert [rule["title"] for rule in handler.rulesets] == ["Same SQL"]

    def test_a_deselected_rule_does_not_widen_the_event_filter(self, test_logger):
        rules = [
            {"title": "Logons", "level": "high", "tags": ["attack.initial-access"],
             "rule": ["SELECT * FROM logs WHERE Channel='Security' AND EventID=4624"]},
            {"title": "Services", "level": "high", "tags": ["attack.persistence"],
             "rule": ["SELECT * FROM logs WHERE Channel='System' AND EventID=7045"]},
        ]
        handler = self._handler(rules, test_logger, exclude_tags=["attack.persistence"])
        assert handler.event_filter is not None
        assert handler.event_filter.should_process_event("Security", 4624) is True
        assert handler.event_filter.should_process_event("System", 7045) is False

    def test_deselecting_the_only_correlation_turns_the_event_filter_back_on(self, test_logger):
        rules = [
            {"title": "Logons", "level": "high", "tags": ["attack.initial-access"],
             "rule": ["SELECT * FROM logs WHERE Channel='Security' AND EventID=4624"]},
            {"title": "Burst", "level": "high", "rule": ["SELECT 1"], "correlation": True,
             "correlation_plan": {"type": "event_count"}},
        ]
        handler = self._handler(rules, test_logger, include_tags=["attack"])
        assert [rule["title"] for rule in handler.rulesets] == ["Logons"]
        assert handler.event_filter is not None
        assert handler.event_filter.is_enabled is True

    def test_the_selection_is_kept_for_the_messages(self, test_logger):
        rules = [{"title": "Draft", "level": "high", "status": "experimental", "rule": ["SELECT 1"]}]
        handler = self._handler(rules, test_logger, statuses=["stable"], min_level="low")
        assert handler.rulesets == []
        assert handler.loaded_rule_count == 1
        assert handler.selection.flags() == ["--min-level", "--rule-status"]

    @pytest.mark.requires_sigma
    def test_converted_sigma_rules_carry_status_and_tags(self, tmp_path, test_logger, monkeypatch):
        monkeypatch.chdir(tmp_path)
        documents = [
            {"title": "Stable whoami", "status": "stable", "tags": ["attack.discovery", "attack.t1033"],
             "logsource": {"product": "windows", "category": "process_creation"},
             "detection": {"s": {"CommandLine|contains": "whoami"}, "condition": "s"}, "level": "medium"},
            {"title": "Draft net", "status": "experimental", "tags": ["attack.discovery"],
             "logsource": {"product": "windows", "category": "process_creation"},
             "detection": {"s": {"CommandLine|contains": "net user"}, "condition": "s"}, "level": "medium"},
        ]
        path = tmp_path / "rules.yml"
        path.write_text(yaml.safe_dump_all(documents))

        by_status = RulesetHandler(RulesetConfig(ruleset=[str(path)], statuses=["stable"], save_ruleset=True),
                                   logger=test_logger)
        by_tag = RulesetHandler(RulesetConfig(ruleset=[str(path)], include_tags=["attack.t1033"]),
                                logger=test_logger)

        assert [rule["title"] for rule in by_status.rulesets] == ["Stable whoami"]
        assert [rule["title"] for rule in by_tag.rulesets] == ["Stable whoami"]
        [saved] = tmp_path.glob("ruleset-*.json")
        assert sorted(rule["title"] for rule in json.loads(saved.read_text())) == ["Draft net", "Stable whoami"]


class TestRulesetHandlerInitBranches:
    """Tests for RulesetHandler __init__ branches that are often uncovered."""

    def test_invalid_pipeline_name_raises(self, tmp_path, test_logger):
        """An unknown pipeline is fatal, and every unknown name is reported at once.

        Converting without it still produces SQL, just without the conditions
        the pipeline adds, so carrying on after a log line gives wrong results.
        """
        valid_json = tmp_path / "rules.json"
        valid_json.write_text('[{"title": "R", "level": "high", "rule": ["SELECT 1"]}]')
        with patch.object(RulesetHandler, "ruleset_parsing") as parsing:
            with pytest.raises(UnknownPipelineError) as raised:
                RulesetHandler(
                    ruleset_config=RulesetConfig(
                        ruleset=[str(valid_json)],
                        pipeline=[["nonexistent-pipeline-xyz123", "sysmon"], ["also-missing"]],
                    ),
                    logger=test_logger,
                )

        parsing.assert_not_called()
        assert raised.value.unknown == ["nonexistent-pipeline-xyz123", "also-missing"]
        assert "sysmon" in raised.value.installed
        assert isinstance(raised.value, ValueError)
        message = str(raised.value)
        assert "nonexistent-pipeline-xyz123" in message
        assert "also-missing" in message
        assert "sysmon" in message

    def test_pipeline_hint_depends_on_the_install(self, monkeypatch):
        """A binary cannot take a package-manager install, so it must not suggest one."""
        from zircolite.rules import pipeline_install_hint

        monkeypatch.delattr(sys, "frozen", raising=False)
        assert "pdm add" in pipeline_install_hint()

        monkeypatch.setattr(sys, "frozen", True, raising=False)
        frozen_hint = pipeline_install_hint()
        assert "pdm add" not in frozen_hint
        assert "source install" in frozen_hint
        assert UnknownPipelineError(["nope"], ["sysmon"]).hint == frozen_hint

    def test_no_rules_to_execute_logs_error(self, test_logger):
        """When ruleset_parsing returns only empty lists, 'No rules to execute' is logged."""
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[[]]):
            with patch.object(test_logger, "error") as mock_error:
                RulesetHandler(
                    ruleset_config=RulesetConfig(ruleset=["dummy"]),
                    logger=test_logger,
                )
                mock_error.assert_called()
                call_str = " ".join(str(c) for c in mock_error.call_args_list)
                assert "No rules to execute" in call_str

    def test_list_pipelines_only_logs_info(self, test_logger):
        """When list_pipelines_only=True, pipelines are listed and ruleset_parsing is not used for conversion."""
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[]):
            with patch.object(test_logger, "info") as mock_info:
                RulesetHandler(
                    ruleset_config=RulesetConfig(ruleset=[]),
                    logger=test_logger,
                    list_pipelines_only=True,
                )
                mock_info.assert_called()
                call_str = " ".join(str(c) for c in mock_info.call_args_list)
                assert "Installed pipelines" in call_str or "pipelines" in call_str.lower()

    def test_sigma_conversion_never_loads_diskcache(self, tmp_path):
        """Converting a Sigma rule must not import pySigma's pickle-backed cache.

        diskcache unpickles whatever sits in ~/.cache/pysigma, so anyone who can
        write there gets code execution in a process that reads it. Only the MITRE
        tag validators read it, and Zircolite never runs them. A subprocess keeps
        modules imported by other tests from hiding a regression.
        """
        rule = tmp_path / "rule.yml"
        rule.write_text(
            "title: Whoami\n"
            "id: 0f3b1c2d-1111-4222-8333-444455556666\n"
            "status: test\n"
            "tags:\n  - attack.discovery\n  - attack.t1033\n"
            "logsource:\n  product: windows\n  category: process_creation\n"
            "detection:\n  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel\n"
            "level: low\n"
        )
        script = (
            "import logging, sys\n"
            "sys.path.insert(0, sys.argv[2])\n"
            "from zircolite.config import RulesetConfig\n"
            "from zircolite.rules import RulesetHandler\n"
            "handler = RulesetHandler(RulesetConfig(ruleset=[sys.argv[1]], pipeline=[['sysmon']]),\n"
            "                         logger=logging.getLogger('t'))\n"
            "assert len(handler.rulesets) == 1, handler.rulesets\n"
            "print(sorted(m for m in sys.modules if m.startswith(('diskcache', 'sigma.data', 'sigma.validators.core'))))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script, str(rule), str(WORKSPACE_ROOT)],
            capture_output=True, text=True, cwd=tmp_path, check=False, timeout=120,
            env={**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "[]"
        assert not (tmp_path / ".cache" / "pysigma").exists()


def _make_bare_handler(logger, **overrides):
    """Create a RulesetHandler without running __init__'s conversion logic."""
    with patch.object(RulesetHandler, '__init__', lambda self, **kw: None):
        handler = RulesetHandler()
    handler.logger = logger
    handler.rulesetPathList = overrides.get('rulesetPathList', [])
    handler.saveRuleset = overrides.get('saveRuleset', False)
    handler.pipelines = overrides.get('pipelines', [])
    handler.event_filter = overrides.get('event_filter')
    for key, val in overrides.items():
        if key not in ('rulesetPathList', 'saveRuleset', 'pipelines', 'event_filter'):
            setattr(handler, key, val)
    return handler


class TestRulesetHandlerEdgeCases:
    """Tests for RulesetHandler edge cases and error paths."""

    def test_is_yaml_returns_false_for_invalid_yaml(self, tmp_path, test_logger):
        """is_yaml returns False for files with invalid YAML content."""
        bad_yaml = tmp_path / "bad.yml"
        bad_yaml.write_text("key: [invalid\n  broken: }yaml")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        assert handler.is_yaml(bad_yaml) is False

    def test_is_yaml_returns_false_on_yaml_error(self, tmp_path, test_logger):
        """is_yaml returns False when yaml.safe_load raises YAMLError (covers except branch)."""
        invalid_yaml = tmp_path / "invalid.yml"
        invalid_yaml.write_text('key: "unclosed quote and no closing quote')
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        assert handler.is_yaml(invalid_yaml) is False

    def test_is_json_returns_false_for_invalid_json(self, tmp_path, test_logger):
        """is_json returns False for files with invalid JSON content."""
        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not valid json!!!")

        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        assert handler.is_json(bad_json) is False

    def test_rand_ruleset_name_format(self, test_logger):
        """rand_ruleset_name produces well-formed filename."""
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        name = handler.rand_ruleset_name("path/to/sigma rules!!")
        assert name.startswith("ruleset-")
        assert name.endswith(".json")
        assert "!!" not in name
        # Should contain a random string portion
        assert len(name) > len("ruleset-.json") + 2

    def test_rand_ruleset_name_special_chars(self, test_logger):
        """rand_ruleset_name cleans special characters and collapses hyphens."""
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        name = handler.rand_ruleset_name("a///b///c")
        assert "---" not in name  # Consecutive hyphens should be collapsed

    def test_convert_sigma_rules_exception_returns_none_and_logs(self, test_logger):
        """convert_sigma_rules returns None and logs when backend.convert_rule raises."""
        with patch.object(RulesetHandler, 'ruleset_parsing', return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger
            )
        mock_backend = MagicMock()
        mock_backend.convert_rule.side_effect = ValueError("unsupported condition")
        mock_rule = MagicMock()
        with patch.object(test_logger, "debug") as mock_debug:
            result = handler.convert_sigma_rules(mock_backend, mock_rule)
        assert result is None
        mock_debug.assert_called_once()

    def test_convert_correlation_rule_exception_returns_none_and_logs(self, test_logger):
        """convert_correlation_rule returns None and logs when backend raises."""
        with patch.object(RulesetHandler, "ruleset_parsing", return_value=[]):
            handler = RulesetHandler(
                ruleset_config=RulesetConfig(ruleset=[]),
                logger=test_logger,
            )
        mock_backend = MagicMock()
        mock_backend.convert_correlation_rule.side_effect = ValueError("bad correlation")
        mock_rule = MagicMock()
        mock_rule.title = "Bad Corr"
        with patch.object(test_logger, "debug") as mock_debug:
            result = handler.convert_correlation_rule(mock_backend, mock_rule)
        assert result is None
        mock_debug.assert_called_once()
        assert "Cannot convert rule" in str(mock_debug.call_args) or "convert" in str(mock_debug.call_args).lower()

    def test_ruleset_parsing_nonexistent_path(self, test_logger):
        """ruleset_parsing warns and skips non-existent paths."""
        handler_obj = _make_bare_handler(
            test_logger, rulesetPathList=["/nonexistent/rules.json"],
        )
        result = handler_obj.ruleset_parsing()
        assert result == []

    def test_ruleset_parsing_invalid_json_file(self, tmp_path, test_logger):
        """ruleset_parsing handles JSON files that fail to load."""
        bad_json = tmp_path / "broken.json"
        bad_json.write_bytes(b'\x00\x01\x02\x03')

        handler_obj = _make_bare_handler(
            test_logger, rulesetPathList=[str(bad_json)],
        )
        result = handler_obj.ruleset_parsing()
        # Should not crash, just log error and continue
        assert isinstance(result, list)

    def test_ruleset_parsing_invalid_json_logs_warning(self, tmp_path, test_logger, caplog):
        """Malformed JSON keeps the same warning as the former format probe."""
        json_file = tmp_path / "bad.json"
        json_file.write_text("not valid json {{{")
        handler_obj = _make_bare_handler(
            test_logger,
            rulesetPathList=[str(json_file)],
        )
        result = handler_obj.ruleset_parsing()
        assert result == []
        assert "Skipping unrecognized ruleset file" in caplog.text

    def test_ruleset_parsing_yaml_conversion_exception_logs_error(self, tmp_path, test_logger):
        """ruleset_parsing logs error when Sigma conversion raises (YAML path)."""
        yaml_file = tmp_path / "rule.yml"
        yaml_file.write_text("""
title: Test
logsource: { product: windows }
detection:
    selection: { EventID: 1 }
    condition: selection
""")
        handler_obj = _make_bare_handler(
            test_logger,
            rulesetPathList=[str(yaml_file)],
            pipelines=[MagicMock()],
            is_json=lambda p: False,
            is_yaml=lambda p: p.suffix in (".yml", ".yaml"),
        )
        with patch.object(RulesetHandler, "sigma_rules_to_ruleset", side_effect=RuntimeError("convert failed")):
            with patch.object(test_logger, "error") as mock_error:
                result = handler_obj.ruleset_parsing()
        assert isinstance(result, list)
        mock_error.assert_called()
        assert "Cannot convert" in str(mock_error.call_args) or "convert failed" in str(mock_error.call_args)

    def test_ruleset_parsing_dir_conversion_exception_logs_error(self, tmp_path, test_logger):
        """ruleset_parsing logs error when directory Sigma conversion raises."""
        sigma_dir = tmp_path / "sigma"
        sigma_dir.mkdir()
        (sigma_dir / "a.yml").write_text("title: T\nlogsource: {}\ndetection: {}")
        handler_obj = _make_bare_handler(
            test_logger,
            rulesetPathList=[str(sigma_dir)],
            pipelines=[MagicMock()],
            is_json=lambda p: False,
            is_yaml=lambda p: p.suffix in (".yml", ".yaml"),
        )
        with patch.object(RulesetHandler, "sigma_rules_to_ruleset", side_effect=RuntimeError("dir convert failed")):
            with patch.object(test_logger, "error") as mock_error:
                result = handler_obj.ruleset_parsing()
        assert isinstance(result, list)
        mock_error.assert_called()
        assert "Cannot convert" in str(mock_error.call_args) or "dir convert failed" in str(mock_error.call_args)


class TestRulesetHandlerRobustness:
    """Regression tests for rules module fixes."""

    def test_download_raises_for_http_error_status(self, test_logger, tmp_path):
        """A 404/500 response must raise instead of saving the error page."""
        import requests
        mock_resp = MagicMock()
        mock_resp.headers.get.return_value = "100"
        mock_resp.raise_for_status.side_effect = requests.exceptions.HTTPError("404")

        with patch("requests.get", return_value=mock_resp):
            updater = RulesUpdater(logger=test_logger)
            updater.tempFile = str(tmp_path / "tmp-rules-abc.zip")
            updater.tmpDir = str(tmp_path / "tmp-rules-dir")
            with pytest.raises(requests.exceptions.HTTPError):
                updater.download()

    def test_download_uses_64k_chunks(self, test_logger, tmp_path):
        mock_resp = MagicMock()
        mock_resp.headers.get.return_value = "4"
        mock_resp.iter_content.return_value = [b"data"]
        with patch("requests.get", return_value=mock_resp):
            updater = RulesUpdater(logger=test_logger, rules_dir=tmp_path / "rules")
            updater.download()
            mock_resp.iter_content.assert_called_once_with(chunk_size=65536)
            updater.clean()

    @pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                        reason="POSIX non-root permission check")
    def test_updater_stages_outside_readonly_cwd(self, test_logger, tmp_path, monkeypatch):
        import io
        import zipfile

        ro_cwd = tmp_path / "readonly_cwd"
        ro_cwd.mkdir()
        rules_parent = tmp_path / "install"
        rules_dir = rules_parent / "rules"
        rules_dir.mkdir(parents=True)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Zircolite-Rules-v2-main/rules_test.json", '[{"title":"ok","rule":["SELECT 1"]}]')
        payload = buf.getvalue()

        mock_resp = MagicMock()
        mock_resp.headers.get.return_value = str(len(payload))
        mock_resp.iter_content.return_value = [payload]

        monkeypatch.chdir(ro_cwd)
        ro_cwd.chmod(0o555)
        try:
            with patch("requests.get", return_value=mock_resp):
                updater = RulesUpdater(logger=test_logger, rules_dir=rules_dir)
                assert updater.run() is True
                assert (rules_dir / "rules_test.json").is_file()
                assert list(ro_cwd.iterdir()) == []
                assert not list(rules_parent.glob("tmp-zircolite-rules-*"))
        finally:
            ro_cwd.chmod(0o755)

    def test_ruleset_parsing_handles_utf8_bom(self, tmp_path, test_logger):
        ruleset = tmp_path / "bom.json"
        content = json.dumps([{"title": "BOM Rule", "level": "high", "rule": ["SELECT * FROM logs"]}])
        ruleset.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
        handler = RulesetHandler(RulesetConfig(ruleset=[str(ruleset)]), logger=test_logger)
        assert [r["title"] for r in handler.rulesets] == ["BOM Rule"]

    def test_sigma_files_in_dir_preserves_sorted_partitioned_order(self, tmp_path):
        from zircolite.rules import _sigma_files_in_dir

        sub = tmp_path / "sub"
        sub.mkdir()
        for rel in ("b.yaml", "a.yml", "sub/c.yml", "sub/d.yaml", "ignore.txt"):
            (tmp_path / rel).write_text("")
        found = [p.relative_to(tmp_path).as_posix() for p in _sigma_files_in_dir(tmp_path)]
        assert found == ["a.yml", "sub/c.yml", "b.yaml", "sub/d.yaml"]

    def test_event_filter_tolerates_non_numeric_eventid(self, test_logger):
        """A ruleset with a non-numeric eventid must not crash EventFilter."""
        from zircolite.rules import EventFilter
        rules = [
            {"channel": ["Security"], "eventid": ["N/A", 4688], "title": "r1"},
        ]
        event_filter = EventFilter(rules, logger=test_logger)
        assert event_filter.is_enabled
        assert 4688 in event_filter.eventids

    def test_dedup_keeps_highest_severity_rule(self, test_logger, tmp_path):
        """Among SQL-identical duplicates, the highest-level rule survives."""
        ruleset_file = tmp_path / "rules.json"
        same_sql = "SELECT * FROM logs WHERE CommandLine LIKE '%x%'"
        ruleset_file.write_text(json.dumps([
            {"title": "low dup", "id": "1", "level": "low", "rule": [same_sql]},
            {"title": "critical dup", "id": "2", "level": "critical", "rule": [same_sql]},
        ]))
        from zircolite.config import RulesetConfig
        from zircolite.rules import RulesetHandler
        handler = RulesetHandler(
            RulesetConfig(ruleset=[str(ruleset_file)]),
            logger=test_logger,
        )
        assert len(handler.rulesets) == 1
        assert handler.rulesets[0]["title"] == "critical dup"

    def test_pipeline_list_skips_ruleset_loading(self, test_logger):
        """--pipeline-list must not load/convert the ruleset."""
        from zircolite.config import RulesetConfig
        from zircolite.rules import RulesetHandler
        handler = RulesetHandler(
            RulesetConfig(ruleset=["/nonexistent/rules.json"]),
            logger=test_logger,
            list_pipelines_only=True,
        )
        assert handler.rulesets == []

    def test_unrecognized_ruleset_file_warns(self, test_logger, tmp_path, caplog):
        """A file that is neither valid JSON nor Sigma YAML must log a warning."""
        bad = tmp_path / "broken.json"
        bad.write_text("{not json")
        from zircolite.config import RulesetConfig
        from zircolite.rules import RulesetHandler
        with patch("zircolite.rules.RulesetHandler.sigma_rules_to_ruleset"):
            with caplog.at_level("WARNING"):
                handler = RulesetHandler(
                    RulesetConfig(ruleset=[str(bad)]),
                    logger=test_logger,
                )
        assert handler.rulesets == []
        assert any("Skipping unrecognized ruleset" in r.message for r in caplog.records)


@pytest.mark.slow
class TestShippedRulesetsCompile:
    """Every shipped rule must produce SQL SQLite can actually prepare.

    A rule whose SQL never compiles matches nothing and looks exactly like a
    rule that simply found nothing, so a ruleset update can retire a detection
    without anyone noticing.
    """

    @staticmethod
    def _rulesets():
        rules_dir = Path(__file__).parent.parent / "rules"
        return sorted(rules_dir.glob("rules_*.json"))

    @classmethod
    def _connection_for(cls, ruleset):
        """The logs table a run widens for the ruleset: the columns its SQL and
        its required_fields name, quoted ones (`EventXML.Param3`) included."""
        columns = {}
        for rule in ruleset:
            names = list(rule.get("required_fields") or ())
            for query in rule.get("rule", []):
                names += sorted(column_refs(query))
            for name in names:
                columns.setdefault(name.lower(), name)
        conn = sqlite3.connect(":memory:")
        conn.create_function("regexp", 2, lambda x, y: 0)
        conn.execute(
            "CREATE TABLE logs ("
            + ",".join(f'"{c.replace(chr(34), chr(34) * 2)}" TEXT COLLATE NOCASE' for c in columns.values())
            + ")"
        )
        return conn

    def test_rules_directory_is_not_empty(self):
        assert self._rulesets(), "no rulesets found to check"

    @pytest.mark.parametrize(
        "ruleset_path", _rulesets.__func__(), ids=lambda p: p.name
    )
    def test_every_rule_sql_compiles(self, ruleset_path):
        ruleset = json.loads(ruleset_path.read_text(encoding="utf-8"))

        broken = []
        with closing(self._connection_for(ruleset)) as conn:
            for rule in ruleset:
                for query in rule.get("rule", []):
                    try:
                        conn.execute(f"EXPLAIN {rebalance_sql(query)}")
                    except sqlite3.Error as exc:
                        broken.append(f"{rule.get('title', '?')}: {exc}")

        assert not broken, (
            f"{len(broken)} rule(s) in {ruleset_path.name} produce SQL SQLite "
            f"cannot prepare:\n  " + "\n  ".join(broken[:10])
        )


class TestMalformedJsonRuleset:
    """Well-formed JSON of the wrong shape must be reported, not crash."""

    @pytest.mark.parametrize("body", [
        '{"title": "a dict, not a list"}',
        '["a list of strings", "not objects"]',
        '42',
    ], ids=["dict", "list-of-strings", "scalar"])
    def test_non_ruleset_json_is_reported(self, tmp_path, test_logger, body):
        ruleset = tmp_path / "ruleset.json"
        ruleset.write_text(body)

        handler = RulesetHandler(
            ruleset_config=RulesetConfig(ruleset=[str(ruleset)], pipeline=[]),
            logger=test_logger,
        )

        assert handler.rulesets == []
