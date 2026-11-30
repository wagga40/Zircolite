"""
Tests for the load_field_mappings utility function.

Tests JSON and YAML format support for field mappings configuration files.
"""

import json
import logging
import sys
from itertools import permutations
from pathlib import Path
from typing import ClassVar

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from zircolite import ProcessingConfig, ZircoliteCore, load_field_mappings
from zircolite.streaming import StreamingEventProcessor


class TestLoadFieldMappingsJSON:
    """Tests for loading JSON format field mappings."""

    def test_load_json_file(self, field_mappings_file, minimal_field_mappings):
        """Test loading a JSON field mappings file."""
        config = load_field_mappings(field_mappings_file)

        assert config is not None
        assert config["exclusions"] == minimal_field_mappings["exclusions"]
        assert config["mappings"] == minimal_field_mappings["mappings"]
        assert config["transforms_enabled"] == minimal_field_mappings["transforms_enabled"]

    def test_load_json_with_transforms(self, field_mappings_file_with_transforms, field_mappings_with_transforms):
        """Test loading JSON with transforms enabled."""
        config = load_field_mappings(field_mappings_file_with_transforms)

        assert config["transforms_enabled"] is True
        assert "proctitle" in config["transforms"]
        assert config["transforms"]["proctitle"][0]["enabled"] is True

    def test_load_json_all_keys_present(self, field_mappings_file):
        """Test that all required keys are present in loaded config."""
        config = load_field_mappings(field_mappings_file)

        required_keys = ["exclusions", "useless", "mappings", "alias", "split", "transforms", "transforms_enabled"]
        for key in required_keys:
            assert key in config, f"Missing required key: {key}"


class TestLoadFieldMappingsYAML:
    """Tests for loading YAML format field mappings."""

    def test_load_yaml_file(self, field_mappings_yaml_file, minimal_field_mappings):
        """Test loading a YAML field mappings file (.yaml extension)."""
        config = load_field_mappings(field_mappings_yaml_file)

        assert config is not None
        assert config["exclusions"] == minimal_field_mappings["exclusions"]
        assert config["mappings"] == minimal_field_mappings["mappings"]
        assert config["transforms_enabled"] == minimal_field_mappings["transforms_enabled"]

    def test_load_yml_file(self, field_mappings_yml_file, minimal_field_mappings):
        """Test loading a YAML field mappings file (.yml extension)."""
        config = load_field_mappings(field_mappings_yml_file)

        assert config is not None
        assert config["exclusions"] == minimal_field_mappings["exclusions"]
        assert config["mappings"] == minimal_field_mappings["mappings"]

    def test_load_yaml_with_transforms(self, field_mappings_yaml_with_transforms, field_mappings_with_transforms):
        """Test loading YAML with transforms enabled."""
        config = load_field_mappings(field_mappings_yaml_with_transforms)

        assert config["transforms_enabled"] is True
        assert "proctitle" in config["transforms"]
        assert config["transforms"]["proctitle"][0]["enabled"] is True

    def test_load_yaml_with_comments(self, field_mappings_yaml_with_comments):
        """Test that YAML files with comments load correctly."""
        config = load_field_mappings(field_mappings_yaml_with_comments)

        assert config is not None
        assert "xmlns" in config["exclusions"]
        assert "EventID" in config["mappings"].values()

    def test_load_yaml_all_keys_present(self, field_mappings_yaml_file):
        """Test that all required keys are present in loaded YAML config."""
        config = load_field_mappings(field_mappings_yaml_file)

        required_keys = ["exclusions", "useless", "mappings", "alias", "split", "transforms", "transforms_enabled"]
        for key in required_keys:
            assert key in config, f"Missing required key: {key}"


class TestLoadFieldMappingsAutoDetect:
    """Tests for auto-detection of file format."""

    def test_autodetect_json_content(self, tmp_path, minimal_field_mappings):
        """Test auto-detection of JSON content without extension."""
        config_file = tmp_path / "config_no_ext"
        config_file.write_text(json.dumps(minimal_field_mappings))

        config = load_field_mappings(str(config_file))

        assert config is not None
        assert config["exclusions"] == minimal_field_mappings["exclusions"]

    def test_autodetect_yaml_content(self, tmp_path, minimal_field_mappings):
        """Test auto-detection of YAML content without extension."""
        config_file = tmp_path / "config_no_ext"
        # YAML that isn't valid JSON
        yaml_content = """
exclusions:
  - xmlns
useless:
  - null
mappings:
  Event.System.EventID: EventID
alias: {}
split: {}
transforms_enabled: false
transforms: {}
"""
        config_file.write_text(yaml_content)

        config = load_field_mappings(str(config_file))

        assert config is not None
        assert "xmlns" in config["exclusions"]


class TestLoadFieldMappingsEquivalence:
    """Tests to ensure JSON and YAML produce equivalent results."""

    def test_json_yaml_equivalence(self, field_mappings_file, field_mappings_yaml_file):
        """Test that JSON and YAML files with same content produce same result."""
        json_config = load_field_mappings(field_mappings_file)
        yaml_config = load_field_mappings(field_mappings_yaml_file)

        assert json_config["exclusions"] == yaml_config["exclusions"]
        assert json_config["mappings"] == yaml_config["mappings"]
        assert json_config["transforms_enabled"] == yaml_config["transforms_enabled"]
        assert json_config["alias"] == yaml_config["alias"]
        assert json_config["split"] == yaml_config["split"]

    def test_transforms_equivalence(self, field_mappings_file_with_transforms, field_mappings_yaml_with_transforms):
        """Test that transforms are equivalent between JSON and YAML."""
        json_config = load_field_mappings(field_mappings_file_with_transforms)
        yaml_config = load_field_mappings(field_mappings_yaml_with_transforms)

        assert json_config["transforms_enabled"] == yaml_config["transforms_enabled"]
        assert set(json_config["transforms"].keys()) == set(yaml_config["transforms"].keys())


class TestLoadFieldMappingsDefaults:
    """Tests for default value handling."""

    def test_missing_keys_get_defaults(self, tmp_path):
        """Test that missing keys get default values."""
        # Create minimal JSON with only some keys
        config_file = tmp_path / "minimal.json"
        config_file.write_text(json.dumps({
            "exclusions": ["test"],
            "mappings": {}
        }))

        config = load_field_mappings(str(config_file))

        # Check defaults are applied
        assert "useless" in config
        assert "alias" in config
        assert "split" in config
        assert "transforms" in config
        assert "transforms_enabled" in config

    def test_empty_config_gets_all_defaults(self, tmp_path):
        """Test that empty config file gets all default values."""
        config_file = tmp_path / "empty.json"
        config_file.write_text("{}")

        config = load_field_mappings(str(config_file))

        assert config["exclusions"] == []
        assert config["transforms_enabled"] is False


class TestLoadFieldMappingsErrors:
    """Tests for error handling."""

    def test_file_not_found(self):
        """Test that FileNotFoundError is raised for missing file."""
        with pytest.raises(FileNotFoundError):
            load_field_mappings("/nonexistent/path/config.json")

    def test_invalid_json(self, tmp_path):
        """Test that ValueError is raised for invalid JSON."""
        config_file = tmp_path / "invalid.json"
        config_file.write_text("{ invalid json }")

        with pytest.raises(ValueError) as exc_info:
            load_field_mappings(str(config_file))

        assert "Invalid JSON" in str(exc_info.value)

    def test_invalid_yaml(self, tmp_path):
        """Test that ValueError is raised for invalid YAML."""
        config_file = tmp_path / "invalid.yaml"
        config_file.write_text("key: value:\n  - invalid: yaml: here")

        with pytest.raises(ValueError) as exc_info:
            load_field_mappings(str(config_file))

        assert "Invalid YAML" in str(exc_info.value)

    def test_unknown_extension_invalid_content(self, tmp_path):
        """Test error for unknown extension with unparseable content."""
        config_file = tmp_path / "config.xyz"
        config_file.write_text("this is not json or yaml {{{")

        with pytest.raises(ValueError) as exc_info:
            load_field_mappings(str(config_file))

        # Either "Unable to parse" or "Invalid field mappings file format"
        # depending on whether YAML parses it as a string
        assert "Unable to parse" in str(exc_info.value) or "Invalid field mappings file format" in str(exc_info.value)

    def test_non_dict_yaml_content(self, tmp_path):
        """Test error when YAML content is not a dictionary."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("just a string value")

        with pytest.raises(ValueError) as exc_info:
            load_field_mappings(str(config_file))

        assert "Invalid field mappings file format" in str(exc_info.value)


class TestLoadFieldMappingsIntegration:
    """Integration tests with actual config files from the project."""

    def test_load_project_json_config(self):
        """Test loading the actual project JSON config file."""
        config_path = Path(__file__).parent.parent / "config" / "fieldMappings.json"
        if config_path.exists():
            config = load_field_mappings(str(config_path))

            assert config is not None
            assert len(config["mappings"]) > 0
            assert "xmlns" in config["exclusions"]

    def test_load_project_yaml_config(self):
        """Test loading the actual project YAML config file."""
        config_path = Path(__file__).parent.parent / "config" / "config.yaml"
        if config_path.exists():
            config = load_field_mappings(str(config_path))

            assert config is not None
            assert len(config["mappings"]) > 0
            assert "xmlns" in config["exclusions"]

    def test_project_json_yaml_equivalence(self):
        """Test that project JSON and YAML configs are equivalent (when both exist)."""
        json_path = Path(__file__).parent.parent / "config" / "fieldMappings.json"
        yaml_path = Path(__file__).parent.parent / "config" / "config.yaml"

        if json_path.exists() and yaml_path.exists():
            json_config = load_field_mappings(str(json_path))
            yaml_config = load_field_mappings(str(yaml_path))

            # Check key counts match
            assert len(json_config["mappings"]) == len(yaml_config["mappings"])
            assert json_config["transforms_enabled"] == yaml_config["transforms_enabled"]

    def test_removed_field_mappings_yaml_warns(self, tmp_path):
        """A kept copy of the removed fieldMappings.yaml still loads, but says it is stale."""
        deprecated_path = tmp_path / "fieldMappings.yaml"
        deprecated_path.write_text("mappings:\n  Event.System.EventID: EventID\n", encoding="utf-8")
        # Use a dedicated logger so we can capture the warning regardless of Rich/caplog
        log_capture = []
        handler = logging.Handler()
        handler.emit = lambda rec: log_capture.append(rec.getMessage())
        test_logger = logging.getLogger("zircolite.utils.deprecation_test")
        test_logger.setLevel(logging.WARNING)
        test_logger.addHandler(handler)
        config = load_field_mappings(str(deprecated_path), logger=test_logger)
        test_logger.removeHandler(handler)
        assert config["mappings"] == {"Event.System.EventID": "EventID"}
        assert len(log_capture) >= 1
        msg = log_capture[0].lower()
        assert "removed in zircolite 4.0" in msg
        assert "config/config.yaml" in msg


class TestFieldMappingsEncoding:
    """Regression tests for encoding robustness in load_field_mappings."""

    def test_json_with_utf8_bom_accepted(self, tmp_path, test_logger):
        """A JSON config saved with a UTF-8 BOM must load."""
        from zircolite.utils import load_field_mappings
        cfg = tmp_path / "config.json"
        cfg.write_bytes(b'\xef\xbb\xbf{"mappings": {}, "exclusions": []}')
        config = load_field_mappings(str(cfg), logger=test_logger)
        assert config["mappings"] == {}

    def test_extensionless_non_utf8_raises_valueerror(self, tmp_path, test_logger):
        """Non-UTF-8 content in an extension-less file must raise ValueError, not UnicodeDecodeError."""
        from zircolite.utils import load_field_mappings
        cfg = tmp_path / "config"
        cfg.write_bytes(b"\xff\xfe\x00\x01binary garbage")
        with pytest.raises(ValueError):
            load_field_mappings(str(cfg), logger=test_logger)

    def test_extensionless_yaml_with_bom_accepted(self, tmp_path, test_logger):
        from zircolite.utils import load_field_mappings
        cfg = tmp_path / "config"
        cfg.write_bytes(b"\xef\xbb\xbfmappings: {}\n")
        config = load_field_mappings(str(cfg), logger=test_logger)
        assert config["mappings"] == {}


class TestUselessDefaults:
    """Empty strings are values; only null makes a field absent."""

    def test_missing_useless_drops_only_null(self, tmp_path):
        config_file = tmp_path / "minimal.json"
        config_file.write_text(json.dumps({"exclusions": [], "mappings": {}}))
        assert load_field_mappings(str(config_file))["useless"] == [None]

    def test_shipped_config_keeps_empty_strings(self):
        shipped = Path(__file__).parent.parent / "config" / "config.yaml"
        assert load_field_mappings(str(shipped))["useless"] == [None]


class TestShippedEcsColumns:
    """A column must not depend on the order of an event's keys."""

    def test_targetfilename_and_queryname_hold_the_whole_value(self, tmp_path, test_logger):
        # ECS carries the parts of a path and of a query name beside the whole
        # value, and a column keeps one of the values mapped to it: a part mapped
        # to the same column could replace the whole, depending on key order.
        file = {"path": "C:\\Temp\\demo\\report.txt", "name": "report.txt", "directory": "C:\\Temp\\demo"}
        question = {"name": "files.corp.example.com", "registered_domain": "example.com"}
        shipped = Path(__file__).parent.parent / "config" / "config.yaml"
        events = [{"file": dict(order)} for order in permutations(file.items())]
        events += [{"dns": {"question": dict(order)}} for order in permutations(question.items())]
        source = tmp_path / "events.json"
        source.write_text("".join(json.dumps(event) + "\n" for event in events))
        core = ZircoliteCore(str(shipped), ProcessingConfig(no_output=True, disable_progress=True), logger=test_logger)
        try:
            core.run_streaming([str(source)], input_type="json")
            stored = set(core.db_connection.execute("SELECT TargetFilename, QueryName FROM logs"))
        finally:
            core.close()
        assert stored == {(file["path"], None), (None, question["name"])}


class TestShippedEcsComponentColumns:
    """The parts of an ECS path or query name keep a column of their own."""

    SHIPPED = Path(__file__).parent.parent / "config" / "config.yaml"
    FILE: ClassVar[dict[str, str]] = {
        "path": "C:\\Temp\\demo\\report.txt", "name": "report.txt", "directory": "C:\\Temp\\demo",
    }
    QUESTION: ClassVar[dict[str, str]] = {"name": "files.corp.example.com", "registered_domain": "example.com"}
    FILE_COLUMNS = "TargetFileName, EcsFileName, EcsFileDirectory"
    QUESTION_COLUMNS = "QueryName, EcsDnsRegisteredDomain"

    def _store(self, tmp_path, test_logger, events, columns):
        source = tmp_path / "events.json"
        source.write_text("".join(json.dumps(event) + "\n" for event in events))
        core = ZircoliteCore(str(self.SHIPPED), ProcessingConfig(no_output=True, disable_progress=True),
                             logger=test_logger)
        try:
            core.run_streaming([str(source)], input_type="json")
            return core.db_connection.execute(f"SELECT {columns} FROM logs ORDER BY row_id").fetchall()
        finally:
            core.close()

    def test_every_key_order_stores_every_part(self, tmp_path, test_logger):
        file_orders = [dict(order) for order in permutations(self.FILE.items())]
        question_orders = [dict(order) for order in permutations(self.QUESTION.items())]
        events = [{"file": order} for order in file_orders]
        events += [{"dns": {"question": order}} for order in question_orders]

        rows = self._store(tmp_path, test_logger, events, f"{self.FILE_COLUMNS}, {self.QUESTION_COLUMNS}")

        whole_file = (self.FILE["path"], self.FILE["name"], self.FILE["directory"], None, None)
        whole_question = (None, None, None, self.QUESTION["name"], self.QUESTION["registered_domain"])
        assert rows == [whole_file] * len(file_orders) + [whole_question] * len(question_orders)

    def test_dotted_keys_map_like_nested_ones(self, tmp_path, test_logger):
        event = {f"file.{key}": value for key, value in self.FILE.items()}
        event |= {f"dns.question.{key}": value for key, value in self.QUESTION.items()}

        rows = self._store(tmp_path, test_logger, [event], f"{self.FILE_COLUMNS}, {self.QUESTION_COLUMNS}")

        assert rows == [(self.FILE["path"], self.FILE["name"], self.FILE["directory"],
                         self.QUESTION["name"], self.QUESTION["registered_domain"])]

    def test_a_part_alone_fills_only_its_own_column(self, tmp_path, test_logger):
        # The whole-value columns stay empty: a rule on TargetFileName or
        # QueryName needs a source that records the whole value.
        events = [
            {"file": dict(self.FILE)},
            {"dns": {"question": dict(self.QUESTION)}},
            {"file": {"name": "ntds.dit"}},
            {"dns": {"question": {"registered_domain": "ufile.io"}}},
        ]

        rows = self._store(tmp_path, test_logger, events, f"{self.FILE_COLUMNS}, {self.QUESTION_COLUMNS}")

        assert rows[2:] == [(None, "ntds.dit", None, None, None), (None, None, None, None, "ufile.io")]

    def test_file_name_leaves_the_event_data_name_alone(self, tmp_path, test_logger):
        # An unmapped file.name would be stored under its last key, "name",
        # which SQLite treats as the same column as Name.
        event_data = {"winlog": {"event_data": {"Name": "AnyDesk"}}}
        file = {"file": {"name": "Other"}}
        events = [event_data | file, file | event_data]

        rows = self._store(tmp_path, test_logger, events, "Name, EcsFileName")

        assert rows == [("AnyDesk", "Other"), ("AnyDesk", "Other")]

    def test_file_transforms_read_the_whole_path(self, default_args_config, test_logger):
        default_args_config.json_input = True
        default_args_config.transform_categories = ["file"]
        processor = StreamingEventProcessor(
            config_file=str(self.SHIPPED), args_config=default_args_config, logger=test_logger
        )
        file = {"path": "C:\\Temp\\my%20report.txt", "name": "my%20report.txt", "directory": "C:\\Temp"}

        for order in permutations(file.items()):
            flat = processor._flatten_event({"file": dict(order)}, "events.json")
            assert flat["TargetFileName_URLDecoded"] == "C:\\Temp\\my report.txt"
