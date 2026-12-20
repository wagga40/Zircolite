"""
Tests for the TemplateEngine class.
"""

import json
import logging
import os
import stat
import sys
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from zircolite import TemplateConfig, TemplateEngine

ROW_EXPORTS = ["exportNDJSON.tmpl", "exportForSplunk.tmpl", "exportForSplunkWithRuleID.tmpl",
               "exportForELK.tmpl", "exportForZinc.tmpl", "exportForTimesketch.tmpl"]


@pytest.mark.parametrize("renderer", ["shipped", "jinja"])
def test_timesketch_preserves_rule_metadata_and_colliding_source_fields(tmp_path, renderer):
    template = Path(__file__).resolve().parents[1] / "templates/exportForTimesketch.tmpl"
    if renderer == "jinja":
        custom = tmp_path / "custom.tmpl"
        custom.write_text("{# Locally customized template #}" + template.read_text())
        template = custom
    time = "2026-01-15T10:30:00.123456Z"
    rule = {"title": "Process start", "id": "r1", "description": "New process", "rule_level": "high"}
    event = {"SystemTime": time, "message": "original message", "datetime": "raw date",
             "timestamp_desc": "original description", "timestamp": "another clock",
             "id": 12, "source_id": 13, "source_source_id": 14, "title": "original title",
             "description": None, "rule_level": "local", "evidence": [10, 11]}
    output = tmp_path / "hits.jsonl"
    engine = TemplateEngine(TemplateConfig(time_field="SystemTime"))
    assert engine.generate_from_template(str(template), str(output), [{**rule, "matches": [event]}])

    pairs = json.loads(output.read_text(), object_pairs_hook=list)
    row = dict(pairs)
    assert len(row) == len(pairs), "duplicate top-level JSON keys"
    assert row == {**rule, "message": "Process start", "datetime": time, "timestamp_desc": "Event time",
                   "SystemTime": time, "source_message": "original message", "source_datetime": "raw date",
                   "source_timestamp_desc": "original description", "source_timestamp": "another clock",
                   "source_source_source_id": 12, "source_id": 13, "source_source_id": 14,
                   "source_title": "original title", "source_description": None,
                   "source_rule_level": "local", "evidence": "[10,11]"}
    assert event["id"] == 12 and "source_source_source_id" not in event


@pytest.mark.parametrize("name", ROW_EXPORTS)
def test_shipped_export_batches_json_without_changing_records(tmp_path, name):
    from zircolite.templates import _make_jinja2_env

    source = Path(__file__).resolve().parents[1] / "templates" / name
    data = [{"title": "Rule <&' café", "id": "r", "description": "a\nb", "rule_level": "high",
             "matches": [{**{f"f{i}": i for i in range(100)}, "title": "event title",
                          "SystemTime": "2026-01-01", "nested": {"z": [1, None], "a": "<&'é"}}]}]
    reference = _make_jinja2_env().from_string(source.read_text()).render(data=data, timeField="SystemTime")
    output = tmp_path / "out.jsonl"
    engine = TemplateEngine(TemplateConfig(time_field="SystemTime"))
    assert engine.generate_from_template(str(source), str(output), data)
    # Keep duplicate metadata/event keys, not only their last decoded value.
    def records(text):
        return [json.loads(line, object_pairs_hook=list) for line in text.splitlines() if line.strip()]
    text = output.read_text(encoding="utf-8")
    actual, expected = records(text), records(reference)
    # Object key ordering is not part of JSON; duplicate keys retain their order.
    assert len(actual) == len(expected)
    for a, b in zip(actual, expected, strict=True):
        assert sorted(a, key=lambda item: item[0]) == sorted(b, key=lambda item: item[0])
    # HTML-sensitive characters stay escaped as tojson escapes them; other
    # text is written as UTF-8 rather than as \u escapes.
    assert "\\u003c" in text and "\\u0026" in text and "\\u0027" in text
    assert not any(character in text for character in "<>&'")
    assert "café" in text


@pytest.mark.parametrize("name", ROW_EXPORTS)
def test_shipped_export_spooled_by_parts_matches_one_pass(tmp_path, name):
    from zircolite.exports import ExportSpool, write_spooled
    from zircolite.templates import _builtin_template

    source = Path(__file__).resolve().parents[1] / "templates" / name
    kind = _builtin_template(source.read_text())
    results = [
        {"title": "One", "id": "1", "description": "d", "rule_level": "low",
         "matches": [{"SystemTime": "2026-01-01", "x": 1}, {"SystemTime": "2026-01-02", "x": 2}]},
        {"title": "Two", "id": "2", "description": "d", "rule_level": "high", "result_type": "correlation",
         "matches": [{"SystemTime": "2026-01-03", "event_ids": ["logs:1"], "group_keys": {"a": "<b>"}}]},
        {"title": "Three", "id": "3", "description": "d", "rule_level": "high", "matches": []},
    ]
    one_pass = tmp_path / "one.jsonl"
    assert TemplateEngine(TemplateConfig(time_field="SystemTime")).generate_from_template(
        str(source), str(one_pass), results)
    spool = ExportSpool(directory=str(tmp_path), kinds=(kind,), time_field="SystemTime")
    first, second = spool.open_part(), spool.open_part()
    for result in results[:2]:
        first.sink(result)
    second.sink(results[2])
    records = [first.finish(), second.finish()]
    assert [record.rows for record in records] == [3, 0]
    spooled = tmp_path / "spooled.jsonl"
    progress = []
    write_spooled(str(spooled), [r.files[kind] for r in records if kind in r.files], False,
                  lambda done, total: progress.append((done, total)))
    assert spooled.read_bytes() == one_pass.read_bytes()
    assert progress[-1] == (spooled.stat().st_size, spooled.stat().st_size)


def test_export_part_keeps_its_first_error_and_removes_its_files(tmp_path):
    from zircolite.exports import ExportError, ExportSpool

    spool = ExportSpool(directory=str(tmp_path), kinds=("ndjson",), time_field="SystemTime")
    part = spool.open_part()
    part.sink({"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 1}]})
    part.sink({"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": object()}]})
    part.sink({"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 2}]})
    with pytest.raises(ExportError):
        part.finish()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("append", [False, True])
def test_shipped_export_failure_leaves_destination_untouched(tmp_path, append):
    source = Path(__file__).resolve().parents[1] / "templates/exportNDJSON.tmpl"
    output = tmp_path / "out.jsonl"
    output.write_text("previous\n")
    data = [{"title": "t", "id": "i", "description": "d", "rule_level": "low",
             "matches": [{"ok": 1}, {"not_json": object()}]}]
    assert not TemplateEngine().generate_from_template(str(source), str(output), data, append=append)
    assert output.read_text() == "previous\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.jsonl"]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows also limits the full path length")
def test_shipped_export_handles_long_output_name(tmp_path):
    source = Path(__file__).resolve().parents[1] / "templates/exportNDJSON.tmpl"
    output = tmp_path / ("x" * 240 + ".jsonl")
    data = [{"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 1}]}]
    assert TemplateEngine().generate_from_template(str(source), str(output), data)
    assert json.loads(output.read_text())["x"] == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX output-file semantics")
@pytest.mark.parametrize("kind", ["fifo", "hardlink"])
@pytest.mark.parametrize("append", [False, True])
def test_shipped_export_preserves_existing_file_identity(tmp_path, kind, append):
    source = Path(__file__).resolve().parents[1] / "templates/exportNDJSON.tmpl"
    output = tmp_path / "out.jsonl"
    linked = tmp_path / "linked.jsonl"
    reader = None
    if kind == "fifo":
        os.mkfifo(output)
        reader = os.open(output, os.O_RDWR | os.O_NONBLOCK)
    else:
        output.write_text("previous\n")
        linked.hardlink_to(output)
    identity = output.stat().st_ino
    data = [{"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 1}]}]
    try:
        assert TemplateEngine().generate_from_template(str(source), str(output), data, append=append)
        assert output.stat().st_ino == identity
        if reader is not None:
            assert stat.S_ISFIFO(output.stat().st_mode)
            text = os.read(reader, 4096).decode()
        else:
            text = linked.read_text()
            assert text.startswith("previous\n") == append
        assert json.loads(text.splitlines()[-1])["x"] == 1
    finally:
        if reader is not None:
            os.close(reader)


def test_summary_retention_uses_captured_template_content(tmp_path):
    source = Path(__file__).resolve().parents[1] / "templates/exportSummaryCSV.tmpl"
    copied = tmp_path / "custom.tmpl"
    copied.write_text(source.read_text())
    engine = TemplateEngine(TemplateConfig(template=[[str(copied)]]))
    assert engine.needs_matches() is False
    copied.write_text("{{ data[0]['matches'][0]['x'] }}")
    # A changed template must not be rendered against summaries captured for
    # the earlier template. New engines still see the customized template.
    output = tmp_path / "summary.csv"
    assert engine.generate_from_template(str(copied), str(output), [
        {"title": "t", "id": "i", "rule_level": "low", "count": 1, "description": "d"}])
    assert '"t","i","low",1,"d"' in output.read_text()
    assert TemplateEngine(TemplateConfig(template=[[str(copied)]])).needs_matches() is True


def test_row_exports_need_no_retained_matches(tmp_path):
    shipped = Path(__file__).resolve().parents[1] / "templates"
    engine = TemplateEngine(TemplateConfig(template=[[str(shipped / "exportForTimesketch.tmpl")],
                                                     [str(shipped / "exportSummaryCSV.tmpl")]]))
    assert engine.needs_matches() is False
    assert engine.row_exports() == {str(shipped / "exportForTimesketch.tmpl"): "timesketch"}


def test_modified_shipped_template_keeps_custom_jinja_behavior(tmp_path):
    source = Path(__file__).resolve().parents[1] / "templates/exportNDJSON.tmpl"
    copied = tmp_path / source.name
    copied.write_text(source.read_text() + "\n{{ data[0]['matches'][0]['value'] }}")
    output = tmp_path / "custom.txt"
    data = [{"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"value": "custom"}]}]
    engine = TemplateEngine(TemplateConfig(template=[[str(copied)]]))
    assert engine.needs_matches() is True
    assert engine.generate_from_template(str(copied), str(output), data)
    assert output.read_text().endswith("custom")


def test_custom_template_is_reread_between_library_calls(tmp_path):
    template = tmp_path / "custom.tmpl"
    output = tmp_path / "out.txt"
    template.write_text("first")
    engine = TemplateEngine()
    assert engine.generate_from_template(str(template), str(output), [])
    template.write_text("second")
    assert engine.generate_from_template(str(template), str(output), [])
    assert output.read_text() == "second"


class TestTemplateEngineInit:
    """Tests for TemplateEngine initialization."""

    def test_init_defaults(self, test_logger):
        """Test TemplateEngine initialization with defaults."""
        engine = TemplateEngine(logger=test_logger)

        assert engine.template == []
        assert engine.template_output == []
        assert engine.time_field == ""

    def test_init_with_templates(self, simple_template, tmp_path, test_logger):
        """Test TemplateEngine initialization with templates."""
        output_file = str(tmp_path / "output.txt")

        tmpl_config = TemplateConfig(
            template=[[simple_template]],
            template_output=[[output_file]],
            time_field="SystemTime"
        )
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        assert len(engine.template) == 1
        assert len(engine.template_output) == 1
        assert engine.time_field == "SystemTime"


class TestTemplateEngineGenerate:
    """Tests for template generation."""

    def test_generate_simple_template(self, simple_template, tmp_path, test_logger, sample_detection_results):
        """Test generating output from simple template."""
        output_file = str(tmp_path / "output.txt")

        tmpl_config = TemplateConfig(
            template=[[simple_template]],
            template_output=[[output_file]]
        )
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        engine.generate_from_template(simple_template, output_file, sample_detection_results)

        assert Path(output_file).exists()

        with open(output_file) as f:
            content = f.read()

        assert "Suspicious PowerShell Command" in content
        assert "high" in content
        assert "2" in content  # count

    def test_generate_json_template(self, json_template, tmp_path, test_logger, sample_detection_results):
        """Test generating JSON output from template."""
        output_file = str(tmp_path / "output.json")

        tmpl_config = TemplateConfig(
            template=[[json_template]],
            template_output=[[output_file]]
        )
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        engine.generate_from_template(json_template, output_file, sample_detection_results)

        assert Path(output_file).exists()

        with open(output_file) as f:
            content = f.read()

        # Should be valid JSON-like structure
        assert '"title":' in content
        assert '"level":' in content

    def test_generate_overwrites_existing_file(self, simple_template, tmp_path, test_logger, sample_detection_results):
        """Test that generate_from_template overwrites (not appends to) existing file."""
        output_file = str(tmp_path / "output.txt")

        # Write initial content
        with open(output_file, 'w') as f:
            f.write("Initial content\n")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(simple_template, output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "Initial content" not in content
        assert "Suspicious PowerShell Command" in content

    def test_generate_with_time_field(self, tmp_path, test_logger, sample_detection_results):
        """Test that timeField is passed to template."""
        template_content = """Time Field: {{ timeField }}
{% for elem in data %}
Rule: {{ elem.title }}
{% endfor %}
"""
        template_file = tmp_path / "time_template.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        tmpl_config = TemplateConfig(time_field="SystemTime")
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "Time Field: SystemTime" in content

    def test_generate_handles_empty_data(self, simple_template, tmp_path, test_logger):
        """Test template generation with empty data."""
        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(simple_template, output_file, [])

        assert Path(output_file).exists()

    def test_generate_handles_template_error(self, tmp_path, test_logger, sample_detection_results):
        """Test handling of template syntax errors."""
        # Create template with syntax error
        bad_template = tmp_path / "bad.tmpl"
        bad_template.write_text("{% for elem in data %}{{ undefined_var.nested }}{% endfor %}")

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)

        # A broken template must be reported and skipped, not abort the run and
        # not leave a half-written file behind pretending to be output.
        engine.generate_from_template(str(bad_template), output_file, sample_detection_results)

        assert not Path(output_file).exists()


class TestTemplateEngineRun:
    """Tests for the run method."""

    def test_run_processes_all_templates(self, tmp_path, test_logger, sample_detection_results):
        """Test that run processes all configured templates."""
        # Create two templates
        template1 = tmp_path / "template1.tmpl"
        template1.write_text("Template 1: {{ data | length }} results")

        template2 = tmp_path / "template2.tmpl"
        template2.write_text("Template 2: {{ data[0].title if data else 'empty' }}")

        output1 = str(tmp_path / "output1.txt")
        output2 = str(tmp_path / "output2.txt")

        tmpl_config = TemplateConfig(
            template=[[str(template1)], [str(template2)]],
            template_output=[[output1], [output2]]
        )
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        engine.run(sample_detection_results)

        assert Path(output1).exists()
        assert Path(output2).exists()

        with open(output1) as f:
            assert "Template 1:" in f.read()

        with open(output2) as f:
            assert "Template 2:" in f.read()

    def test_run_with_no_templates(self, test_logger, sample_detection_results):
        """Test run with no templates configured."""
        tmpl_config = TemplateConfig(template=[], template_output=[])
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)

        # Nothing configured means nothing rendered, and a clean success rather
        # than a crash or a reported failure
        assert engine.run(sample_detection_results) is True


class TestTemplateEngineAppendMode:
    """Tests for the append=True option (issue #132)."""

    def test_default_overwrites(self, simple_template, tmp_path, test_logger, sample_detection_results):
        """By default the engine still overwrites; append flag is False."""
        output_file = str(tmp_path / "out.txt")
        Path(output_file).write_text("preexisting\n")

        engine = TemplateEngine(logger=test_logger)
        assert engine.append is False
        engine.generate_from_template(simple_template, output_file, sample_detection_results)

        content = Path(output_file).read_text()
        assert "preexisting" not in content

    def test_append_via_config_accumulates(self, tmp_path, test_logger, sample_detection_results):
        """Engine-wide append=True keeps previous content and appends."""
        template_file = tmp_path / "tmpl.tmpl"
        template_file.write_text("X")
        output_file = str(tmp_path / "out.txt")

        cfg = TemplateConfig(
            template=[[str(template_file)]],
            template_output=[[output_file]],
            append=True,
        )
        engine = TemplateEngine(template_config=cfg, logger=test_logger)

        engine.generate_from_template(str(template_file), output_file, sample_detection_results)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        assert Path(output_file).read_text() == "XX"

    def test_append_preserves_existing_content(self, tmp_path, test_logger, sample_detection_results):
        """append=True keeps any pre-existing file content untouched."""
        template_file = tmp_path / "tmpl.tmpl"
        template_file.write_text("rendered")
        output_file = tmp_path / "out.txt"
        output_file.write_text("old data\n")

        cfg = TemplateConfig(append=True)
        engine = TemplateEngine(template_config=cfg, logger=test_logger)
        engine.generate_from_template(str(template_file), str(output_file), sample_detection_results)

        assert output_file.read_text() == "old data\nrendered"

    def test_append_per_call_override(self, tmp_path, test_logger, sample_detection_results):
        """The append parameter on generate_from_template overrides the engine setting."""
        template_file = tmp_path / "tmpl.tmpl"
        template_file.write_text("Y")
        output_file = tmp_path / "out.txt"

        engine = TemplateEngine(logger=test_logger)
        # First write
        engine.generate_from_template(str(template_file), str(output_file), sample_detection_results)
        # Force append for the second call
        engine.generate_from_template(
            str(template_file), str(output_file), sample_detection_results, append=True
        )

        assert output_file.read_text() == "YY"

    def test_run_uses_append_setting(self, tmp_path, test_logger, sample_detection_results):
        """run() honours the engine-wide append flag for every configured template."""
        template_file = tmp_path / "tmpl.tmpl"
        template_file.write_text("Z")
        output_file = str(tmp_path / "out.txt")
        Path(output_file).write_text("seed\n")

        cfg = TemplateConfig(
            template=[[str(template_file)]],
            template_output=[[output_file]],
            append=True,
        )
        engine = TemplateEngine(template_config=cfg, logger=test_logger)
        engine.run(sample_detection_results)
        engine.run(sample_detection_results)

        assert Path(output_file).read_text() == "seed\nZZ"


class TestTemplateEngineJinjaFeatures:
    """Tests for Jinja2 template features."""

    def test_template_filters(self, tmp_path, test_logger, sample_detection_results):
        """Test Jinja2 filters in templates."""
        template_content = """
{% for elem in data %}
Title Upper: {{ elem.title | upper }}
Title Length: {{ elem.title | length }}
{% endfor %}
"""
        template_file = tmp_path / "filters.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "SUSPICIOUS POWERSHELL COMMAND" in content

    def test_template_conditionals(self, tmp_path, test_logger, sample_detection_results):
        """Test Jinja2 conditionals in templates."""
        template_content = """
{% for elem in data %}
{% if elem.rule_level == "high" %}
HIGH SEVERITY: {{ elem.title }}
{% elif elem.rule_level == "medium" %}
MEDIUM SEVERITY: {{ elem.title }}
{% endif %}
{% endfor %}
"""
        template_file = tmp_path / "conditionals.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "HIGH SEVERITY: Suspicious PowerShell Command" in content
        assert "MEDIUM SEVERITY: CMD Execution" in content

    def test_template_loops_with_matches(self, tmp_path, test_logger, sample_detection_results):
        """Test iterating over matches in template."""
        template_content = """
{% for elem in data %}
Rule: {{ elem.title }}
Matches:
{% for match in elem.matches %}
  - {{ match.CommandLine | default('N/A') }}
{% endfor %}
{% endfor %}
"""
        template_file = tmp_path / "matches.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "powershell.exe -c whoami" in content
        assert "powershell.exe -encodedCommand abc" in content

    def test_template_tojson_filter(self, tmp_path, test_logger, sample_detection_results):
        """Test Jinja2 tojson filter."""
        template_content = """
{% for elem in data %}
{
    "title": {{ elem.title | tojson }},
    "tags": {{ elem.tags | tojson }}
}
{% endfor %}
"""
        template_file = tmp_path / "json.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        # tojson should properly escape strings
        assert '"Suspicious PowerShell Command"' in content

    def test_template_with_special_characters(self, tmp_path, test_logger):
        """Test template handling of special characters in data."""
        data = [{
            "title": "Rule with 'quotes' and \"double quotes\"",
            "rule_level": "high",
            "count": 1,
            "matches": [{"CommandLine": "cmd.exe /c \"echo test\""}]
        }]

        template_content = """
{% for elem in data %}
Title: {{ elem.title }}
{% for match in elem.matches %}
Cmd: {{ match.CommandLine }}
{% endfor %}
{% endfor %}
"""
        template_file = tmp_path / "special.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, data)

        assert Path(output_file).exists()

    def test_template_with_unicode(self, tmp_path, test_logger):
        """Test template handling of unicode content."""
        data = [{
            "title": "Unicode Rule 日本語 中文",
            "rule_level": "high",
            "count": 1,
            "matches": [{"CommandLine": "echo 你好世界"}]
        }]

        template_content = """
{% for elem in data %}
Title: {{ elem.title }}
{% endfor %}
"""
        template_file = tmp_path / "unicode.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, data)

        with open(output_file, encoding='utf-8') as f:
            content = f.read()

        assert "日本語" in content
        assert "中文" in content


class TestTemplateEngineExportFormats:
    """Tests for different export template formats."""

    def test_splunk_style_template(self, tmp_path, test_logger, sample_detection_results):
        """Test Splunk-style export template."""
        template_content = """{% for elem in data %}{% for match in elem.matches %}
{{ match | tojson }}
{% endfor %}{% endfor %}"""

        template_file = tmp_path / "splunk.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.txt")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        assert Path(output_file).exists()

    def test_csv_style_template(self, tmp_path, test_logger, sample_detection_results):
        """Test CSV-style export template."""
        template_content = """title,level,count
{% for elem in data -%}
{{ elem.title }},{{ elem.rule_level }},{{ elem.count }}
{% endfor %}"""

        template_file = tmp_path / "csv.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.csv")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert "title,level,count" in content
        assert "Suspicious PowerShell Command,high,2" in content

    def test_timesketch_template_uses_sanitized_timefield(self, tmp_path, test_logger):
        """Timesketch template must populate 'datetime' using the sanitized time field.

        Reproduces the bug where ECS/Elastic JSON events have '@timestamp' in
        the raw data, but the streaming processor stores it as 'timestamp'
        (stripping the '@'). The template's timeField must match the column name.
        """
        ts_value = "2024-03-01T23:05:25.150Z"
        data = [{
            "title": "Test Rule",
            "id": "abc-123",
            "description": "Test",
            "rule_level": "high",
            "matches": [
                {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "EventID": "11",
                    "timestamp": ts_value,
                    "EventTime": "2024-03-01T23:05:27.220Z",
                    "Image": "C:\\test.exe",
                }
            ],
        }]

        template_file = Path(__file__).parent.parent / "templates" / "exportForTimesketch.tmpl"
        assert template_file.exists(), (
            f"Shipped Timesketch template missing at {template_file} — packaging bug"
        )

        output_file = str(tmp_path / "timesketch.json")

        # 'timestamp' is the sanitized name (what the streaming processor stores)
        tmpl_config = TemplateConfig(time_field="timestamp")
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, data)

        with open(output_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                assert record["datetime"] == ts_value, (
                    f"datetime should be '{ts_value}', got '{record['datetime']}'"
                )

    def test_timesketch_template_empty_with_unsanitized_field(self, tmp_path, test_logger):
        """Demonstrate the original bug: '@timestamp' as timeField yields empty datetime."""
        data = [{
            "title": "Test Rule",
            "id": "abc-123",
            "description": "Test",
            "rule_level": "high",
            "matches": [
                {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "timestamp": "2024-03-01T23:05:25.150Z",
                }
            ],
        }]

        template_file = Path(__file__).parent.parent / "templates" / "exportForTimesketch.tmpl"
        assert template_file.exists(), (
            f"Shipped Timesketch template missing at {template_file} — packaging bug"
        )

        output_file = str(tmp_path / "timesketch_bad.json")

        # '@timestamp' would NOT match the 'timestamp' column — the old bug
        tmpl_config = TemplateConfig(time_field="@timestamp")
        engine = TemplateEngine(template_config=tmpl_config, logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, data)

        with open(output_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                assert record["datetime"] == "", (
                    "With unsanitized '@timestamp', datetime should be empty"
                )

    def test_elk_style_template(self, tmp_path, test_logger, sample_detection_results):
        """Test the Elasticsearch/ELK export template, which is plain NDJSON."""
        template_content = """{% for elem in data %}{% for match in elem.matches %}
{"index":{}}
{"rule_title":{{ elem.title | tojson }},"rule_level":{{ elem.rule_level | tojson }},"event":{{ match | tojson }}}
{% endfor %}{% endfor %}"""

        template_file = tmp_path / "elk.tmpl"
        template_file.write_text(template_content)

        output_file = str(tmp_path / "output.ndjson")

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        with open(output_file) as f:
            content = f.read()

        assert '{"index":{}}' in content
        assert '"rule_title":' in content


class TestTemplateEngineAttackNavigatorHelpers:
    """Tests for ATT&CK Navigator helpers used in templates (_extract_attack_techniques, collect_navigator_techniques)."""

    def test_extract_attack_techniques_filter(self, tmp_path, test_logger, sample_detection_results):
        """Template filter extract_attack_techniques returns technique IDs from tags."""
        template_content = """{% for elem in data %}
Techniques: {{ elem.tags | extract_attack_techniques | join(',') }}
{% endfor %}"""
        template_file = tmp_path / "attack.tmpl"
        template_file.write_text(template_content)
        output_file = str(tmp_path / "attack_out.txt")
        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)
        with open(output_file) as f:
            content = f.read()
        assert "T1059.001" in content

    def test_collect_navigator_techniques_global(self, tmp_path, test_logger, sample_detection_results):
        """Template global collect_navigator_techniques builds Navigator technique list."""
        template_content = """{% set nav = collect_navigator_techniques(data) %}
{% for t in nav %}
{{ t.techniqueID }}: {{ t.score }} {{ t.color }}
{% endfor %}"""
        template_file = tmp_path / "navigator.tmpl"
        template_file.write_text(template_content)
        output_file = str(tmp_path / "nav_out.txt")
        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)
        with open(output_file) as f:
            content = f.read()
        assert "T1059.001" in content
        assert "#" in content
        assert "2" in content

    def test_collect_navigator_techniques_merges_same_technique(self, tmp_path, test_logger):
        """When two detections share the same technique, score is summed and level is max."""
        data = [
            {"title": "Rule A", "tags": ["attack.t1059.001"], "rule_level": "medium", "count": 1},
            {"title": "Rule B", "tags": ["attack.t1059.001"], "rule_level": "high", "count": 2},
        ]
        template_content = """{% set nav = collect_navigator_techniques(data) %}
{% for t in nav %}{{ t.techniqueID }}|{{ t.score }}|{{ t.color }}{% endfor %}"""
        template_file = tmp_path / "nav_merge.tmpl"
        template_file.write_text(template_content)
        output_file = str(tmp_path / "nav_merge_out.txt")
        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), output_file, data)
        with open(output_file) as f:
            content = f.read()
        assert "T1059.001" in content
        assert "|3|" in content
        assert "#ff6600" in content

    def test_attack_navigator_template_outputs_structured_layer(self, tmp_path, test_logger):
        """The shipped Navigator template emits parseable severity-based layer JSON."""
        data = [
            {
                "title": "Rule A",
                "id": "rule-a",
                "tags": ["attack.execution", "attack.t1059.001"],
                "rule_level": "medium",
                "count": 1,
            },
            {
                "title": "Rule B",
                "id": "rule-b",
                "tags": ["attack.execution", "attack.t1059.001"],
                "rule_level": "high",
                "count": 2,
            },
        ]
        template_file = Path(__file__).parent.parent / "templates" / "exportForAttackNavigator.tmpl"
        output_file = tmp_path / "navigator.json"

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), str(output_file), data)

        layer = json.loads(output_file.read_text())
        assert layer["name"] == "Zircolite Detected ATT&CK Techniques"
        assert layer["description"] == "ATT&CK techniques detected by Zircolite, colored by maximum rule severity"
        assert {item["label"] for item in layer["legendItems"]} >= {"High", "Medium", "Low"}

        technique = layer["techniques"][0]
        assert technique["techniqueID"] == "T1059.001"
        assert technique["tactic"] == "execution"
        assert technique["score"] == 3
        assert technique["color"] == "#ff6600"
        assert technique["comment"] == "3 hits across 2 rules; max severity: high"
        assert technique["metadata"] == [
            {"name": "Event Count", "value": "3"},
            {"name": "Max Severity", "value": "high"},
            {"name": "Rule Count", "value": "2"},
            {"name": "Rules", "value": "Rule B (rule-b); Rule A (rule-a)"},
        ]

    def test_attack_navigator_template_handles_empty_data(self, tmp_path, test_logger):
        """Navigator export still creates a valid empty layer."""
        template_file = Path(__file__).parent.parent / "templates" / "exportForAttackNavigator.tmpl"
        output_file = tmp_path / "navigator_empty.json"

        engine = TemplateEngine(logger=test_logger)
        engine.generate_from_template(str(template_file), str(output_file), [])

        layer = json.loads(output_file.read_text())
        assert layer["techniques"] == []

    def test_generate_from_template_reports_the_real_error(self, tmp_path, sample_detection_results):
        """A failure must return False and name the cause, not just 'template error'.

        The generic message sent the real exception to debug only, so a pipeline
        whose export silently produced nothing had to re-run the whole analysis
        with --debug to find out why.
        """
        mock_logger = MagicMock()
        output_file = str(tmp_path / "out.txt")
        engine = TemplateEngine(logger=mock_logger)

        written = engine.generate_from_template(
            "/nonexistent/template.tmpl", output_file, sample_detection_results
        )

        assert written is False
        mock_logger.error.assert_called_once()
        message = mock_logger.error.call_args[0][0]
        assert "out.txt" in message
        assert "No such file" in message

    def test_generate_from_template_overwrites_existing(self, tmp_path, sample_detection_results):
        """Template output should overwrite (not append to) existing files."""
        template_file = tmp_path / "tmpl.tmpl"
        template_file.write_text("{{ data | length }}")
        output_file = str(tmp_path / "out.txt")

        engine = TemplateEngine()
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)
        engine.generate_from_template(str(template_file), output_file, sample_detection_results)

        content = open(output_file).read()
        expected = str(len(sample_detection_results))
        assert content == expected


class TestSummaryCsvTemplateIsParseableCsv:
    """The shipped CSV summary must survive a CSV reader.

    It escaped every text column with `tojson`, which escapes for JSON: an
    apostrophe in a rule title came out as \\u0027, an ampersand as \\u0026, and
    an embedded double quote as \\" rather than the doubled "" a CSV reader
    expects -- so the row silently lost its column boundaries.
    """

    TEMPLATE = Path(__file__).parent.parent / "templates" / "exportSummaryCSV.tmpl"

    def _render(self, tmp_path, data):
        from zircolite.config import TemplateConfig
        from zircolite.templates import TemplateEngine

        out = tmp_path / "summary.csv"
        engine = TemplateEngine(
            TemplateConfig(template=[[str(self.TEMPLATE)]], template_output=[[str(out)]]),
            logger=logging.getLogger("test"),
        )
        engine.run(data)
        return out.read_text()

    def test_quotes_apostrophes_and_separators_survive_a_csv_reader(self, tmp_path):
        import csv
        import io

        data = [{
            "title": 'Rule with "quotes", a comma and an apostrophe\'s tail',
            "id": "rule-001",
            "rule_level": "high",
            "count": 3,
            "description": "A & B <tag>\nsecond line",
        }]

        rendered = self._render(tmp_path, data)
        rows = [r for r in csv.reader(io.StringIO(rendered)) if r]

        assert rows[0] == [
            "rule_title", "rule_id", "rule_level", "count", "description"
        ]
        assert len(rows[1]) == 5, f"row split into {len(rows[1])} columns: {rows[1]}"
        assert rows[1][0] == 'Rule with "quotes", a comma and an apostrophe\'s tail'
        assert rows[1][3] == "3"
        assert "\\u0027" not in rendered and "\\u0026" not in rendered
        # Folded to one row so a multi-line description cannot break the table
        assert rows[1][4] == "A & B <tag> second line"


class TestTemplatesSerialiseAnyMatch:
    """Every per-match template must emit valid JSON whatever the match holds.

    Keys were written between bare quotes, so a field name carrying a quote or
    backslash (split-derived names can) broke the document. Correlation alerts
    add nested values: targets that map one scalar per field (Elasticsearch,
    Zinc, Timesketch) receive them as JSON text.
    """

    TEMPLATES = Path(__file__).parent.parent / "templates"
    KEY = 'odd"key\\name'
    MATCH: ClassVar[dict] = {
        "row_id": 1,
        "SystemTime": "2026-01-01T00:00:00Z",
        KEY: "v",
        "group_keys": {"Host": "h"},
        "event_ids": ["0:1", "0:2"],
    }
    DATA: ClassVar[list] = [{
        "title": "t", "id": "i", "description": "d", "rule_level": "high",
        "sigmafile": "", "tags": ["attack.execution"], "matches": [MATCH],
    }]

    def _render(self, tmp_path, name):
        template = self.TEMPLATES / name
        out = tmp_path / "out.txt"
        engine = TemplateEngine(
            TemplateConfig(template=[[str(template)]], template_output=[[str(out)]], time_field="SystemTime"),
            logger=logging.getLogger("test"),
        )
        assert engine.generate_from_template(str(template), str(out), self.DATA)
        return out.read_text()

    @pytest.mark.parametrize("name,nested", [
        ("exportForSplunk.tmpl", True),
        ("exportForSplunkWithRuleID.tmpl", True),
        ("exportNDJSON.tmpl", True),
        ("exportForELK.tmpl", False),
        ("exportForTimesketch.tmpl", False),
        ("exportForZinc.tmpl", False),
    ])
    def test_every_line_is_a_json_document(self, tmp_path, name, nested):
        lines = [line for line in self._render(tmp_path, name).splitlines() if line.strip()]
        documents = [json.loads(line) for line in lines]
        document = documents[-1]

        assert document[self.KEY] == "v"
        if nested:
            assert document["group_keys"] == {"Host": "h"}
            assert document["event_ids"] == ["0:1", "0:2"]
        else:
            assert json.loads(document["group_keys"]) == {"Host": "h"}
            assert json.loads(document["event_ids"]) == ["0:1", "0:2"]


class TestBuiltinSarifAndStreaming:
    """Parity, spooling, multi-export dedup, move=True, and Jinja streaming tests."""

    SARIF_TEMPLATE = Path(__file__).resolve().parents[1] / "templates" / "exportForSARIF.tmpl"

    @pytest.mark.parametrize("case", ["empty", "zero_matches", "single", "multi_and_duplicate", "special_chars"])
    def test_builtin_sarif_matches_jinja_for_direct_and_spooled_exports(self, tmp_path, case, monkeypatch):
        from zircolite import exports
        from zircolite.exports import ExportSpool, write_spooled
        from zircolite.templates import _make_jinja2_env, builtin_template_kind

        assert builtin_template_kind(self.SARIF_TEMPLATE) == "sarif"
        datasets = {
            "empty": [],
            "zero_matches": [
                {"id": "r0", "title": "Quiet", "description": "No hits", "rule_level": "low",
                 "tags": ["attack.discovery"], "matches": []},
            ],
            "single": [
                {"id": "r1", "title": "High hit", "description": "Desc", "rule_level": "high",
                 "tags": ["attack.execution"], "matches": [{"SystemTime": "2026-01-01", "x": 1}]},
            ],
            "multi_and_duplicate": [
                {"id": "r1", "title": "Crit", "description": "First", "rule_level": "critical",
                 "tags": ["attack.t1059"], "matches": [{"a": 1}, {"a": 2}]},
                {"id": "r2", "title": "Med", "description": "Second", "rule_level": "medium",
                 "tags": [], "matches": [{"b": 3}]},
                {"id": "r3", "title": "Info", "description": "Third", "rule_level": "informational",
                 "tags": ["attack.discovery"], "matches": []},
                {"id": "r1", "title": "Crit", "description": "First", "rule_level": "critical",
                 "tags": ["attack.t1059"], "matches": [{"a": 4}]},
            ],
            "special_chars": [
                {"id": "r<&'\"1", "title": "Rule <&'\" café 日本語", "description": "line1\nline2 <&'\"",
                 "rule_level": "unknown", "tags": ["tag<1>", "tag&'2"],
                 "matches": [{"cmd": "echo '<&\">' && café", "nested": {"k": [1, None, "日本語"]}}, {}]},
            ],
        }
        data = datasets[case]
        expected_text = _make_jinja2_env().from_string(self.SARIF_TEMPLATE.read_text(encoding="utf-8")).render(
            data=data, timeField="SystemTime"
        )
        expected = json.loads(expected_text)

        direct_out = tmp_path / "direct.sarif"
        engine = TemplateEngine(TemplateConfig(time_field="SystemTime"))
        assert engine.generate_from_template(str(self.SARIF_TEMPLATE), str(direct_out), data)
        direct_text = direct_out.read_text(encoding="utf-8")
        assert json.loads(direct_text) == expected
        if case == "special_chars":
            assert not any(ch in direct_text for ch in "<>&'")
            assert "café" in direct_text and "日本語" in direct_text

        spool_dir = tmp_path / "spool"
        spool_dir.mkdir()
        spool = ExportSpool(directory=str(spool_dir), kinds=("sarif",), time_field="SystemTime")
        parts = []
        for idx in range(0, len(data), 1):
            part = spool.open_part()
            part.sink(data[idx])
            parts.append(part.finish())
        summaries = [{k: v for k, v in elem.items() if k != "matches"} for elem in data]
        files = [record.files["sarif"] for record in parts if "sarif" in record.files]

        # Test tight chunk sizes so splits land before, on, and after newlines.
        from zircolite.exports import _sarif_header, _sarif_spooled_chunks

        total_bytes = sum(Path(p).stat().st_size for p in files)
        monkeypatch.setattr(exports, "COPY_BYTES", 1)
        one_byte_out = b"".join(_sarif_spooled_chunks(_sarif_header(summaries), files, total_bytes, None))
        assert json.loads(one_byte_out.decode("utf-8")) == expected

        for chunk_size in (2, 7, 64, 1 << 20):
            monkeypatch.setattr(exports, "COPY_BYTES", chunk_size)
            spooled_out = tmp_path / f"spooled_{chunk_size}.sarif"
            progress = []
            write_spooled(str(spooled_out), files, False,
                          lambda done, total, _p=progress: _p.append((done, total)),
                          kind="sarif", summaries=summaries, move=True)
            assert json.loads(spooled_out.read_text(encoding="utf-8")) == expected
            for path in files:
                assert Path(path).exists(), "SARIF must never move a part file"
            if files:
                assert progress[-1][0] == progress[-1][1]

    def test_modified_sarif_template_falls_back_to_jinja(self, tmp_path):
        from zircolite.templates import builtin_template_kind

        modified = tmp_path / "exportForSARIF.tmpl"
        modified.write_text(self.SARIF_TEMPLATE.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        assert builtin_template_kind(modified) is None
        engine = TemplateEngine(TemplateConfig(template=[[str(modified)]]))
        assert engine.needs_matches() is True
        assert engine.row_exports() == {}

    def test_multi_export_reads_matches_once_and_matches_single_exports(self, tmp_path):
        from zircolite.exports import ExportSpool, export_rows, export_sarif_results, write_spooled

        class CountingMatches:
            def __init__(self, rows):
                self._rows = list(rows)
                self.iters = 0

            def __len__(self):
                return len(self._rows)

            def __iter__(self):
                self.iters += 1
                return iter(self._rows)

        raw_rows = [
            {"SystemTime": "2026-01-01", "title": "src", "x": 1, "nested": {"k": [1, "<&'>"]}},
            {"SystemTime": "2026-01-02", "plain": "hello", "num": 42},
            {},
        ]
        counted = CountingMatches(raw_rows)
        result = {"title": "R1", "id": "id1", "description": "desc", "rule_level": "high",
                  "tags": ["attack.execution"], "matches": counted}
        kinds = ("ndjson", "splunk", "splunk-id", "elk", "zinc", "timesketch", "sarif")
        spool = ExportSpool(directory=str(tmp_path / "spool"), kinds=kinds, time_field="SystemTime")
        Path(spool.directory).mkdir()
        part = spool.open_part()
        part.sink(result)
        record = part.finish()

        assert counted.iters == 1
        assert record.rows == 3
        plain_result = {**result, "matches": raw_rows}
        for kind in kinds:
            out = tmp_path / f"{kind}.out"
            write_spooled(str(out), [record.files[kind]], False, kind=kind,
                          summaries=[{k: v for k, v in result.items() if k != "matches"}])
            if kind == "sarif":
                expected = b"".join(export_sarif_results(plain_result))
                assert Path(record.files[kind]).read_bytes() == expected
                parsed = json.loads(out.read_text(encoding="utf-8"))
                assert len(parsed["runs"][0]["results"]) == 3
            else:
                assert out.read_bytes() == b"".join(export_rows(kind, [plain_result], "SystemTime"))

    def test_zinc_export_yields_one_chunk_per_match(self):
        from zircolite.exports import export_rows

        result = {"title": "R", "id": "1", "description": "d", "rule_level": "low",
                  "matches": [{"a": 1}, {"a": 2}]}
        chunks = list(export_rows("zinc", [result], "SystemTime"))
        assert len(chunks) == 2
        assert all(chunk.startswith(b'{ "index" : { "_index" : "zircolite" } } \n') for chunk in chunks)

    def test_write_spooled_move_and_exdev_fallback(self, tmp_path, monkeypatch):
        from zircolite.exports import ExportSpool, write_spooled

        spool = ExportSpool(directory=str(tmp_path / "spool"), kinds=("ndjson",), time_field="SystemTime")
        Path(spool.directory).mkdir()
        part = spool.open_part()
        part.sink({"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 1}]})
        rec = part.finish()
        part_path = Path(rec.files["ndjson"])
        part_inode = part_path.stat().st_ino
        dest = tmp_path / "moved.jsonl"
        progress = []
        previous_umask = os.umask(0o027) if os.name == "posix" else None
        try:
            write_spooled(str(dest), [str(part_path)], False, lambda d, t: progress.append((d, t)),
                          kind="ndjson", move=True)
            if os.name == "posix":
                reference = tmp_path / "reference.jsonl"
                reference.write_bytes(b"")
                assert stat.S_IMODE(dest.stat().st_mode) == stat.S_IMODE(reference.stat().st_mode) == 0o640
        finally:
            if previous_umask is not None:
                os.umask(previous_umask)
        assert not part_path.exists()
        assert dest.stat().st_ino == part_inode
        assert progress == [(dest.stat().st_size, dest.stat().st_size)]

        import errno

        part2 = spool.open_part()
        part2.sink({"title": "t", "id": "i", "description": "d", "rule_level": "low", "matches": [{"x": 2}]})
        rec2 = part2.finish()
        part2_path = Path(rec2.files["ndjson"])
        dest2 = tmp_path / "copied.jsonl"
        real_replace = os.replace

        def fail_cross_device(src, dst):
            if Path(src) == part2_path:
                raise OSError(errno.EXDEV, "cross-device link")
            return real_replace(src, dst)

        monkeypatch.setattr(os, "replace", fail_cross_device)
        write_spooled(str(dest2), [str(part2_path)], False, kind="ndjson", move=True)
        assert json.loads(dest2.read_text(encoding="utf-8"))["x"] == 2
        assert part2_path.exists()

    @pytest.mark.parametrize("existing,append", [(False, False), (True, False), (True, True)])
    def test_streaming_jinja_error_leaves_destination_untouched(self, tmp_path, existing, append):
        template = tmp_path / "failing.tmpl"
        template.write_text("HEADER\n{% for elem in data %}{{ elem.title }}\n{{ 1 / elem.div }}{% endfor %}")
        output = tmp_path / "out.txt"
        if existing:
            output.write_text("previous\n")
        data = [{"title": "ok", "div": 1}, {"title": "boom", "div": 0}]
        engine = TemplateEngine()
        assert engine.generate_from_template(str(template), str(output), data, append=append) is False
        if existing:
            assert output.read_text() == "previous\n"
        else:
            assert not output.exists()
        assert sorted(p.name for p in tmp_path.iterdir()) == (
            ["failing.tmpl", "out.txt"] if existing else ["failing.tmpl"]
        )

    def test_template_engine_reuses_jinja_environment(self, tmp_path, monkeypatch):
        from zircolite import templates as templates_mod

        calls = 0
        real_make = templates_mod._make_jinja2_env

        def counting_make():
            nonlocal calls
            calls += 1
            return real_make()

        monkeypatch.setattr(templates_mod, "_make_jinja2_env", counting_make)
        t1 = tmp_path / "a.tmpl"
        t2 = tmp_path / "b.tmpl"
        t1.write_text("A:{{ data | length }}")
        t2.write_text("B:{{ data | length }}")
        engine = TemplateEngine()
        assert engine.generate_from_template(str(t1), str(tmp_path / "a.txt"), [{"x": 1}])
        assert engine.generate_from_template(str(t2), str(tmp_path / "b.txt"), [{"x": 1}, {"x": 2}])
        assert calls == 1
        assert (tmp_path / "a.txt").read_text() == "A:1"
        assert (tmp_path / "b.txt").read_text() == "B:2"
