"""Run the source examples from the guides with the checkout's Python and fixtures."""

import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def checkout(tmp_path):
    shutil.copytree(ROOT / "tests/fixtures", tmp_path / "tests/fixtures")
    return tmp_path


def section(page, heading):
    text = (ROOT / page).read_text(encoding="utf-8")
    return text.split(f"\n{heading}\n", 1)[1].split("\n##", 1)[0]


def run_example(checkout, arguments):
    result = subprocess.run(
        [sys.executable, str(ROOT / "zircolite.py"), *shlex.split(arguments, comments=True)],
        cwd=checkout, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, (result.stdout + result.stderr)[-1500:]
    return result.stdout


@pytest.mark.parametrize("page,launcher", [
    ("README.md", "python3"),
    ("docs/README.md", "pdm run python3"),
    ("docs/README.md", "uv run python3"),
])
def test_quick_start_finds_bitsadmin(checkout, page, launcher):
    quick_start = section(page, "## Quick start")
    command = re.search(rf"^{launcher} zircolite\.py (.+)$", quick_start, re.MULTILINE)
    assert command, f"Missing {launcher} example in {page}"
    run_example(checkout, command[1])
    detection, = json.loads((checkout / "detected_events.json").read_text(encoding="utf-8"))
    assert "bitsadmin" in detection["title"].lower()
    assert detection["rule_level"] == "medium"
    assert detection["count"] == 1


def test_generated_config_example_scans_the_sample(checkout):
    guide = section("docs/Usage.md", "### YAML configuration")
    generate, scan, *_ = re.findall(r"^python3 zircolite\.py (.+)$", guide, re.MULTILINE)
    run_example(checkout, generate)
    run_example(checkout, scan)
    detection, = json.loads((checkout / "detected_events.json").read_text(encoding="utf-8"))
    assert detection["matches"][0]["OriginalLogfile"] == "sample_bitsadmin.evtx"


def test_rule_example_exercises_a_matching_rule(checkout):
    guide = section("docs/Usage.md", "### Rule testing")
    cases = guide.split("```json\n", 1)[1].split("```", 1)[0]
    (checkout / "rule_tests.json").write_text(cases, encoding="utf-8")
    command, = re.findall(r"^python3 zircolite\.py (.+)$", guide, re.MULTILINE)
    assert "Passed: 1" in run_example(checkout, command)
