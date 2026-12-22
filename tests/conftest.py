"""
Shared pytest fixtures for Zircolite test suite.
"""

import json
import os
import shutil
import sys
import time
from argparse import Namespace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

# The command line caches rule analysis in the user's cache directory; tests,
# and the CLI subprocesses they start, use one of their own.
if "ZIRCOLITE_CACHE_DIR" not in os.environ:
    import atexit
    import tempfile

    os.environ["ZIRCOLITE_CACHE_DIR"] = tempfile.mkdtemp(prefix="zircolite-test-cache-")
    atexit.register(shutil.rmtree, os.environ["ZIRCOLITE_CACHE_DIR"], ignore_errors=True)

import contextlib

from zircolite import (
    init_logger,
)

# =============================================================================
# Field Mappings Configuration Fixtures
# =============================================================================

@pytest.fixture
def minimal_field_mappings():
    """Minimal field mappings configuration for testing."""
    return {
        "exclusions": ["xmlns"],
        "useless": [None],
        "mappings": {
            "Event.System.EventID": "EventID",
            "Event.System.Channel": "Channel",
            "Event.System.Computer": "Computer",
            "Event.System.TimeCreated.#attributes.SystemTime": "SystemTime",
            "Event.EventData.CommandLine": "CommandLine",
            "Event.EventData.Image": "Image",
            "Event.EventData.User": "User",
            "Event.EventData.TargetFilename": "TargetFileName",
            "Event.EventData.ParentImage": "ParentImage",
        },
        "alias": {},
        "split": {
            "Hashes": {"separator": ",", "equal": "="}
        },
        "transforms_enabled": False,
        "transforms": {}
    }


@pytest.fixture
def field_mappings_with_transforms():
    """Field mappings with transforms enabled for testing."""
    return {
        "exclusions": ["xmlns"],
        "useless": [None],
        "mappings": {
            "Event.System.EventID": "EventID",
            "Event.EventData.CommandLine": "CommandLine",
        },
        "alias": {
            "CommandLine": "cmd"
        },
        "split": {},
        "transforms_enabled": True,
        "transforms": {
            "proctitle": [{
                "info": "Proctitle HEX to ASCII",
                "type": "python",
                "code": "def transform(param):\n\treturn param.upper()",
                "alias": False,
                "alias_name": "",
                "source_condition": ["auditd_input"],
                "enabled": True
            }]
        }
    }


@pytest.fixture
def field_mappings_file(tmp_path, minimal_field_mappings):
    """Create a temporary field mappings JSON file."""
    config_file = tmp_path / "fieldMappings.json"
    config_file.write_text(json.dumps(minimal_field_mappings))
    return str(config_file)


@pytest.fixture
def field_mappings_file_with_transforms(tmp_path, field_mappings_with_transforms):
    """Create a temporary field mappings JSON file with transforms."""
    config_file = tmp_path / "fieldMappings_transforms.json"
    config_file.write_text(json.dumps(field_mappings_with_transforms))
    return str(config_file)


@pytest.fixture
def field_mappings_yaml_file(tmp_path, minimal_field_mappings):
    """Create a temporary field mappings YAML file."""
    config_file = tmp_path / "fieldMappings.yaml"
    config_file.write_text(yaml.dump(minimal_field_mappings, default_flow_style=False))
    return str(config_file)


@pytest.fixture
def field_mappings_yml_file(tmp_path, minimal_field_mappings):
    """Create a temporary field mappings YAML file with .yml extension."""
    config_file = tmp_path / "fieldMappings.yml"
    config_file.write_text(yaml.dump(minimal_field_mappings, default_flow_style=False))
    return str(config_file)


@pytest.fixture
def field_mappings_yaml_with_transforms(tmp_path, field_mappings_with_transforms):
    """Create a temporary field mappings YAML file with transforms."""
    config_file = tmp_path / "fieldMappings_transforms.yaml"
    config_file.write_text(yaml.dump(field_mappings_with_transforms, default_flow_style=False))
    return str(config_file)


@pytest.fixture
def field_mappings_yaml_with_comments(tmp_path, minimal_field_mappings):
    """Create a YAML config with comments to verify parsing."""
    yaml_content = """# Field mappings configuration
# This is a test file with comments

exclusions:
  - xmlns  # Exclude XML namespace attributes

useless:
  - null

# Map nested fields to simple names
mappings:
  Event.System.EventID: EventID
  Event.System.Channel: Channel
  Event.System.Computer: Computer
  Event.System.TimeCreated.#attributes.SystemTime: SystemTime
  Event.EventData.CommandLine: CommandLine
  Event.EventData.Image: Image
  Event.EventData.User: User
  Event.EventData.TargetFilename: TargetFileName
  Event.EventData.ParentImage: ParentImage

alias: {}

split:
  Hashes:
    separator: ","
    equal: "="

transforms_enabled: false
transforms: {}
"""
    config_file = tmp_path / "fieldMappings_commented.yaml"
    config_file.write_text(yaml_content)
    return str(config_file)


# =============================================================================
# Sample Event Data Fixtures
# =============================================================================

@pytest.fixture
def sample_windows_event():
    """Sample Windows Event log entry (flattened JSON structure)."""
    return {
        "Event": {
            "System": {
                "EventID": 1,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": "WORKSTATION01",
                "TimeCreated": {
                    "#attributes": {
                        "SystemTime": "2024-01-15T10:30:00.000Z"
                    }
                },
                "Provider": {
                    "#attributes": {
                        "Name": "Microsoft-Windows-Sysmon"
                    }
                }
            },
            "EventData": {
                "CommandLine": "powershell.exe -encodedCommand SGVsbG8gV29ybGQ=",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "User": "WORKSTATION01\\admin",
                "ParentImage": "C:\\Windows\\explorer.exe",
                "ProcessId": "1234",
                "ParentProcessId": "5678",
                "Hashes": "MD5=abc123,SHA256=def456"
            }
        }
    }


@pytest.fixture
def sample_windows_events_list():
    """List of sample Windows events for batch testing."""
    return [
        {
            "Event": {
                "System": {
                    "EventID": 1,
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WORKSTATION01",
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:30:00.000Z"}}
                },
                "EventData": {
                    "CommandLine": "cmd.exe /c whoami",
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "User": "WORKSTATION01\\admin"
                }
            }
        },
        {
            "Event": {
                "System": {
                    "EventID": 3,
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WORKSTATION01",
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:31:00.000Z"}}
                },
                "EventData": {
                    "DestinationIp": "192.168.1.100",
                    "DestinationPort": "443",
                    "Image": "C:\\Windows\\System32\\cmd.exe"
                }
            }
        },
        {
            "Event": {
                "System": {
                    "EventID": 11,
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WORKSTATION01",
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-01-15T10:32:00.000Z"}}
                },
                "EventData": {
                    "TargetFilename": "C:\\Users\\admin\\malware.exe",
                    "Image": "C:\\Windows\\explorer.exe"
                }
            }
        }
    ]


@pytest.fixture
def sample_xml_event():
    """Sample XML Windows Event for testing."""
    return '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
        <EventID>1</EventID>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
        <Computer>WORKSTATION01</Computer>
        <TimeCreated SystemTime="2024-01-15T10:30:00.000Z"/>
    </System>
    <EventData>
        <Data Name="CommandLine">powershell.exe -ExecutionPolicy Bypass</Data>
        <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
        <Data Name="User">WORKSTATION01\\admin</Data>
    </EventData>
</Event>'''


# =============================================================================
# Sample Rules and Rulesets Fixtures
# =============================================================================

@pytest.fixture
def sample_ruleset():
    """Sample Zircolite ruleset for testing."""
    return [
        {
            "title": "Suspicious PowerShell Command",
            "id": "test-rule-001",
            "status": "test",
            "description": "Detects suspicious PowerShell commands",
            "author": "Test Author",
            "tags": ["attack.execution", "attack.t1059.001"],
            "falsepositives": ["Unknown"],
            "level": "high",
            "rule": [
                "SELECT * FROM logs WHERE CommandLine LIKE '%powershell%' ESCAPE '\\'"
            ],
            "filename": "test_rule_powershell.yml"
        },
        {
            "title": "CMD Whoami Execution",
            "id": "test-rule-002",
            "status": "test",
            "description": "Detects whoami command execution",
            "author": "Test Author",
            "tags": ["attack.discovery", "attack.t1033"],
            "falsepositives": ["Legitimate admin"],
            "level": "medium",
            "rule": [
                "SELECT * FROM logs WHERE CommandLine LIKE '%whoami%' ESCAPE '\\'"
            ],
            "filename": "test_rule_whoami.yml"
        },
        {
            "title": "Suspicious File Creation",
            "id": "test-rule-003",
            "status": "test",
            "description": "Detects suspicious file creation",
            "author": "Test Author",
            "tags": ["attack.persistence"],
            "falsepositives": ["Unknown"],
            "level": "low",
            "rule": [
                "SELECT * FROM logs WHERE TargetFileName LIKE '%.exe' ESCAPE '\\'"
            ],
            "filename": "test_rule_file.yml"
        }
    ]




# =============================================================================
# Temporary Directory and File Fixtures
# =============================================================================

@pytest.fixture
def tmp_json_file(tmp_path, sample_windows_event):
    """Create a temporary JSON file with sample event data."""
    json_file = tmp_path / "sample_events.json"
    json_file.write_text(json.dumps(sample_windows_event) + "\n")
    return str(json_file)


@pytest.fixture
def tmp_json_file_multiple(tmp_path, sample_windows_events_list):
    """Create a temporary JSON file with multiple events (JSONL format)."""
    json_file = tmp_path / "sample_events_multi.json"
    with open(json_file, 'w') as f:
        f.writelines(json.dumps(event) + "\n" for event in sample_windows_events_list)
    return str(json_file)


@pytest.fixture
def tmp_json_array_file(tmp_path, sample_windows_events_list):
    """Create a temporary JSON array file with multiple events."""
    json_file = tmp_path / "sample_events_array.json"
    json_file.write_text(json.dumps(sample_windows_events_list))
    return str(json_file)


@pytest.fixture
def tmp_csv_file(tmp_path):
    """Create a temporary CSV file with sample data."""
    csv_file = tmp_path / "sample_events.csv"
    csv_content = """EventID,Channel,Computer,CommandLine,Image,User
1,Microsoft-Windows-Sysmon/Operational,WORKSTATION01,powershell.exe -c whoami,C:\\Windows\\System32\\powershell.exe,admin
3,Microsoft-Windows-Sysmon/Operational,WORKSTATION01,,C:\\Windows\\System32\\cmd.exe,admin
11,Microsoft-Windows-Sysmon/Operational,WORKSTATION01,,C:\\Windows\\explorer.exe,admin
"""
    csv_file.write_text(csv_content)
    return str(csv_file)


@pytest.fixture
def tmp_auditd_file(tmp_path):
    """Create a temporary auditd log file."""
    auditd_file = tmp_path / "audit.log"
    auditd_content = """type=SYSCALL msg=audit(1705318200.123:456): arch=c000003e syscall=59 success=yes exit=0 pid=5678 uid=0 comm="bash" exe="/bin/bash"
type=SYSCALL msg=audit(1705318201.456:457): arch=c000003e syscall=59 success=yes exit=0 pid=5679 uid=0 comm="ls" exe="/bin/ls"
"""
    auditd_file.write_text(auditd_content)
    return str(auditd_file)


@pytest.fixture
def tmp_xml_file(tmp_path, sample_xml_event):
    """Create a temporary XML file with sample event."""
    xml_file = tmp_path / "sample_events.xml"
    xml_content = f'''<?xml version="1.0" encoding="utf-8"?>
<Events>
{sample_xml_event}
</Events>'''
    xml_file.write_text(xml_content)
    return str(xml_file)


# =============================================================================
# Template Fixtures
# =============================================================================

@pytest.fixture
def simple_template(tmp_path):
    """Create a simple Jinja2 template for testing."""
    template_file = tmp_path / "simple.tmpl"
    template_content = """{% for elem in data %}
Rule: {{ elem.title }}
Level: {{ elem.rule_level }}
Count: {{ elem.count }}
{% endfor %}
"""
    template_file.write_text(template_content)
    return str(template_file)


@pytest.fixture
def json_template(tmp_path):
    """Create a JSON export template for testing."""
    template_file = tmp_path / "json_export.tmpl"
    template_content = """[{% for elem in data %}
{
    "title": {{ elem.title | tojson }},
    "level": {{ elem.rule_level | tojson }},
    "count": {{ elem.count }}
}{{ "," if not loop.last }}{% endfor %}
]"""
    template_file.write_text(template_content)
    return str(template_file)


@pytest.fixture
def sample_detection_results():
    """Sample detection results for template testing."""
    return [
        {
            "title": "Suspicious PowerShell Command",
            "id": "test-rule-001",
            "description": "Detects suspicious PowerShell commands",
            "sigmafile": "test_rule.yml",
            "sigma": ["SELECT * FROM logs WHERE CommandLine LIKE '%powershell%'"],
            "rule_level": "high",
            "tags": ["attack.execution", "attack.t1059.001"],
            "count": 2,
            "matches": [
                {"CommandLine": "powershell.exe -c whoami", "Computer": "WORKSTATION01"},
                {"CommandLine": "powershell.exe -encodedCommand abc", "Computer": "WORKSTATION02"}
            ]
        },
        {
            "title": "CMD Execution",
            "id": "test-rule-002",
            "description": "Detects CMD execution",
            "sigmafile": "test_rule_cmd.yml",
            "sigma": ["SELECT * FROM logs WHERE Image LIKE '%cmd.exe%'"],
            "rule_level": "medium",
            "tags": ["attack.discovery"],
            "count": 1,
            "matches": [
                {"CommandLine": "cmd.exe /c dir", "Computer": "WORKSTATION01"}
            ]
        }
    ]


# =============================================================================
# Args Configuration Fixtures
# =============================================================================

@pytest.fixture
def default_args_config():
    """Default args configuration simulating command line arguments."""
    return Namespace(
        evtx=None,
        select=None,
        avoid=None,
        fileext=None,
        file_pattern=None,
        no_recursion=False,
        archive_password=None,
        after="1970-01-01T00:00:00",
        before="9999-12-12T23:59:59",
        no_event_filter=False,
        json_input=False,
        json_array_input=False,
        db_input=False,
        evtx_input=False,
        sysmon_linux_input=False,
        auditd_input=False,
        xml_input=False,
        evtxtract_input=False,
        csv_input=False,
        logs_encoding=None,
        ruleset=["rules/rules_windows_merged.json"],
        save_ruleset=False,
        pipeline=None,
        pipeline_list=False,
        rulefilter=None,
        test_rules=None,
        outfile="detected_events.json",
        csv=False,
        csv_delimiter=";",
        keepflat=False,
        profile_rules=False,
        dbfile=None,
        logfile="zircolite.log",
        limit=-1,
        config="config/config.yaml",
        quiet=False,
        debug=False,
        nolog=True,
        update_rules=False,
        build_rule_cache=False,
        version=False,
        timefield="SystemTime",
        unified_db=False,
        no_auto_mode=False,
        add_index=[],
        remove_index=[],
        all_transforms=False,
        transform_categories=None,
        transform_list=False,
        yaml_config=None,
        generate_config=None,
        no_parallel=False,
        parallel_workers=None,
        parallel_memory_limit=85.0,
        template=None,
        templateOutput=None,
        template_append=False,
        timesketch=False,
        navigator_output=None,
        package=False,
        package_dir="",
        strict=False,
    )


@pytest.fixture
def args_config_evtx(default_args_config):
    """Args configuration for EVTX input."""
    default_args_config.evtx_input = True
    return default_args_config



@pytest.fixture
def args_config_auditd(default_args_config):
    """Args configuration for Auditd input."""
    default_args_config.auditd_input = True
    return default_args_config


# =============================================================================
# Logger Fixture
# =============================================================================

@pytest.fixture
def test_logger():
    """Create a test logger that doesn't write to file."""
    return init_logger(debug_mode=False, log_file=None)


# =============================================================================
# Mock Fixtures
# =============================================================================

@pytest.fixture
def mock_psutil():
    """Mock psutil for memory tracking tests."""
    with patch('psutil.Process') as mock:
        mock_process = MagicMock()
        mock_process.memory_info.return_value.rss = 100 * 1024 * 1024  # 100 MB
        mock.return_value = mock_process
        yield mock


# =============================================================================
# Database Fixtures
# =============================================================================


# =============================================================================
# Cleanup Fixtures
# =============================================================================

# Store the original working directory at module load
_ORIGINAL_CWD = os.getcwd()

# Artifact patterns to clean up (files and directories)
_CLEANUP_PATTERNS = [
    # Output files
    'detected_events*.json',
    'detected_events*.csv',
    'flattened_events_*.json',
    'ruleset-*.json',
    # Log files
    'zircolite*.log',
    # Temporary directories created by the extractor / rules updater / GUI
    'tmp-*',
    # Package output
    'zircolite-package-*',
    'tmp-zircolite-package-*',
    # Other artifacts
    'fields.json',
]

# Snapshot of every artifact present at session start: never deleted, so a
# pytest run launched from a working directory that already holds real output
# (a developer's own detected_events.json, zircolite.log or tmp-* dir) cannot
# destroy it. Only files the run itself creates are cleaned up.
_PRE_EXISTING = {
    item
    for pattern in _CLEANUP_PATTERNS
    for item in Path(_ORIGINAL_CWD).glob(pattern)
}


def _cleanup_artifacts(directory: Path):
    """Remove artifacts matching patterns from the given directory."""
    for pattern in _CLEANUP_PATTERNS:
        for item in directory.glob(pattern):
            if item in _PRE_EXISTING:
                continue
            try:
                if item.is_file():
                    item.unlink()
                elif item.is_dir():
                    shutil.rmtree(item)
            except (OSError, PermissionError):
                pass


def pytest_runtest_setup(item):
    """Skip tests with optional-library markers when the library is unavailable."""
    import importlib.util
    for marker in item.iter_markers():
        if marker.name == "requires_lxml" and importlib.util.find_spec("lxml") is None:
            pytest.skip("lxml not installed")
        if marker.name == "requires_py7zr" and importlib.util.find_spec("py7zr") is None:
            pytest.skip("py7zr not installed")
        if marker.name == "requires_sigma":
            for mod in ("sigma", "sigma.backends.sqlite"):
                if importlib.util.find_spec(mod) is None:
                    pytest.skip(f"{mod} not installed")


@pytest.fixture(autouse=True)
def no_host_cgroup(monkeypatch):
    """Keep the machine's own cgroup limit out of every memory decision under test.

    Inside a memory-limited CI container the real limit would bound the
    mocked host memory, and the same test would pass on one runner only.
    """
    from zircolite import utils
    monkeypatch.setattr(utils, "CGROUP_MEMBERSHIP", Path("/nonexistent/zircolite-tests/cgroup"))


@pytest.fixture(autouse=True)
def no_database_memory():
    """Start every test as a process that has seen no database yet.

    The literal prefilter keeps compile checks, bound plans and automata for
    the next database of the process; a test must not inherit another's.
    """
    from zircolite.prefilter import forget_databases
    forget_databases()


@pytest.fixture
def cgroup_tree(tmp_path, monkeypatch):
    """A cgroup v2 hierarchy under tmp_path that places this process at /parent/child."""
    from zircolite import utils
    root = tmp_path / "cgroup"
    (root / "parent" / "child").mkdir(parents=True)
    membership = tmp_path / "membership"
    membership.write_text("0::/parent/child\n")
    monkeypatch.setattr(utils.sys, "platform", "linux")
    monkeypatch.setattr(utils, "CGROUP_ROOT", root)
    monkeypatch.setattr(utils, "CGROUP_MEMBERSHIP", membership)
    monkeypatch.setattr(utils, "CGROUP_MOUNTINFO", tmp_path / "mountinfo")
    return root


def _in_xdist_worker() -> bool:
    return "PYTEST_XDIST_WORKER" in os.environ


def pytest_sessionfinish(session):
    """Sweep the shared working directory once every xdist worker is done.

    Workers share the directory pytest started in, so a worker sweeping it
    could delete a file another worker is still writing. They leave it to the
    controller, which runs this after the last of them has finished.
    """
    if not hasattr(session.config, "workerinput"):
        _cleanup_artifacts(Path(_ORIGINAL_CWD))


@pytest.fixture(autouse=True)
def cleanup_test_artifacts():
    """
    Automatically clean up any artifacts created during tests.

    This fixture runs before and after each test to ensure a clean state.
    It also restores the working directory if a test changes it. Under xdist
    the directory pytest started in is shared, so only pytest_sessionfinish
    sweeps it.
    """
    sweep_original = not _in_xdist_worker()
    # Store the current working directory
    test_start_cwd = os.getcwd()

    # Clean artifacts before test (in case previous test left any)
    if sweep_original:
        _cleanup_artifacts(Path(_ORIGINAL_CWD))
    if test_start_cwd != _ORIGINAL_CWD:
        _cleanup_artifacts(Path(test_start_cwd))

    yield

    # Restore working directory if changed during test
    current_cwd = os.getcwd()
    if current_cwd != test_start_cwd:
        try:
            os.chdir(test_start_cwd)
        except (OSError, FileNotFoundError):
            # If the directory no longer exists, go to original
            with contextlib.suppress(OSError, FileNotFoundError):
                os.chdir(_ORIGINAL_CWD)

    # Clean artifacts after test
    if sweep_original:
        _cleanup_artifacts(Path(_ORIGINAL_CWD))
    # Also clean from test start directory if different
    if test_start_cwd != _ORIGINAL_CWD:
        _cleanup_artifacts(Path(test_start_cwd))


# =============================================================================
# ProcessingContext Factory Fixture
# =============================================================================

@pytest.fixture
def read_package():
    """Reassemble a package zip: (manifest, {file name: bytes})."""
    from tests.package_fixtures import read_package as reader

    return reader


@pytest.fixture
def make_processing_context(field_mappings_file, test_logger, tmp_path):
    """Factory fixture for creating ProcessingContext instances with sensible defaults."""
    from zircolite.processing import ProcessingContext
    from zircolite.utils import MemoryTracker

    def _make(**overrides):
        defaults = dict(
            config=field_mappings_file,
            logger=test_logger,
            no_output=True,
            events_after=time.strptime("1970-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S"),
            events_before=time.strptime("9999-12-12T23:59:59", "%Y-%m-%dT%H:%M:%S"),
            limit=-1,
            csv_mode=False,
            time_field="SystemTime",
            db_location=":memory:",
            delimiter=";",
            rulesets=[],
            outfile=str(tmp_path / "detected_events.json"),
            ready_for_templating=False,
            package=False,
            dbfile=None,
            keepflat=False,
            memory_tracker=MemoryTracker(logger=test_logger),
        )
        defaults.update(overrides)
        return ProcessingContext(**defaults)
    return _make
