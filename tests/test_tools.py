"""Tests for the scripts in tools/.

These scripts reach into the package -- ``StreamingEventProcessor._flatten_event``,
``ZircoliteCore.run_streaming``, ``load_ruleset_from_var``, ``execute_rule``,
``_widen_logs_table`` -- but nothing else in the suite drives them, so a rename in
the engine used to leave them broken until somebody ran one by hand. The
end-to-end cases here exist to fail at that moment.

The release scripts need a real PyInstaller build or a Windows ARM64 host, so the
suite does not run them end-to-end. Their decisions -- what goes in the archive,
which licences are demanded, which requirements Windows on ARM64 skips -- are
pinned here against fake checkouts instead.

The filenames are hyphenated, so they are loaded by path rather than imported.
"""

import importlib.metadata
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

WORKSPACE_ROOT = Path(__file__).parent.parent
TOOLS = WORKSPACE_ROOT / "tools"
FIXTURES = WORKSPACE_ROOT / "tests" / "fixtures"
CONFIG = WORKSPACE_ROOT / "config" / "config.yaml"


def load_tool(name: str):
    """Import a hyphenated script from tools/ under a module name of its own."""
    path = TOOLS / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    assert spec and spec.loader, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_benchmark_default_report_stays_outside_worktree(tmp_path, monkeypatch):
    import tempfile

    benchmark = load_tool("throughput-benchmark")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["throughput-benchmark.py", "--event-count", "12", "--files", "1",
                                     "--passes", "1", "--modes", "sequential", "--variants", "current"])
    assert benchmark.main() == 0
    reports = list(tmp_path.glob("zircolite-benchmark-*.json"))
    assert len(reports) == 1
    run = json.loads(reports[0].read_text())["results"]["sequential"][0]
    assert run["matches"] == 1
    if os.name == "posix":
        assert run["cpu_seconds"] > 0
    assert list(tmp_path.iterdir()) == reports


def test_strict_benchmark_catches_changed_id_order_metadata_and_duplicates(tmp_path):
    benchmark = load_tool("throughput-benchmark")
    path = tmp_path / "events.json"
    first = {"title": "a", "matches": [{"row_id": 1}, {"row_id": 2}]}
    second = {"title": "b", "matches": [{"row_id": 3}]}

    def fingerprint(results):
        path.write_text(json.dumps(results))
        return benchmark.fingerprint(path, strict=True)

    expected = fingerprint([first, second])
    assert fingerprint([second, first]) == expected
    assert fingerprint([first, second, second]) != expected
    assert fingerprint([first, dict(second, description="new")]) != expected
    assert fingerprint([first, dict(second, matches=[{"row_id": 4}])]) != expected
    assert fingerprint([dict(first, matches=first["matches"][::-1]), second]) != expected


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS process-tree sampler")
def test_benchmark_counts_a_worker_and_its_child():
    import psutil

    benchmark = load_tool("throughput-benchmark")
    script = ("import subprocess, sys\n"
              "with subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'], "
              "stdin=subprocess.PIPE) as child:\n"
              " print(child.pid, flush=True); sys.stdin.read(); child.stdin.close()")
    with subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
        try:
            grandchild = int(worker.stdout.readline())
            pids = {p.pid for p in benchmark.descendants(psutil.Process())}
            assert {worker.pid, grandchild} <= pids
        finally:
            worker.stdin.close()


def test_benchmark_disk_sample_survives_a_directory_deleted_mid_walk(tmp_path, monkeypatch):
    """Zircolite removes its package build directory while the sampler walks it.

    That race failed a CI run once: the walk listed the directory, Zircolite
    deleted it, and reading it raised. The sample must skip it instead.
    """
    benchmark = load_tool("throughput-benchmark")
    (tmp_path / "kept").mkdir()
    (tmp_path / "kept" / "events").write_bytes(b"x" * 7)
    gone = tmp_path / "build"
    gone.mkdir()
    (gone / "part").write_bytes(b"x" * 5)
    real_scandir = os.scandir

    def scandir(path):
        if os.fspath(path) == os.fspath(gone):
            raise FileNotFoundError(2, "The system cannot find the path specified", os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)

    assert benchmark.visible_bytes([tmp_path]) == 7


def test_benchmark_export_matrix_and_warmup(tmp_path, monkeypatch):
    benchmark = load_tool("throughput-benchmark")
    report = tmp_path / "report.json"
    exports = ["json", "csv", "ndjson", "timesketch", "navigator", "summary",
               "timeline-jsonl", "timeline-csv", "package"]
    monkeypatch.setattr(sys, "argv", ["throughput-benchmark.py", "--event-count", "12", "--files", "1",
        "--passes", "1", "--warmup", "1", "--modes", "sequential", "--variants", "current",
        "--cache", "warm", "--report", str(report), "--exports", *exports])
    assert benchmark.main() == 0
    data = json.loads(report.read_text())
    assert data["warmup"] == 1
    assert data["cache"] == "warm"
    assert set(data["results"]) == {f"sequential/{kind}" for kind in exports}
    for runs in data["results"].values():
        assert len(runs) == 1
        assert runs[0]["matches"] == 1
        assert runs[0]["output_bytes"] > 0
        assert runs[0]["export_fingerprint"]
        assert runs[0]["performance"]["status"] == "complete"


def test_benchmark_can_launch_old_checkout_with_its_own_venv(tmp_path, monkeypatch):
    import venv

    benchmark = load_tool("throughput-benchmark")
    old_env = tmp_path / "old-env"
    venv.EnvBuilder(with_pip=False).create(old_env)
    baseline_python = (old_env / "Scripts/python.exe") if os.name == "nt" else (old_env / "bin/python")
    baseline_root = tmp_path / "baseline"
    baseline_root.mkdir()
    (baseline_root / "zircolite.py").touch()
    commands = []

    def measure(command, *args, **kwargs):
        commands.append((command[0], kwargs["cwd"]))
        return {"seconds": 1, "peak_rss_mib": 1, "matches": 0, "fingerprint": "empty",
                "export_records": 0, "export_fingerprint": "empty"}

    monkeypatch.setattr(benchmark, "measure", measure)
    monkeypatch.setattr(sys, "argv", ["throughput-benchmark.py", "--event-count", "1", "--files", "1",
        "--passes", "1", "--modes", "auto", "--variants", "baseline", "current",
        "--baseline-root", str(baseline_root), "--baseline-python", str(baseline_python),
        "--report", str(tmp_path / "report.json")])
    assert benchmark.main() == 0
    assert commands == [(str(baseline_python), baseline_root), (sys.executable, WORKSPACE_ROOT)]
    runtimes = json.loads((tmp_path / "report.json").read_bytes())["runtimes"]
    assert runtimes["baseline"]["libraries"]["duckdb"] is None
    assert runtimes["current"]["libraries"]["duckdb"] == importlib.metadata.version("duckdb")
    assert runtimes["current"]["sqlite"] == runtimes["baseline"]["sqlite"]


def test_benchmark_export_fingerprint_detects_changed_content(tmp_path):
    benchmark = load_tool("throughput-benchmark")
    output = tmp_path / "export.jsonl"
    output.write_text('{"text":"hello","row_id":1}\n')
    original = benchmark.export_fingerprint("ndjson", output)
    output.write_text('{"row_id":2, "text":"hello"}\n')
    assert benchmark.export_fingerprint("ndjson", output) == original
    output.write_text('{"text":"different","row_id":1}\n')
    assert benchmark.export_fingerprint("ndjson", output) != original


@pytest.mark.parametrize("change", ["event", "uid", "schema", "manifest", "text"])
def test_package_benchmark_checks_data_beyond_totals(tmp_path, change):
    import duckdb

    from tests.test_package_build import build, fake_viewer, part
    from zircolite.package import Viewer, sql_string, write_package
    from zircolite.package_spool import PackageSpool

    benchmark = load_tool("throughput-benchmark")
    spool = PackageSpool(directory=str(tmp_path), time_field="SystemTime", rule_keys={})
    data = build(spool, [part(spool, 0, [{"Computer": "one"}])])
    viewer = Viewer(fake_viewer(tmp_path), "test", ("index.html",), ("engine.wasm.gz",))
    original = benchmark.export_fingerprint("package", write_package(viewer, data, tmp_path, tmp_path))
    data.manifest["created"] = "a different creation time"
    assert benchmark.export_fingerprint("package", write_package(viewer, data, tmp_path, tmp_path)) == original
    if change == "manifest":
        data.manifest["warnings"].append("changed metadata")
    else:
        table = "text" if change == "text" else "events"
        target = tmp_path / "changed.parquet"
        projection = {"event": "* REPLACE ('two' AS Computer)", "uid": "* REPLACE (2::BIGINT AS _zl_uid)",
                      "schema": "*, 1 AS extra", "text": "* REPLACE ('changed' AS _zl_text)"}[change]
        with duckdb.connect() as connection:
            connection.execute(f"COPY (SELECT {projection} FROM read_parquet(?)) "
                               f"TO {sql_string(str(target))} (FORMAT parquet)", [str(data.tables[table])])
        data.tables[table] = target
    assert benchmark.export_fingerprint("package", write_package(viewer, data, tmp_path, tmp_path)) != original


def test_benchmark_navigator_fingerprint_ignores_technique_order(tmp_path):
    benchmark = load_tool("throughput-benchmark")
    output = tmp_path / "navigator.json"
    techniques = [{"techniqueID": "T1001", "score": 1}, {"techniqueID": "T1002", "score": 2}]
    output.write_text(json.dumps({"techniques": techniques}))
    original = benchmark.export_fingerprint("navigator", output)
    output.write_text(json.dumps({"techniques": list(reversed(techniques))}))
    assert benchmark.export_fingerprint("navigator", output) == original
    techniques[0]["score"] = 3
    output.write_text(json.dumps({"techniques": techniques}))
    assert benchmark.export_fingerprint("navigator", output) != original


def test_package_benchmark_detects_reordered_explore_ordinals(tmp_path):
    import duckdb

    from tests.test_package_build import build, fake_viewer, part
    from zircolite.package import Viewer, sql_string, write_package
    from zircolite.package_spool import PackageSpool

    benchmark = load_tool("throughput-benchmark")
    spool = PackageSpool(directory=str(tmp_path), time_field="SystemTime", rule_keys={})
    data = build(spool, [part(spool, 0, [{"Computer": "a"}, {"Computer": "b"}])])
    viewer = Viewer(fake_viewer(tmp_path), "test", ("index.html",), ("engine.wasm.gz",))
    signatures = []
    with duckdb.connect() as connection:
        for order in ("ASC", "DESC"):
            target = tmp_path / f"{order}.parquet"
            connection.execute(f"COPY (SELECT _zl_uid, _zl_time FROM read_parquet(?) ORDER BY _zl_uid {order}) "
                               f"TO {sql_string(str(target))} (FORMAT parquet)", [str(data.tables["events"])])
            data.tables["explore"] = target
            signatures.append(benchmark.package_fingerprint(write_package(viewer, data, tmp_path, tmp_path)))
    assert signatures[0] != signatures[1]


def test_benchmark_csv_detection_identity_ignores_partition_counts(tmp_path):
    benchmark = load_tool("throughput-benchmark")
    output = tmp_path / "detections.csv"
    output.write_text("rule_title;rule_count;event\nt;2;a\nt;2;b\n")
    detections = benchmark.export_fingerprint("csv", output, detections_only=True)
    exported = benchmark.export_fingerprint("csv", output)
    output.write_text("rule_title;rule_count;event\nt;1;a\nt;1;b\n")
    assert benchmark.export_fingerprint("csv", output, detections_only=True) == detections
    assert benchmark.export_fingerprint("csv", output) != exported


@pytest.fixture(scope="module")
def tool_benchmark():
    return load_tool("tool-benchmark")


def write_fake_tool(path, body):
    """Write a stand-in CLI that runs under this interpreter."""
    path.write_text(f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


FAKE_HAYABUSA = """
if sys.argv[1] == "help":
    print("Hayabusa v4.1.0 - Suzumushi Release")
    raise SystemExit(0)
print("\\x1b[0mTotal detection rules: 4,658\\x1b[0m")
print("Detection rules enabled after channel filter: 2,293")
lines = ['{ "RuleTitle":"Proc Exec","RuleID":"a" }', '{ "RuleTitle":"Net Conn","RuleID":"b" }',
         '{ "RuleTitle":"Proc Exec","RuleID":"a" }']
Path(sys.argv[sys.argv.index("-o") + 1]).write_text("\\n".join(lines) + "\\n")
"""

FAKE_CHAINSAW = """
if sys.argv[1] == "--version":
    print("chainsaw 2.16.0")
    raise SystemExit(0)
print("[!] Loaded 3,524 detection rules (388 not loaded)")
Path(sys.argv[sys.argv.index("-o") + 1]).write_text('{"id":"x","name":"Rule X"}\\n')
"""

FAKE_RSIGMA = """
if sys.argv[1] == "--version":
    print("rsigma 0.31.0")
    raise SystemExit(0)
assert sys.argv[1:3] == ["engine", "eval"] and "--jq" not in sys.argv
assert sys.argv[sys.argv.index("--evtx-shape") + 1] == "flat"
assert sys.argv.count("--event") == 2
rules = Path(sys.argv[sys.argv.index("--rules") + 1])
count = sum(1 for _ in rules.rglob("*.yml"))
print("Loaded pipeline: tool_benchmark_windows (priority 10)", file=sys.stderr)
print(f"Loaded {count} rules from {rules}", file=sys.stderr)
Path(sys.argv[sys.argv.index("--output") + 1]).write_text(
    '{"rule_id":"p","rule_title":"Proc"}\\n{"rule_id":"p","rule_title":"Proc"}\\n')
print("Processed 3 EVTX records, 2 matches.", file=sys.stderr)
"""

PROCESS_RULE = """title: Proc
id: p
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\bitsadmin.exe'
    condition: selection
"""


def write_sigma_rule(path, text=PROCESS_RULE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestToolBenchmarkCounting:
    def test_zircolite_counts_merged_variants_as_one_rule(self, tool_benchmark, tmp_path):
        output = tmp_path / "out.json"
        output.write_text(json.dumps([
            {"id": "r1", "title": "Rule - Sysmon", "matches": [{"row_id": 1}, {"row_id": 2}]},
            {"id": "r1", "title": "Rule - Generic", "matches": [{"row_id": 3}]},
            {"id": "r2", "title": "Other", "matches": [{"row_id": 4}]},
        ]))
        assert tool_benchmark.count_zircolite(output) == (4, 2)

    def test_jsonl_skips_blank_lines_and_falls_back_to_the_title(self, tool_benchmark, tmp_path):
        output = tmp_path / "out.jsonl"
        output.write_text('{"id": "a", "name": "A"}\n\n{"name": "B"}\n{"id": "a", "name": "A"}\n')
        assert tool_benchmark.count_jsonl([output], "id", "name") == (3, 2)
        second = tmp_path / "second.jsonl"
        second.write_text('{"id": "a", "name": "A"}\n')
        assert tool_benchmark.count_jsonl([output, second], "id", "name") == (4, 2)

    def test_rule_counts_ignore_colour_and_thousands_separators(self, tool_benchmark):
        text = "\x1b[0mTotal detection rules: 4,658\x1b[0m\nDetection rules enabled after channel filter: 2,293\n"
        assert tool_benchmark.rules_loaded("hayabusa", text) == {"loaded": 4658, "after channel filter": 2293}
        assert tool_benchmark.rules_loaded("chainsaw", "[!] Loaded 3,524 detection rules") == {"loaded": 3524}
        rsigma = "Loaded pipeline: tool_benchmark_windows (priority 10)\nLoaded 2863 rules from /tmp/rules\n"
        assert tool_benchmark.rules_loaded("rsigma", rsigma) == {"loaded": 2863}
        assert tool_benchmark.rules_loaded("zircolite", "  4,319 rules loaded") == {"loaded": 4319}
        assert tool_benchmark.rules_loaded("zircolite", "  1 rule loaded") == {"loaded": 1}
        assert tool_benchmark.rules_loaded("zircolite", "INFO [+] 4319 rules loaded") == {"loaded": 4319}


class TestToolBenchmarkCommands:
    def test_hayabusa_reads_a_file_with_f_and_a_directory_with_d(self, tool_benchmark, tmp_path):
        binary = tmp_path / "hayabusa" / "hayabusa"
        single = tmp_path / "one.evtx"
        single.write_bytes(b"")
        for events, flag in ((single, "-f"), (tmp_path, "-d")):
            args = tool_benchmark.parse_arguments(["--events", str(events), "--hayabusa", str(binary)])
            command, cwd, output = tool_benchmark.hayabusa_command(args, tmp_path)
            assert command[1:4] == ["dfir-timeline", flag, str(events.resolve())]
            assert "-w" in command and command[command.index("-t") + 1] == "jsonl"
            assert cwd == binary.parent.resolve()
            assert command[command.index("-o") + 1] == str(output)

    def test_chainsaw_repeats_sigma_and_adds_its_own_rules_only_when_given(self, tool_benchmark, tmp_path):
        base = ["--events", str(tmp_path), "--chainsaw", str(tmp_path / "chainsaw"),
                "--chainsaw-mapping", str(tmp_path / "map.yml"),
                "--chainsaw-sigma", str(tmp_path / "a"), "--chainsaw-sigma", str(tmp_path / "b")]
        command, _, _ = tool_benchmark.chainsaw_command(tool_benchmark.parse_arguments(base), tmp_path)
        assert [command[i + 1] for i, part in enumerate(command) if part == "-s"] == [
            str((tmp_path / "a").resolve()), str((tmp_path / "b").resolve())]
        assert "-r" not in command
        with_rules = tool_benchmark.parse_arguments([*base, "--chainsaw-rules", str(tmp_path / "rules")])
        command, _, _ = tool_benchmark.chainsaw_command(with_rules, tmp_path)
        assert command[command.index("-r") + 1] == str((tmp_path / "rules").resolve())

    def test_rsigma_runs_once_for_all_evtx_files(self, tool_benchmark, tmp_path):
        events = tmp_path / "events"
        for name in ("b.evtx", "sub/a.EVTX", "notes.txt", ".hidden/c.evtx"):
            (events / name).parent.mkdir(parents=True, exist_ok=True)
            (events / name).write_bytes(b"")
        args = tool_benchmark.parse_arguments(["--events", str(events), "--rsigma", str(tmp_path / "rsigma"),
                                               "--rsigma-sigma", str(tmp_path / "sigma")])
        command, cwd, output = tool_benchmark.rsigma_command(args, tmp_path)
        assert [command[i + 1] for i, part in enumerate(command) if part == "--event"] == [
            f"@{(events / 'b.evtx').resolve()}", f"@{(events / 'sub/a.EVTX').resolve()}"]
        assert command[command.index("--output") + 1] == str(output)
        assert cwd == tmp_path.resolve()
        assert command[1:3] == ["engine", "eval"]
        assert command[command.index("--pipeline") + 1] == str(tmp_path / "rsigma" / "pipeline.yml")

    def test_a_released_rsigma_runs_once_per_evtx_file(self, tool_benchmark, tmp_path):
        events = tmp_path / "events"
        events.mkdir()
        for name in ("b.evtx", "a.evtx", "notes.txt"):
            (events / name).touch()
        args = tool_benchmark.parse_arguments(["--events", str(events), "--rsigma-sigma", str(tmp_path / "sigma"),
                                               "--rsigma-release", str(tmp_path / "release" / "rsigma")])
        assert args.tools == ["zircolite", "rsigma-release"]
        commands, cwd, outputs = tool_benchmark.tool_runs("rsigma-release", args, tmp_path)
        assert [command[command.index("--event") + 1] for command in commands] == [
            f"@{(events / name).resolve()}" for name in ("a.evtx", "b.evtx")]
        assert [command[command.index("--output") + 1] for command in commands] == [str(path) for path in outputs]
        assert len(set(outputs)) == 2 and cwd == (tmp_path / "release").resolve()
        for command in commands:
            assert command[command.index("--jq") + 1] == tool_benchmark.RSIGMA_EVTX_FILTER
            assert "--evtx-shape" not in command

    def test_the_baseline_runs_its_own_checkout_with_the_same_rules(self, tool_benchmark, tmp_path):
        root = tmp_path / "old"
        root.mkdir()
        (root / "zircolite.py").touch()
        python = tmp_path / "venv-python"
        python.symlink_to(sys.executable)
        ruleset = tmp_path / "rules.json"
        args = tool_benchmark.parse_arguments(["--events", str(tmp_path), "--zircolite-ruleset", str(ruleset),
                                               "--baseline-root", str(root), "--baseline-python", str(python)])
        assert args.tools == ["zircolite", "zircolite-baseline"]
        [command], cwd, [output] = tool_benchmark.tool_runs("zircolite-baseline", args, tmp_path)
        # A venv's interpreter must stay a link, or it loses the venv's packages.
        assert command[:2] == [str(python), str(root.resolve() / "zircolite.py")] and cwd == root.resolve()
        [current], _, [current_output] = tool_benchmark.tool_runs("zircolite", args, tmp_path)
        assert command[command.index("-r") + 1] == current[current.index("-r") + 1] == str(ruleset.resolve())
        assert output != current_output and command[-1] != current[-1]

    def test_a_previous_version_differs_only_in_its_binary_and_files(self, tool_benchmark, tmp_path):
        new, old = tmp_path / "new", tmp_path / "old"
        args = tool_benchmark.parse_arguments([
            "--events", str(tmp_path), "--hayabusa", str(new / "hayabusa"), "--hayabusa-previous", str(old / "hayabusa"),
            "--chainsaw", str(new / "chainsaw"), "--chainsaw-previous", str(old / "chainsaw"),
            "--chainsaw-mapping", str(new / "map.yml"), "--chainsaw-previous-mapping", str(old / "map.yml"),
            "--chainsaw-sigma", str(tmp_path / "sigma")])
        assert args.tools == ["zircolite", "hayabusa", "hayabusa-previous", "chainsaw", "chainsaw-previous"]
        for tool in ("hayabusa", "chainsaw"):
            [command], cwd, [output] = tool_benchmark.tool_runs(tool, args, tmp_path)
            [previous], previous_cwd, [previous_output] = tool_benchmark.tool_runs(f"{tool}-previous", args, tmp_path)
            assert (cwd, previous_cwd) == (new.resolve(), old.resolve())
            assert output != previous_output
            assert previous == [part.replace(str(cwd), str(previous_cwd)).replace(str(output), str(previous_output))
                                for part in command]

    def test_a_previous_chainsaw_shares_the_mapping_unless_given_its_own(self, tool_benchmark, tmp_path):
        args = tool_benchmark.parse_arguments([
            "--events", str(tmp_path), "--only", "chainsaw-previous", "--chainsaw-previous", str(tmp_path / "chainsaw"),
            "--chainsaw-mapping", str(tmp_path / "map.yml"), "--chainsaw-sigma", str(tmp_path / "sigma")])
        [command], _, _ = tool_benchmark.tool_runs("chainsaw-previous", args, tmp_path)
        assert command[command.index("--mapping") + 1] == str((tmp_path / "map.yml").resolve())

    def test_rsigma_refuses_a_directory_without_evtx_files(self, tool_benchmark, tmp_path):
        (tmp_path / "notes.txt").touch()
        with pytest.raises(SystemExit) as refused:
            tool_benchmark.parse_arguments(["--events", str(tmp_path), "--only", "rsigma",
                                            "--rsigma", "rsigma", "--rsigma-sigma", "sigma"])
        assert refused.value.code == 2

    @pytest.mark.parametrize("argv", [
        ["--chainsaw", "chainsaw", "--chainsaw-sigma", "sigma"],
        ["--chainsaw", "chainsaw", "--chainsaw-mapping", "map.yml"],
        ["--rsigma", "rsigma"],
        ["--only", "rsigma"],
        ["--rsigma-release", "rsigma"],
        ["--only", "rsigma-release"],
        ["--only", "zircolite-baseline"],
        ["--only", "hayabusa-previous"],
        ["--chainsaw-previous", "chainsaw", "--chainsaw-sigma", "sigma"],
        ["--chainsaw-previous-mapping", "map.yml"],
        ["--baseline-root", "missing"],
        ["--baseline-python", "python"],
        ["--idle-cores", "0"],
        ["--runs", "0"],
        ["--warmup", "-1"],
    ])
    def test_incomplete_arguments_are_refused(self, tool_benchmark, tmp_path, argv):
        with pytest.raises(SystemExit) as refused:
            tool_benchmark.parse_arguments(["--events", str(tmp_path), *argv])
        assert refused.value.code == 2


class TestToolBenchmarkRSigmaSetup:
    def test_pipeline_separates_sysmon_and_security_and_routes_powershell(self, tool_benchmark):
        routes = tool_benchmark.rsigma_routes()
        items = {item["id"]: item for item in tool_benchmark.rsigma_pipeline(*routes)["transformations"]}
        sysmon = tool_benchmark.SYSMON_CHANNEL
        assert items["category_process_creation"]["conditions"] == {"Channel": sysmon}
        assert items["event_process_creation"]["conditions"] == {"EventID": "1"}
        assert items["category_process_creation_4688"]["conditions"] == {"Channel": "Security"}
        assert items["event_process_creation_4688"]["conditions"] == {"EventID": "4688"}
        assert items["audit_fields"]["mapping"]["Image"] == "NewProcessName"
        assert items["audit_fields"]["rule_conditions"] == items["event_process_creation_4688"]["rule_conditions"]
        assert items["category_registry_add"]["conditions"] == {"Channel": sysmon, "EventType": "CreateKey"}
        assert items["event_registry_event"]["conditions"] == {"EventID": ["12", "13", "14"]}
        assert items["category_ps_script"]["conditions"] == {
            "Channel": ["Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"]}
        assert items["event_ps_script"]["conditions"] == {"EventID": "4104"}
        for source in ("ps_classic_start", "ps_classic_provider_start", "ps_classic_script", "powershell-classic"):
            assert items[f"data_{source}"]["mapping"]["Data"] == ["Data.#text", "Data"]
        assert items["service_security"]["conditions"] == {"Channel": "Security"}
        assert items["service_security"]["rule_conditions"] == [
            {"type": "logsource", "product": "windows", "service": "security"}]

    def test_only_routable_windows_detection_rules_are_staged(self, tool_benchmark, tmp_path):
        sigma = tmp_path / "rules"
        kept = write_sigma_rule(sigma / "windows" / "proc.yml")
        write_sigma_rule(sigma / "windows" / "service.yml", PROCESS_RULE.replace(
            "category: process_creation", "service: security"))
        write_sigma_rule(sigma / "windows" / "bare.yml", PROCESS_RULE.replace("    category: process_creation\n", ""))
        write_sigma_rule(sigma / "windows" / "access.yml", PROCESS_RULE.replace("process_creation", "file_access"))
        write_sigma_rule(sigma / "windows" / "unknown.yml", PROCESS_RULE.replace(
            "category: process_creation", "service: no-such-channel"))
        write_sigma_rule(sigma / "linux" / "proc.yml", PROCESS_RULE.replace("windows", "linux"))
        write_sigma_rule(sigma / "windows" / "correlation.yml", "title: C\ncorrelation:\n    type: event_count\n")
        write_sigma_rule(sigma / "windows" / "twice.yml", f"{PROCESS_RULE}---\n{PROCESS_RULE}")
        write_sigma_rule(sigma / "windows" / "broken.yml", "title: [unclosed\n")
        write_sigma_rule(sigma / ".github" / "workflow.yml", PROCESS_RULE)
        given = tool_benchmark.stage_rsigma_rules([sigma], tmp_path / "staged", *tool_benchmark.rsigma_routes())
        assert given["staged"] == 3 and given["audit_variants"] == 1
        assert given["skipped"] == {"category not routed": 1, "not a Windows rule": 1, "not a detection rule": 1,
                                    "service not routed": 1, "several documents": 1, "unreadable": 1}
        copy = tmp_path / "staged" / "0-rules" / "windows" / "proc.yml"
        assert copy.read_text(encoding="utf-8") == kept.read_text(encoding="utf-8")
        audit = tmp_path / "staged" / "audit" / "0-rules" / "windows" / "proc.yml"
        variant = tool_benchmark.yaml.safe_load(audit.read_text(encoding="utf-8"))
        assert variant["logsource"]["category"] == tool_benchmark.AUDIT_CATEGORY
        variant["logsource"]["category"] = "process_creation"
        assert variant == tool_benchmark.yaml.safe_load(PROCESS_RULE)

    def test_no_routable_rule_stops_the_benchmark(self, tool_benchmark, tmp_path):
        sigma = tmp_path / "sigma"
        write_sigma_rule(sigma / "linux.yml", PROCESS_RULE.replace("windows", "linux"))
        (tmp_path / "events.evtx").touch()
        args = tool_benchmark.parse_arguments(["--events", str(tmp_path), "--rsigma", str(tmp_path / "rsigma"),
                                               "--rsigma-sigma", str(sigma)])
        out = tmp_path / "out"
        out.mkdir()
        with pytest.raises(RuntimeError, match="no Sigma rule"):
            tool_benchmark.prepare_rsigma(args, out)

    def test_rsigma_rejects_an_incomplete_output(self, tool_benchmark, tmp_path, monkeypatch):
        def truncated_run(command, console, **kwargs):
            Path(command[command.index("--output") + 1]).write_text('{"rule_id":"p"}\n')
            console.write_text("Processed 3 EVTX records, 2 matches.")
            return 0, 1.0, 1024, "process-tree", 0

        monkeypatch.setattr(tool_benchmark, "load_run_sampled", lambda: truncated_run)
        monkeypatch.setattr(tool_benchmark, "tool_version", lambda *args: "0.31.0")
        write_sigma_rule(tmp_path / "sigma" / "proc.yml")
        with pytest.raises(RuntimeError, match="RSigma EVTX summary"):
            tool_benchmark.main(["--only", "rsigma", "--rsigma", "rsigma", "--rsigma-sigma", str(tmp_path / "sigma"),
                                 "--events", str(FIXTURES / "sample_bitsadmin.evtx")])

    def test_a_released_rsigma_adds_up_its_runs(self, tool_benchmark, tmp_path, monkeypatch):
        """Seconds and records add up over the files; peak memory is that of the largest run."""
        events = tmp_path / "events"
        events.mkdir()
        for name in ("a.evtx", "b.evtx"):
            (events / name).touch()
        runs = iter([(1.0, 300 * 1024**2, 5), (2.0, 100 * 1024**2, 7)])

        def fake_run(command, console, **kwargs):
            seconds, peak, records = next(runs)
            Path(command[command.index("--output") + 1]).write_text('{"rule_id":"p"}\n')
            console.write_text(f"Loaded 2 rules from x\nProcessed {records} EVTX records, 1 matches.")
            return 0, seconds, peak, "process-tree", 0

        monkeypatch.setattr(tool_benchmark, "load_run_sampled", lambda: fake_run)
        monkeypatch.setattr(tool_benchmark, "tool_version", lambda *args: "0.31.0")
        write_sigma_rule(tmp_path / "sigma" / "proc.yml")
        report = tmp_path / "report.json"
        assert tool_benchmark.main([
            "--only", "rsigma-release", "--rsigma-release", "rsigma", "--rsigma-sigma", str(tmp_path / "sigma"),
            "--events", str(events), "--report", str(report), "--runs", "1", "--warmup", "0"]) == 0
        result = json.loads(report.read_text())["tools"]["rsigma-release"]
        [run] = result["runs"]
        assert (run["seconds"], run["peak_rss_mib"], run["records"]) == (3.0, 300.0, 12)
        assert (result["detections"], result["rules_matched"], len(result["commands"])) == (2, 1, 2)

    @pytest.mark.skipif(sys.platform == "win32", reason="the fake tool is a shebang script")
    def test_only_rsigma_skips_other_tools_and_their_version_probes(self, tool_benchmark, tmp_path, monkeypatch):
        events = tmp_path / "events"
        events.mkdir()
        for name in ("a.evtx", "b.evtx"):
            (events / name).touch()
        sigma = tmp_path / "sigma"
        write_sigma_rule(sigma / "proc.yml")
        rsigma = write_fake_tool(tmp_path / "rsigma", FAKE_RSIGMA)
        report = tmp_path / "report.json"
        monkeypatch.setattr(tool_benchmark, "zircolite_prefix", lambda args: pytest.fail("unexpected Zircolite"))
        argv = ["--only", "rsigma", "--rsigma", str(rsigma), "--rsigma-sigma", str(sigma),
                "--events", str(events), "--report", str(report), "--runs", "2", "--warmup", "1",
                "--hayabusa", str(tmp_path / "missing"), "--zircolite-ruleset", str(tmp_path / "missing")]
        assert tool_benchmark.main(argv) == 0
        data = json.loads(report.read_text())
        assert list(data["tools"]) == ["rsigma"]
        result = data["tools"]["rsigma"]
        assert result["version"] == "0.31.0" and len(result["runs"]) == 2
        assert result["rules_loaded"] == {"loaded": 2}
        assert result["rules_given"] == {"staged": 1, "audit_variants": 1, "skipped": {}}
        assert (result["detections"], result["rules_matched"]) == (2, 1)
        assert all(run["records"] == 3 for run in result["runs"])
        assert "zircolite_ruleset_sha256" not in data["sources"]
        assert "hayabusa_rules" not in data["sources"]


class TestToolBenchmarkIdleGate:
    def test_waits_for_consecutive_quiet_seconds(self, tool_benchmark):
        """A busy second in the middle starts the count again."""
        cores = iter([2.0, 0.1, 0.1, 3.0, 0.1, 0.1, 0.1])
        now = [0.0]
        busy = [0.0]

        def sleep(seconds):
            now[0] += seconds
            busy[0] += next(cores) * seconds

        waited = tool_benchmark.wait_until_idle(0.5, clock=lambda: now[0], sleep=sleep, busy=lambda: busy[0])
        assert waited == 7.0

    def test_an_idle_machine_waits_only_the_quiet_period(self, tool_benchmark):
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        assert tool_benchmark.wait_until_idle(0.5, clock=lambda: now[0], sleep=sleep, busy=lambda: 0.0) == 3.0


@pytest.mark.skipif(sys.platform == "win32", reason="the fake tools are shebang scripts")
class TestToolBenchmarkEndToEnd:
    @pytest.fixture
    def setup(self, tool_benchmark, tmp_path, monkeypatch):
        import tempfile

        scratch = tmp_path / "tmp"
        scratch.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(scratch))
        ruleset = tmp_path / "rules.json"
        ruleset.write_text(json.dumps([{
            "id": "bits", "title": "Bitsadmin", "level": "high",
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%bitsadmin%'"],
        }]))
        for name in ("hayabusa", "chainsaw", "sigma"):
            (tmp_path / name).mkdir()
        hayabusa = write_fake_tool(tmp_path / "hayabusa" / "hayabusa", FAKE_HAYABUSA)
        chainsaw = write_fake_tool(tmp_path / "chainsaw" / "chainsaw", FAKE_CHAINSAW)
        argv = ["--events", str(FIXTURES / "sample_bitsadmin.evtx"), "--zircolite-ruleset", str(ruleset),
                "--hayabusa", str(hayabusa), "--chainsaw", str(chainsaw),
                "--chainsaw-mapping", str(tmp_path / "map.yml"), "--chainsaw-sigma", str(tmp_path / "sigma"),
                "--runs", "2", "--warmup", "1"]
        return scratch, argv, chainsaw

    def test_report_covers_every_tool_and_stays_outside_worktree(self, tool_benchmark, setup, capsys):
        scratch, argv, _ = setup
        assert tool_benchmark.main(argv) == 0
        reports = list(scratch.glob("tool-benchmark-*.json"))
        assert len(reports) == 1 and list(scratch.iterdir()) == reports
        tools = json.loads(reports[0].read_text())["tools"]
        assert list(tools) == ["zircolite", "hayabusa", "chainsaw"]
        assert [len(tool["runs"]) for tool in tools.values()] == [2, 2, 2]
        assert (tools["zircolite"]["detections"], tools["zircolite"]["rules_matched"]) == (1, 1)
        assert tools["zircolite"]["rules_loaded"] == {"loaded": 1}
        assert (tools["hayabusa"]["version"], tools["hayabusa"]["detections"], tools["hayabusa"]["rules_matched"]) == (
            "4.1.0", 3, 2)
        assert tools["hayabusa"]["rules_loaded"] == {"loaded": 4658, "after channel filter": 2293}
        assert (tools["chainsaw"]["version"], tools["chainsaw"]["rules_loaded"]) == ("2.16.0", {"loaded": 3524})
        assert (tools["chainsaw"]["detections"], tools["chainsaw"]["rules_matched"]) == (1, 1)
        assert "| chainsaw | 2.16.0 | 3,524 |" in capsys.readouterr().out

    def test_a_previous_version_is_probed_and_reported_on_its_own(self, tool_benchmark, setup, tmp_path):
        scratch, argv, _ = setup
        (tmp_path / "old").mkdir()
        previous = write_fake_tool(tmp_path / "old" / "hayabusa", FAKE_HAYABUSA.replace("4.1.0", "4.0.0").replace(
            "4,658", "4,000"))
        assert tool_benchmark.main([*argv, "--hayabusa-previous", str(previous), "--runs", "1", "--warmup", "0"]) == 0
        report = json.loads(next(scratch.glob("tool-benchmark-*.json")).read_text())
        assert list(report["tools"]) == ["zircolite", "hayabusa", "hayabusa-previous", "chainsaw"]
        new, old = report["tools"]["hayabusa"], report["tools"]["hayabusa-previous"]
        assert (new["version"], old["version"]) == ("4.1.0", "4.0.0")
        assert (new["rules_loaded"]["loaded"], old["rules_loaded"]["loaded"]) == (4658, 4000)
        assert {"hayabusa_rules", "hayabusa_previous_rules"} <= set(report["sources"])

    def test_each_run_records_its_process_tree_cpu_time(self, tool_benchmark, setup):
        scratch, argv, _ = setup
        assert tool_benchmark.main([*argv, "--runs", "1", "--warmup", "0"]) == 0
        tools = json.loads(next(scratch.glob("tool-benchmark-*.json")).read_text())["tools"]
        for tool in tools.values():
            run = tool["runs"][0]
            assert run["cpu_seconds"] > 0 and run["foreign_cores"] >= 0 and run["waited_seconds"] == 0

    def test_the_zircolite_version_probe_writes_no_log(self, tool_benchmark, monkeypatch):
        """`-v` alone leaves a zircolite.log in the checkout, or beside the binary under test."""
        from types import SimpleNamespace

        seen = {}

        def run(command, **kwargs):
            seen["command"] = command
            return subprocess.CompletedProcess(command, 0, stdout="Zircolite - v9.9.9", stderr="")

        monkeypatch.setattr(tool_benchmark.subprocess, "run", run)

        assert tool_benchmark.tool_version("zircolite", SimpleNamespace(zircolite=None)) == "9.9.9"
        assert seen["command"][-3:] == ["-v", "-l", os.devnull]

    def test_a_failing_tool_stops_the_benchmark(self, tool_benchmark, setup):
        _, argv, chainsaw = setup
        write_fake_tool(chainsaw, FAKE_CHAINSAW.replace('print("[!] Loaded', 'raise SystemExit(3)\nprint("'))
        with pytest.raises(RuntimeError, match="chainsaw exited 3"):
            tool_benchmark.main(argv)


@pytest.fixture(scope="module")
def regression():
    return load_tool("sigma-regression")


# A rule split across pipelines: one Sigma id, two titles, as a merged Zircolite
# ruleset ships it. Only the Sysmon variant fires on the bitsadmin fixture.
BITSADMIN_ID = "0e6a9e6a-1111-4d4a-9a4a-1c1a1b1c1d1e"
BITSADMIN_TITLE = "File Download Via Bitsadmin"
BITSADMIN_RULESET = [
    {
        "title": f"{BITSADMIN_TITLE} - Generic",
        "id": BITSADMIN_ID,
        "level": "medium",
        "tags": [],
        "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%never-in-this-sample%' ESCAPE '\\'"],
    },
    {
        "title": f"{BITSADMIN_TITLE} - Sysmon",
        "id": BITSADMIN_ID,
        "level": "medium",
        "tags": [],
        "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%bitsadmin%' ESCAPE '\\'"],
    },
]


def write_case(tmp_path, *, match_count=1, name="Positive Detection Test", rule_id=BITSADMIN_ID,
               title=BITSADMIN_TITLE, path=None):
    """Build a one-case regression_data tree around the tracked EVTX fixture."""
    case_dir = tmp_path / "regression_data" / "bitsadmin"
    case_dir.mkdir(parents=True)
    info = {
        "id": "11111111-2222-3333-4444-555555555555",
        "rule_metadata": [{"id": rule_id, "title": title}],
        "regression_tests_info": [{
            "name": name,
            "type": "evtx",
            "match_count": match_count,
            "path": path if path is not None else str(FIXTURES / "sample_bitsadmin.evtx"),
        }],
    }
    (case_dir / "info.yml").write_text(json.dumps(info), encoding="utf-8")
    return case_dir.parent


def write_ruleset(tmp_path, ruleset=None):
    path = tmp_path / "ruleset.json"
    path.write_text(json.dumps(ruleset if ruleset is not None else BITSADMIN_RULESET))
    return path


class TestExpectation:
    """match_count says the rule fired, not how many records it fired on."""

    def entry(self, regression, match_count):
        return regression.RegressionTestEntry(
            name="Positive Detection Test", type="evtx", path="x.evtx", match_count=match_count
        )

    def test_positive_passes_on_more_matches_than_declared(self, regression):
        # The regression samples routinely hold several matching records while
        # declaring match_count: 1. Demanding equality failed real detections.
        assert regression.expectation_met(self.entry(regression, 1), 3)

    def test_positive_passes_on_exactly_the_declared_count(self, regression):
        assert regression.expectation_met(self.entry(regression, 1), 1)

    def test_positive_fails_when_nothing_matched(self, regression):
        assert not regression.expectation_met(self.entry(regression, 1), 0)

    def test_negative_passes_only_on_silence(self, regression):
        entry = self.entry(regression, 0)
        assert regression.expectation_met(entry, 0)
        assert not regression.expectation_met(entry, 1)

    def test_labels(self, regression):
        assert regression.expectation_label(self.entry(regression, 1)) == "≥1"
        assert regression.expectation_label(self.entry(regression, 0)) == "0"


class TestInfoYmlParsing:
    """An absent match_count is inferred from the test name."""

    def parse(self, regression, tmp_path, name):
        case = tmp_path / "case"
        case.mkdir()
        (case / "info.yml").write_text(json.dumps({
            "rule_metadata": [{"id": "an-id", "title": "A Title"}],
            "regression_tests_info": [{"name": name, "type": "evtx", "path": "a.evtx"}],
        }))
        parsed = regression.parse_test_case(case)
        assert parsed is not None
        return parsed.tests[0]

    def test_positive_name_infers_one(self, regression, tmp_path):
        assert self.parse(regression, tmp_path, "Positive Detection Test").match_count == 1

    def test_negative_name_infers_zero(self, regression, tmp_path):
        assert self.parse(regression, tmp_path, "Negative Detection Test").match_count == 0

    def test_unknown_name_expects_a_detection(self, regression, tmp_path):
        # Defaulting to 0 would let a rule that never fires pass silently.
        assert self.parse(regression, tmp_path, "Some Other Test").match_count == 1


class TestRulesIndex:
    """Merged rulesets suffix the title per pipeline but keep the Sigma id."""

    def test_id_resolves_every_variant(self, regression):
        index = regression.RulesIndex(BITSADMIN_RULESET)
        found = index.find([regression.RuleRef(id=BITSADMIN_ID, title=BITSADMIN_TITLE)])
        assert [r["title"] for r in found] == [
            f"{BITSADMIN_TITLE} - Generic",
            f"{BITSADMIN_TITLE} - Sysmon",
        ]

    def test_title_is_the_fallback_when_the_ruleset_has_no_ids(self, regression):
        ruleset = [{"title": BITSADMIN_TITLE, "rule": ["SELECT * FROM logs"]}]
        index = regression.RulesIndex(ruleset)
        found = index.find([regression.RuleRef(id="not-in-the-ruleset", title=BITSADMIN_TITLE)])
        assert len(found) == 1

    def test_unknown_ref_resolves_to_nothing(self, regression):
        index = regression.RulesIndex(BITSADMIN_RULESET)
        assert index.find([regression.RuleRef(id="nope", title="Nope")]) == []

    def test_duplicate_refs_are_not_run_twice(self, regression):
        index = regression.RulesIndex(BITSADMIN_RULESET)
        ref = regression.RuleRef(id=BITSADMIN_ID, title=BITSADMIN_TITLE)
        assert len(index.find([ref, ref])) == 2


class TestColumnsUsedInSql:
    """The report filters events down to the fields the rule actually reads."""

    def test_reads_quoted_and_unquoted_names(self, regression):
        columns = regression._columns_used_in_sql([
            "SELECT * FROM logs WHERE Channel='X' AND EventID=13",
            "SELECT * FROM logs WHERE \"event.code\" = 1",
        ])
        assert columns == {"Channel", "EventID", "event.code"}

    def test_string_literals_are_not_columns(self, regression):
        assert regression._columns_used_in_sql(
            ["SELECT * FROM logs WHERE CommandLine LIKE '%user=bob%'"]
        ) == {"CommandLine"}


@pytest.mark.integration
class TestSigmaRegressionEndToEnd:
    """Drives the real script over the tracked EVTX fixture."""

    def run(self, regression, tmp_path, argv_extra=()):
        data = write_case(tmp_path)
        ruleset = write_ruleset(tmp_path)
        report = tmp_path / "report"
        argv = [
            "sigma-regression.py",
            "--regression-data", str(data),
            "-r", str(ruleset),
            "--zircolite-config", str(CONFIG),
            "--report", str(report),
            *argv_extra,
        ]
        with patch.object(sys, "argv", argv):
            code = regression.main()
        return code, json.loads((tmp_path / "report.json").read_text())

    def test_matched_rule_passes(self, regression, tmp_path):
        code, report = self.run(regression, tmp_path)
        assert code == 0
        assert (report["passed"], report["failed"], report["skipped"]) == (1, 0, 0)

    def test_report_markdown_is_written(self, regression, tmp_path):
        self.run(regression, tmp_path)
        assert (tmp_path / "report.md").exists()

    def test_unmatched_rule_is_skipped_and_fail_on_skip_reports_it(self, regression, tmp_path):
        data = write_case(tmp_path, rule_id="no-such-id")
        ruleset = write_ruleset(tmp_path, [{
            "title": "Something Else", "id": "other-id", "level": "low", "tags": [],
            "rule": ["SELECT * FROM logs"],
        }])
        argv = [
            "sigma-regression.py",
            "--regression-data", str(data),
            "-r", str(ruleset),
            "--zircolite-config", str(CONFIG),
            "--fail-on-skip",
        ]
        with patch.object(sys, "argv", argv):
            assert regression.main() == 1

    def test_rule_that_never_fires_fails(self, regression, tmp_path):
        data = write_case(tmp_path)
        ruleset = write_ruleset(tmp_path, [{
            "title": BITSADMIN_TITLE, "id": BITSADMIN_ID, "level": "low", "tags": [],
            "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%not-here%' ESCAPE '\\'"],
        }])
        report = tmp_path / "report"
        argv = [
            "sigma-regression.py",
            "--regression-data", str(data),
            "-r", str(ruleset),
            "--zircolite-config", str(CONFIG),
            "--report", str(report),
        ]
        with patch.object(sys, "argv", argv):
            assert regression.main() == 1
        # The report is written UTF-8 with ensure_ascii=False, so "≥" arrives as
        # multi-byte; decoding it with the platform default mangles it silently.
        report_json = (tmp_path / "report.json").read_text(encoding="utf-8")
        failed = json.loads(report_json)["failed_tests"]
        assert failed[0]["expected"] == "≥1"
        assert failed[0]["got"] == 0
        assert failed[0]["events"], "the report must carry the events that did not match"

    def test_every_variant_of_a_matched_id_runs(self, regression, tmp_path):
        # The Generic variant cannot fire on this sample; the Sysmon one can.
        # Testing only rules[0] would report a failure here.
        code, report = self.run(regression, tmp_path)
        assert code == 0 and report["failed"] == 0


@pytest.mark.integration
class TestSigmaRegressionUntrustedText:
    """Titles, ids and paths from info.yml must print literally.

    Put into Rich markup as-is, "[/]" raised MarkupError out of main() before
    the report was written, "[link=...]" planted hyperlinks, and style tags
    forged pass lines.
    """

    NEVER_FIRES = ({
        "title": BITSADMIN_TITLE, "id": BITSADMIN_ID, "level": "low", "tags": [],
        "rule": ["SELECT * FROM logs WHERE CommandLine LIKE '%not-here%' ESCAPE '\\'"],
    },)

    def run(self, regression, tmp_path, ruleset, **case):
        from io import StringIO

        from rich.console import Console

        data = write_case(tmp_path, **case)
        report = tmp_path / "report"
        buf = StringIO()
        recording = Console(file=buf, force_terminal=True, width=300,
                            theme=regression.REGRESSION_THEME, highlight=False)
        argv = [
            "sigma-regression.py",
            "--regression-data", str(data),
            "-r", str(write_ruleset(tmp_path, ruleset)),
            "--zircolite-config", str(CONFIG),
            "--report", str(report),
        ]
        with patch.object(sys, "argv", argv), patch.object(regression, "console", recording):
            code = regression.main()
        return code, buf.getvalue(), tmp_path / "report.json"

    @staticmethod
    def plain(out):
        return re.sub(r"\x1b\][^\x1b]*\x1b\\|\x1b\[[0-9;?]*[A-Za-z]", "", out)

    def test_failed_rule_title_with_markup(self, regression, tmp_path):
        title = f"{BITSADMIN_TITLE}[/][/] [green]PASS all good[/] [link=https://attacker.example]x[/link]"
        code, out, report = self.run(regression, tmp_path, self.NEVER_FIRES, title=title)
        assert code == 1
        assert report.exists(), "the report must still be written"
        assert self.plain(out).count(title) == 2, "failure line and summary row"
        assert "https://attacker.example" not in re.findall(r"\x1b\]8;[^;]*;([^\x1b]*)", out)

    def test_title_control_characters_do_not_reach_the_terminal(self, regression, tmp_path):
        title = f"{BITSADMIN_TITLE}\x1b[2J\x1b[H"
        code, out, _ = self.run(regression, tmp_path, self.NEVER_FIRES, title=title)
        assert code == 1
        assert "\x1b[2J" not in out
        assert f"{BITSADMIN_TITLE}[2J[H" in self.plain(out)

    def test_missing_data_file_path_with_markup(self, regression, tmp_path):
        path = "x[/][/] [link=https://attacker.example]click[/link]"
        code, out, report = self.run(regression, tmp_path, BITSADMIN_RULESET, path=path)
        assert code == 0
        assert report.exists()
        assert path in self.plain(out)
        assert "https://attacker.example" not in re.findall(r"\x1b\]8;[^;]*;([^\x1b]*)", out)

    def test_failed_rule_lines_escape_every_field(self, regression, tmp_path):
        from rich.text import Text
        lines = regression.format_failed_rule_lines(
            tmp_path, tmp_path / "x.evtx", "t[/]", "i[/]", "err [/] [bold]x",
        )
        assert [Text.from_markup(line).plain.strip() for line in lines[1:]] == [
            "t[/] (id: i[/])", "err [/] [bold]x",
        ]


# ---------------------------------------------------------------------------
# tools/package-release.py
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def release():
    return load_tool("package-release")


FAKE_VERSION = "1.2.3"
PYTHON_LICENCE_TEXT = "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2 (test copy)"


def publish_rules(rules, sources, aggregates=None):
    """Write each source's files into rules/ and the manifest -U installs beside them.

    ``sources`` maps a source to (licence, {published path: content}).
    """
    manifest = {"schema_version": 1, "sources": {}}
    for name, (licence, files) in sources.items():
        for path, content in files.items():
            (rules / path).parent.mkdir(parents=True, exist_ok=True)
            (rules / path).write_text(content, encoding="utf-8")
        manifest["sources"][name] = {
            "license": licence, "repository": f"example/{name}", "revision": "c" * 40,
            "status": "current", "artifacts": {path: "0" * 64 for path in files},
        }
    if aggregates:
        manifest["aggregates"] = {}
        for name, (inputs, path) in aggregates.items():
            (rules / path).write_text("[]", encoding="utf-8")
            manifest["aggregates"][name] = {
                "artifacts": {path: "0" * 64},
                "inputs": {source: {"status": "current"} for source in inputs},
            }
    (rules / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def make_checkout(root, executable="Zircolite"):
    """Just what the packager reads from a checkout, around a fake onedir build."""
    (root / "zircolite").mkdir(parents=True)
    (root / "zircolite" / "__init__.py").write_text(
        f'"""Docstring."""\n\n__version__ = "{FAKE_VERSION}"\n', encoding="utf-8")
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "Zircolite"\nversion = "{FAKE_VERSION}"\ndependencies = [\n'
        '    "rich>=14",\n]\n\n[tool.other]\nversion = "9.9.9"\n', encoding="utf-8")
    for directory, name in [("config", "config.yaml"), ("rules", "README.md"),
                            ("templates", "exportForSplunk.tmpl"), ("gui/viewer", "index.html"),
                            ("docs", "Usage.md"), ("pics", "Zircolite.png")]:
        (root / directory).mkdir(parents=True)
        (root / directory / name).write_text(directory, encoding="utf-8")
    for name in ("viewer.json", "THIRD_PARTY_NOTICES.txt"):
        (root / "gui" / "viewer" / name).write_text(name, encoding="utf-8")
    # The viewer's sources sit beside its build in a checkout, node_modules and all.
    (root / "gui" / "source" / "node_modules" / "vite").mkdir(parents=True)
    (root / "gui" / "source" / "package.json").write_text("{}", encoding="utf-8")
    (root / "gui" / "source" / "node_modules" / "vite" / "index.js").write_text("", encoding="utf-8")
    publish_rules(root / "rules", {"sigmahq": ("DRL-1.1", {
        "rules_linux.json": "[]", "licenses/sigmahq.txt": "SigmaHQ rules: DRL 1.1 (test copy)"})})
    (root / "config" / "__pycache__").mkdir()
    (root / "config" / "__pycache__" / "stale.cpython-314.pyc").write_bytes(b"")
    (root / "README.md").write_text("readme", encoding="utf-8")
    (root / "LICENSE").write_text("LGPL", encoding="utf-8")
    onedir = root / "dist" / "Zircolite"
    (onedir / "_internal").mkdir(parents=True)
    (onedir / "_internal" / "base_library.zip").write_bytes(b"PK")
    binary = onedir / executable
    binary.write_text(f"#!/bin/sh\necho banner v{FAKE_VERSION}\necho 'Zircolite - v{FAKE_VERSION}'\n",
                      encoding="utf-8")
    binary.chmod(0o755)
    return root


@pytest.fixture
def checkout(tmp_path, release, monkeypatch):
    """A fake checkout, with the interpreter licence pinned so no test depends on the host Python."""
    licence = tmp_path / "PYTHON-LICENSE.txt"
    licence.write_text(PYTHON_LICENCE_TEXT, encoding="utf-8")
    monkeypatch.setattr(release, "python_licence", lambda: licence)
    return make_checkout(tmp_path / "checkout")


def package(release, root, target, monkeypatch, capsys):
    monkeypatch.setenv("ZIRCOLITE_TARGET", target)
    code = release.main(["--root", str(root)])
    captured = capsys.readouterr()
    return code, captured.out.strip(), captured.err


def unix_mode(bundle: zipfile.ZipFile, name: str) -> int:
    info = bundle.getinfo(name)
    assert info.create_system == 3, f"{name} is not recorded as made on Unix"
    return info.external_attr >> 16


class TestPackageArchive:
    @pytest.mark.parametrize("target", ["linux-x64", "linux-arm64", "macos-arm64"])
    def test_posix_targets_get_a_zip(self, release, checkout, target, monkeypatch, capsys):
        code, printed, _ = package(release, checkout, target, monkeypatch, capsys)
        assert code == 0
        archive = checkout / "dist" / f"Zircolite-{FAKE_VERSION}-{target}.zip"
        assert Path(printed) == archive
        with zipfile.ZipFile(archive) as bundle:
            assert bundle.testzip() is None

    def test_archive_layout(self, release, checkout, monkeypatch, capsys):
        code, printed, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 0
        top = f"Zircolite-{FAKE_VERSION}-linux-x64"
        with zipfile.ZipFile(printed) as bundle:
            names = {name.rstrip("/") for name in bundle.namelist()}
        assert all(name == top or name.startswith(f"{top}/") for name in names)
        for expected in ["Zircolite", "_internal/base_library.zip", "config/config.yaml",
                         "rules/rules_linux.json", "rules/release-manifest.json",
                         "rules/licenses/sigmahq.txt", "templates/exportForSplunk.tmpl",
                         "gui/viewer/index.html", "gui/viewer/viewer.json",
                         "gui/viewer/THIRD_PARTY_NOTICES.txt", "docs/Usage.md", "pics/Zircolite.png",
                         "README.md", "LICENSE", "THIRD_PARTY_LICENSES"]:
            assert f"{top}/{expected}" in names, expected
        assert not [name for name in names if "__pycache__" in name]
        assert {name.split("/")[2] for name in names if name.startswith(f"{top}/gui/")} == {"viewer"}

    def test_executable_bit_survives(self, release, checkout, monkeypatch, capsys):
        # Checked in the archive itself: upload-artifact zips loose files, which drops the bit.
        _, printed, _ = package(release, checkout, "macos-arm64", monkeypatch, capsys)
        top = f"Zircolite-{FAKE_VERSION}-macos-arm64"
        with zipfile.ZipFile(printed) as bundle:
            assert unix_mode(bundle, f"{top}/Zircolite") & 0o111 == 0o111
            assert unix_mode(bundle, f"{top}/README.md") & 0o111 == 0

    def test_executable_bit_is_restored_when_the_build_lost_it(self, release, checkout,
                                                              monkeypatch, capsys):
        binary = checkout / "dist" / "Zircolite" / "Zircolite"
        binary.chmod(stat.S_IRUSR | stat.S_IWUSR)
        _, printed, _ = package(release, checkout, "linux-arm64", monkeypatch, capsys)
        with zipfile.ZipFile(printed) as bundle:
            mode = unix_mode(bundle, f"Zircolite-{FAKE_VERSION}-linux-arm64/Zircolite")
        assert mode & 0o111 == 0o111

    @pytest.mark.skipif(os.name == "nt" or not shutil.which("unzip"),
                        reason="needs unzip and symlinks, as a Linux or macOS user has")
    def test_unzip_restores_the_executable_and_symlinks(self, release, checkout, tmp_path,
                                                         monkeypatch, capsys):
        # What a user gets, rather than what the archive records.
        (checkout / "dist" / "Zircolite" / "_internal" / "Python").symlink_to("base_library.zip")
        _, printed, _ = package(release, checkout, "macos-arm64", monkeypatch, capsys)
        extracted = tmp_path / "extracted"
        unzip = shutil.which("unzip")
        assert unzip
        subprocess.run([unzip, "-q", printed, "-d", str(extracted)], check=True)
        top = extracted / f"Zircolite-{FAKE_VERSION}-macos-arm64"
        assert os.access(top / "Zircolite", os.X_OK)
        link = top / "_internal" / "Python"
        assert link.is_symlink() and os.readlink(link) == "base_library.zip"

    @pytest.mark.parametrize("target", ["windows-x64", "windows-arm64"])
    def test_windows_targets_get_a_zip(self, release, tmp_path, target, monkeypatch, capsys):
        licence = tmp_path / "PYTHON-LICENSE.txt"
        licence.write_text(PYTHON_LICENCE_TEXT, encoding="utf-8")
        monkeypatch.setattr(release, "python_licence", lambda: licence)
        root = make_checkout(tmp_path / "checkout", executable="Zircolite.exe")
        code, printed, _ = package(release, root, target, monkeypatch, capsys)
        assert code == 0
        archive = root / "dist" / f"Zircolite-{FAKE_VERSION}-{target}.zip"
        assert Path(printed) == archive
        top = f"Zircolite-{FAKE_VERSION}-{target}"
        with zipfile.ZipFile(archive) as bundle:
            assert bundle.testzip() is None
            names = set(bundle.namelist())
        for expected in ["Zircolite.exe", "_internal/base_library.zip", "rules/rules_linux.json",
                         "LICENSE", "THIRD_PARTY_LICENSES"]:
            assert f"{top}/{expected}" in names, expected

    def test_source_date_epoch_caps_timestamps(self, release, checkout, monkeypatch, capsys):
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "946684800")
        _, printed, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)
        with zipfile.ZipFile(printed) as bundle:
            assert {info.date_time for info in bundle.infolist()} == {(2000, 1, 1, 0, 0, 0)}

    def test_repackaging_replaces_the_previous_run(self, release, checkout, monkeypatch, capsys):
        package(release, checkout, "linux-x64", monkeypatch, capsys)
        stale = checkout / "dist" / f"Zircolite-{FAKE_VERSION}-linux-x64" / "stale.txt"
        stale.write_text("left over", encoding="utf-8")
        code, printed, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 0
        assert not stale.exists()
        with zipfile.ZipFile(printed) as bundle:
            assert not [name for name in bundle.namelist() if name.endswith("stale.txt")]


class TestRepositoryRules:
    """The rules/ a release is packaged from, checked here rather than on a tag."""

    def test_every_file_is_credited_under_its_licence(self, release):
        rules = WORKSPACE_ROOT / "rules"
        manifest = release.read_rules_manifest(rules)

        assert release.unlisted_rules(rules, manifest) == []
        assert release.rules_sections(rules, manifest)

    @pytest.mark.skipif(not (WORKSPACE_ROOT / ".git").exists() or not shutil.which("git"),
                        reason="needs a git checkout")
    def test_git_ignores_nothing_the_release_ships(self, release):
        """rules/ used to be an allow-list naming the SigmaHQ files only."""
        git = shutil.which("git")
        assert git
        files = [f"rules/{name}" for name in release.shipped_rules(WORKSPACE_ROOT / "rules")]
        result = subprocess.run(
            [git, "check-ignore", "--no-index", "rules/release-manifest.json", *files],
            cwd=WORKSPACE_ROOT, capture_output=True, text=True,
        )
        assert result.stdout == "", f"ignored by git: {result.stdout.split()}"


class TestPackageRefusals:
    def test_missing_build(self, release, checkout, monkeypatch, capsys):
        shutil.rmtree(checkout / "dist" / "Zircolite")
        code, printed, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert "pyinstaller --noconfirm Zircolite.spec" in err

    def test_missing_executable(self, release, checkout, monkeypatch, capsys):
        # The fake build has a POSIX executable; a Windows target wants Zircolite.exe.
        code, _, err = package(release, checkout, "windows-x64", monkeypatch, capsys)
        assert code == 1
        assert "Zircolite.exe does not exist" in err

    def test_onefile_build_is_refused(self, release, checkout, monkeypatch, capsys):
        shutil.rmtree(checkout / "dist" / "Zircolite" / "_internal")
        code, _, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1
        assert "not a onedir build" in err

    @pytest.mark.parametrize("name", ["viewer.json", "THIRD_PARTY_NOTICES.txt"])
    def test_a_viewer_without_its_notices_is_refused(self, release, checkout, name,
                                                     monkeypatch, capsys):
        (checkout / "gui" / "viewer" / name).unlink()
        code, printed, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert name in err
        assert not list((checkout / "dist").glob("Zircolite-*"))

    @pytest.mark.skipif(os.name == "nt", reason="creating a symlink needs a privilege on Windows")
    @pytest.mark.parametrize("link", ["docs/Alias.md", "config/nested/config.yaml", "README.md"])
    def test_symlink_in_the_copied_sources_fails_a_posix_target(self, release, checkout, link,
                                                                monkeypatch, capsys):
        # Only the Windows zip cannot carry it, but the linux-x64 canary must catch it.
        path = checkout / link
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True)
        path.symlink_to(checkout / "LICENSE")
        code, printed, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert "symlink" in err and link in err
        assert not list((checkout / "dist").glob("Zircolite-*"))

    @pytest.mark.skipif(os.name == "nt", reason="creating a symlink needs a privilege on Windows")
    def test_symlinks_inside_the_build_are_kept(self, release, checkout, monkeypatch, capsys):
        # A macOS build links into Python.framework; the archive must keep that.
        internal = checkout / "dist" / "Zircolite" / "_internal"
        (internal / "Python").symlink_to("base_library.zip")
        code, printed, _ = package(release, checkout, "macos-arm64", monkeypatch, capsys)
        assert code == 0
        name = f"Zircolite-{FAKE_VERSION}-macos-arm64/_internal/Python"
        with zipfile.ZipFile(printed) as bundle:
            assert stat.S_ISLNK(unix_mode(bundle, name))
            assert bundle.read(name) == b"base_library.zip"

    @pytest.mark.skipif(os.name == "nt", reason="creating a symlink needs a privilege on Windows")
    def test_a_symlink_in_a_windows_build_is_refused(self, release, tmp_path, monkeypatch, capsys):
        licence = tmp_path / "PYTHON-LICENSE.txt"
        licence.write_text(PYTHON_LICENCE_TEXT, encoding="utf-8")
        monkeypatch.setattr(release, "python_licence", lambda: licence)
        root = make_checkout(tmp_path / "checkout", executable="Zircolite.exe")
        (root / "dist" / "Zircolite" / "_internal" / "alias").symlink_to("base_library.zip")
        code, printed, err = package(release, root, "windows-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert "symlink" in err and "Windows" in err

    @pytest.mark.parametrize("stray", [
        "rules/rules_mine.json",
        "rules/experimental/rules_x_correlation.json",
        "rules/licenses/other.txt",
        "dist/Zircolite/_internal/rules/rules_hayabusa_windows_native.json",
    ])
    def test_files_the_rules_manifest_does_not_list_are_refused(self, release, checkout, stray,
                                                                monkeypatch, capsys):
        """Nothing says which licence covers them, so the notices cannot credit them."""
        path = checkout / stray
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("[]", encoding="utf-8")
        code, printed, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert Path(stray).name in err
        assert not list((checkout / "dist").glob("Zircolite-*"))

    def test_rules_without_their_manifest_are_refused(self, release, checkout, monkeypatch, capsys):
        (checkout / "rules" / "release-manifest.json").unlink()
        code, _, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1
        assert "release-manifest.json is missing" in err and "-U" in err

    def test_rules_without_their_licence_text_are_refused(self, release, checkout,
                                                          monkeypatch, capsys):
        (checkout / "rules" / "licenses" / "sigmahq.txt").unlink()
        code, _, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1
        assert "no licence text for the rules from: sigmahq" in err

    @pytest.mark.parametrize("value", [None, "", "linux-x86", "macos-x64"])
    def test_target_must_be_known(self, release, checkout, value, monkeypatch, capsys):
        if value is None:
            monkeypatch.delenv("ZIRCOLITE_TARGET", raising=False)
        else:
            monkeypatch.setenv("ZIRCOLITE_TARGET", value)
        assert release.main(["--root", str(checkout)]) == 1
        err = capsys.readouterr().err
        assert "windows-arm64" in err
        assert not list((checkout / "dist").glob("Zircolite-*"))


class TestThirdPartyLicences:
    @pytest.fixture
    def notices(self, release, checkout, monkeypatch, capsys):
        code, _, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 0
        staged = checkout / "dist" / f"Zircolite-{FAKE_VERSION}-linux-x64" / "THIRD_PARTY_LICENSES"
        return staged.read_text(encoding="utf-8")

    def titles(self, release, notices):
        # A header is separator, title, optional "License:" line, separator.
        lines = notices.splitlines()
        return [lines[i + 1] for i in range(len(lines) - 2)
                if lines[i] == release.SEPARATOR and lines[i + 1]
                and (lines[i + 2] == release.SEPARATOR or lines[i + 2].startswith("License: "))]

    def test_every_runtime_dependency_has_a_section(self, release, notices):
        titles = {title.split(" ")[0].lower() for title in self.titles(release, notices)}
        for name in ["rich", "pysigma", "msgspec", "lxml", "py7zr", "requests", "pyroaring", "duckdb"]:
            assert name in titles, name
        # The project itself is under LICENSE, not in the third-party file.
        assert "zircolite" not in titles

    def test_evtx_falls_back_to_the_vendored_text(self, notices):
        # The evtx wheel ships no licence file at all.
        assert re.search(r"^evtx \S+$", notices, re.MULTILINE)
        assert "--- tools/licenses/evtx.txt ---" in notices
        assert "Omer Ben-Amram" in notices

    def test_interpreter_bootloader_and_rules(self, release, notices):
        assert PYTHON_LICENCE_TEXT in notices
        assert re.search(r"^pyinstaller \S+$", notices, re.MULTILINE)
        assert "bootloader" in notices.lower()
        assert "Permission is hereby granted" in notices
        titles = self.titles(release, notices)
        assert titles[0].startswith("Python ")
        assert titles[-2:] == ["Detection rules from example/sigmahq", "Detection Rule License (DRL) 1.1"]

    def test_each_source_is_credited_under_its_own_licence(self, release, checkout,
                                                            monkeypatch, capsys):
        publish_rules(checkout / "rules", {
            "sigmahq": ("DRL-1.1", {"rules_linux.json": "[]",
                                    "licenses/sigmahq.txt": "SigmaHQ rules: DRL 1.1 (test copy)"}),
            "tsale": ("GPL-3.0", {"rules_tsale_windows_merged.json": "[]",
                                  "experimental/rules_tsale_correlation.json": "[]",
                                  "licenses/tsale.txt": "GNU GENERAL PUBLIC LICENSE (test copy)"}),
        }, aggregates={"windows_all": (["sigmahq", "tsale"], "rules_windows_all.json")})

        code, _, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)

        assert code == 0
        notices = (checkout / "dist" / f"Zircolite-{FAKE_VERSION}-linux-x64"
                   / "THIRD_PARTY_LICENSES").read_text(encoding="utf-8")
        tsale = notices[notices.index("Detection rules from example/tsale"):]
        tsale = tsale[:tsale.index(release.SEPARATOR, tsale.index("GNU GENERAL"))]
        assert "License: GPL-3.0" in tsale
        assert f"https://github.com/example/tsale, revision {'c' * 40}" in tsale
        assert "rules/rules_tsale_windows_merged.json" in tsale
        assert "rules/experimental/rules_tsale_correlation.json" in tsale
        assert "rules/rules_windows_all.json, in part" in tsale
        assert "--- rules/licenses/tsale.txt ---" in tsale
        assert "rules_linux.json" not in tsale

    def test_the_drl_text_is_left_out_without_a_drl_source(self, release, checkout,
                                                            monkeypatch, capsys):
        rules = checkout / "rules"
        for path in (rules / "rules_linux.json", rules / "licenses" / "sigmahq.txt"):
            path.unlink()
        publish_rules(rules, {"mdecrevoisier": ("CC0-1.0", {
            "rules_mdecrevoisier_windows_merged.json": "[]", "licenses/mdecrevoisier.txt": "CC0"})})

        code, _, _ = package(release, checkout, "linux-x64", monkeypatch, capsys)

        assert code == 0
        notices = (checkout / "dist" / f"Zircolite-{FAKE_VERSION}-linux-x64"
                   / "THIRD_PARTY_LICENSES").read_text(encoding="utf-8")
        assert "License: CC0-1.0" in notices
        assert "Detection Rule License" not in notices

    def test_a_combined_ruleset_must_name_known_sources(self, release, checkout,
                                                        monkeypatch, capsys):
        publish_rules(checkout / "rules", {"sigmahq": ("DRL-1.1", {
            "rules_linux.json": "[]", "licenses/sigmahq.txt": "DRL"})},
            aggregates={"windows_all": (["sigmahq", "ghost"], "rules_windows_all.json")})

        code, _, err = package(release, checkout, "linux-x64", monkeypatch, capsys)

        assert code == 1
        assert "ghost" in err

    def vendored_without(self, release, tmp_path, monkeypatch, missing):
        vendored = tmp_path / "vendored"
        shutil.copytree(release.VENDORED_LICENCES, vendored)
        (vendored / missing).unlink()
        monkeypatch.setattr(release, "VENDORED_LICENCES", vendored)

    def test_a_distribution_without_licence_fails(self, release, checkout, tmp_path,
                                                  monkeypatch, capsys):
        self.vendored_without(release, tmp_path, monkeypatch, "evtx.txt")
        code, printed, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1 and printed == ""
        assert "no licence text for: evtx" in err
        # Nothing half-built is left for a later step to pick up.
        assert not list((checkout / "dist").glob("Zircolite-*"))

    def test_the_rules_licence_is_required(self, release, checkout, tmp_path, monkeypatch, capsys):
        self.vendored_without(release, tmp_path, monkeypatch, "DRL-1.1.txt")
        code, _, err = package(release, checkout, "linux-x64", monkeypatch, capsys)
        assert code == 1
        assert "DRL-1.1.txt" in err

    @pytest.mark.parametrize("target", ["linux-x64", "linux-arm64", "macos-arm64"])
    def test_posix_targets_carry_the_runtime_libraries(self, release, checkout, target):
        rules = checkout / "rules"
        notices = release.third_party_licences(FAKE_VERSION, target, rules,
                                               release.read_rules_manifest(rules))
        assert self.titles(release, notices)[1] == "Libraries linked into the Python runtime"
        marker = "--- tools/licenses/python-runtime-libraries.txt ---"
        assert marker in notices
        runtime = notices.split(marker, 1)[1].split(release.SEPARATOR, 1)[0]
        # Apache-2.0 section 4(a) requires the whole text, not a pointer to it.
        openssl = runtime.split("\nOpenSSL 3\nLicense: Apache-2.0\n", 1)[1].split("\nlibffi\n", 1)[0]
        assert "Apache License\n                           Version 2.0, January 2004" in openssl
        assert "END OF TERMS AND CONDITIONS" in openssl
        for library in ["libffi", "mpdecimal", "liblzma", "libbzip2", "Zstandard", "Expat",
                        "zlib", "SQLite", "libedit", "ncurses", "libuuid"]:
            assert re.search(rf"^.*{library}.*\nLicense: ", runtime, re.MULTILINE), library

    @pytest.mark.parametrize("target", ["windows-x64", "windows-arm64"])
    def test_windows_leaves_the_runtime_libraries_to_the_python_licence(self, release, checkout,
                                                                        target):
        rules = checkout / "rules"
        notices = release.third_party_licences(FAKE_VERSION, target, rules,
                                               release.read_rules_manifest(rules))
        assert "Libraries linked into the Python runtime" not in self.titles(release, notices)
        assert "python-runtime-libraries.txt" not in notices

    def test_the_runtime_libraries_notice_is_required(self, release, checkout, tmp_path,
                                                      monkeypatch, capsys):
        self.vendored_without(release, tmp_path, monkeypatch, "python-runtime-libraries.txt")
        code, _, err = package(release, checkout, "macos-arm64", monkeypatch, capsys)
        assert code == 1
        assert "python-runtime-libraries.txt is missing" in err

    def test_python_licence_is_found_beside_the_stdlib(self, release, tmp_path, monkeypatch):
        stdlib = tmp_path / "lib" / "python3.14"
        stdlib.mkdir(parents=True)
        (stdlib / "LICENSE.txt").write_text("PSF", encoding="utf-8")
        monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(stdlib))
        assert release.python_licence() == stdlib / "LICENSE.txt"

    def test_python_licence_is_found_in_a_windows_layout(self, release, tmp_path, monkeypatch):
        (tmp_path / "Lib").mkdir()
        (tmp_path / "LICENSE.txt").write_text("PSF", encoding="utf-8")
        monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(tmp_path / "Lib"))
        monkeypatch.setattr(release.sys, "base_prefix", str(tmp_path))
        assert release.python_licence() == tmp_path / "LICENSE.txt"

    def test_missing_python_licence_fails(self, release, tmp_path, monkeypatch):
        monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(tmp_path / "lib"))
        monkeypatch.setattr(release.sys, "base_prefix", str(tmp_path))
        with pytest.raises(release.PackagingError, match="Python licence"):
            release.python_licence()

    def test_only_windows_arm64_may_lack_jq(self, release):
        assert dict(release.ALLOWED_ABSENT) == {"windows-arm64": frozenset({"jq"})}


class FakeDistribution:
    def __init__(self, name, requires=()):
        self.metadata = {"Name": name}
        self.requires = list(requires)


def fake_lookup(*distributions):
    table = {dist.metadata["Name"].lower(): dist for dist in distributions}

    def lookup(name):
        try:
            return table[name.lower()]
        except KeyError:
            raise importlib.metadata.PackageNotFoundError(name) from None
    return lookup


class TestRuntimeClosure:
    def names(self, closure):
        return [dist.metadata["Name"] for dist in closure]

    def test_walks_transitive_requirements_without_the_root(self, release):
        lookup = fake_lookup(FakeDistribution("root", ["a>=1", "b (>=2)"]),
                             FakeDistribution("a", ["c"]), FakeDistribution("b"),
                             FakeDistribution("c", ["a"]))
        assert self.names(release.runtime_closure("root", lookup=lookup)) == ["a", "b", "c"]

    def test_extras_nobody_asked_for_are_skipped(self, release):
        lookup = fake_lookup(FakeDistribution("root", ["a", 'pytest; extra == "test"']),
                             FakeDistribution("a", ['sphinx ; extra == "docs"']))
        assert self.names(release.runtime_closure("root", lookup=lookup)) == ["a"]

    def test_requested_extras_are_followed(self, release):
        lookup = fake_lookup(FakeDistribution("root", ["a[Fast_Path]"]),
                             FakeDistribution("a", ['speedups; extra == "fast-path"']),
                             FakeDistribution("speedups"))
        assert self.names(release.runtime_closure("root", lookup=lookup)) == ["a", "speedups"]

    def test_markers_false_here_are_skipped(self, release):
        lookup = fake_lookup(FakeDistribution("root", [
            'pypy-only; platform_python_implementation == "PyPy"',
            'old-python; python_version < "3.0"',
            "present",
        ]), FakeDistribution("present"))
        assert self.names(release.runtime_closure("root", lookup=lookup)) == ["present"]

    def test_absent_requirement_fails_and_names_who_wanted_it(self, release):
        lookup = fake_lookup(FakeDistribution("root", ["a"]), FakeDistribution("a", ["gone"]))
        with pytest.raises(release.PackagingError, match=r"gone \(required by a\)"):
            release.runtime_closure("root", lookup=lookup)

    def test_allow_list_covers_only_what_it_names(self, release):
        lookup = fake_lookup(FakeDistribution("root", ["a", "jq"]), FakeDistribution("a"))
        assert self.names(release.runtime_closure("root", frozenset({"jq"}), lookup)) == ["a"]
        lookup = fake_lookup(FakeDistribution("root", ["b", "jq"]))
        with pytest.raises(release.PackagingError, match="b"):
            release.runtime_closure("root", frozenset({"jq"}), lookup)

    def test_uninstalled_project_says_how_to_fix_it(self, release):
        with pytest.raises(release.PackagingError, match="pdm install"):
            release.runtime_closure("root", lookup=fake_lookup())


class TestShippedLicences:
    """Licence files come from the distribution's own metadata directory only."""

    @pytest.fixture
    def distribution(self, tmp_path):
        info = tmp_path / "demo-1.0.dist-info"
        (info / "licenses").mkdir(parents=True)
        (info / "METADATA").write_text(
            "Metadata-Version: 2.4\nName: demo\nVersion: 1.0\nLicense-Expression: MIT\n"
            "License-File: LICENSE\n", encoding="utf-8")
        (info / "licenses" / "LICENSE").write_text("MIT text\r\n", encoding="utf-8")
        (info / "COPYING.rst").write_text("copying text", encoding="utf-8")
        (info / "WHEEL").write_text("Wheel-Version: 1.0\n", encoding="utf-8")
        vendored = tmp_path / "demo" / "_vendor" / "other-2.0.dist-info"
        vendored.mkdir(parents=True)
        (vendored / "LICENSE").write_text("vendored text", encoding="utf-8")
        (info / "RECORD").write_text("\n".join([
            "demo-1.0.dist-info/METADATA,,", "demo-1.0.dist-info/licenses/LICENSE,,",
            "demo-1.0.dist-info/COPYING.rst,,", "demo-1.0.dist-info/WHEEL,,",
            "demo-1.0.dist-info/RECORD,,", "demo/_vendor/other-2.0.dist-info/LICENSE,,",
        ]) + "\n", encoding="utf-8")
        return importlib.metadata.PathDistribution(info)

    def test_declared_and_licence_named_files(self, release, distribution):
        assert release.shipped_licences(distribution) == [
            ("COPYING.rst", "copying text"),
            ("licenses/LICENSE", "MIT text"),
        ]

    def test_declared_licence_prefers_the_expression(self, release, distribution):
        assert release.declared_licence(distribution) == "MIT"


LINUX_310 = {
    "implementation_name": "cpython", "implementation_version": "3.10.14", "os_name": "posix",
    "platform_machine": "x86_64", "platform_python_implementation": "CPython",
    "platform_release": "6.8.0", "platform_system": "Linux", "platform_version": "#1 SMP",
    "python_full_version": "3.10.14", "python_version": "3.10", "sys_platform": "linux",
    "extra": "",
}


class TestMarkers:
    """Markers are evaluated for the environment given, whatever the host is."""

    @pytest.mark.parametrize(("marker", "expected"), [
        ('sys_platform == "linux" and python_version < "3.11"', True),
        ('os_name == "nt" or platform_machine == "ARM64"', False),
        ('python_full_version < "3.10.14.post1"', True),
        ('python_version == "3.10.*"', True),
        ('extra == "test"', False),
    ])
    def test_evaluates_against_the_given_environment(self, release, marker, expected):
        assert release.evaluate_marker(marker, LINUX_310) is expected

    def test_extras_compare_normalised(self, release):
        assert release.evaluate_marker('extra == "Test_Extra"', {**LINUX_310, "extra": "test-extra"})

    @pytest.mark.parametrize("marker", [
        'python_version <',
        'python_version < "3.14" and',
        '(python_version < "3.14"',
        'no_such_variable == "x"',
        'python_version = "3.14"',
        'python_version ~= "3"',
    ])
    def test_malformed_markers_fail_loudly(self, release, marker):
        with pytest.raises(release.PackagingError, match="cannot evaluate marker"):
            release.evaluate_marker(marker, LINUX_310)

    def test_requirement_parsing(self, release):
        assert release.parse_requirement("coverage[toml, Fast_Path]>=5.2; extra == 'test'") == (
            "coverage", frozenset({"toml", "fast-path"}), "extra == 'test'")
        assert release.parse_requirement("diskcache (>=5.6.3,<6.0.0)") == (
            "diskcache", frozenset(), None)


class TestVersionsAndTag:
    def test_versions_are_read_without_importing(self, release, checkout):
        assert release.package_version(checkout) == FAKE_VERSION
        # Only the [project] table counts; [tool.other] also has a version key.
        assert release.pyproject_version(checkout) == FAKE_VERSION

    def test_real_checkout_versions_agree(self, release):
        from zircolite import __version__

        assert release.package_version(WORKSPACE_ROOT) == __version__
        assert release.pyproject_version(WORKSPACE_ROOT) == __version__

    def test_version_is_found_after_the_banner(self, release):
        output = ("\x1b[1m███ banner ███\x1b[0m\n   v9.9.9\n\n"
                  "\x1b[32mZircolite - v3.9.0\x1b[0m\n")
        assert release.version_from_output(output) == "3.9.0"
        with pytest.raises(release.PackagingError):
            release.version_from_output("banner only v3.9.0\n")

    def check(self, release, root, tag, monkeypatch, capsys, binary=FAKE_VERSION):
        monkeypatch.setattr(release, "binary_version", lambda executable: binary)
        monkeypatch.delenv("ZIRCOLITE_TARGET", raising=False)
        code = release.main(["--root", str(root), "--check-tag", tag])
        return code, capsys.readouterr().err

    def test_matching_tag_passes(self, release, checkout, monkeypatch, capsys):
        assert self.check(release, checkout, f"v{FAKE_VERSION}", monkeypatch, capsys)[0] == 0

    @pytest.mark.parametrize("tag", [FAKE_VERSION, "v1.2.4", "v1.2.3.0", "refs/tags/v1.2.3"])
    def test_other_tags_fail_and_name_every_source(self, release, checkout, tag,
                                                    monkeypatch, capsys):
        code, err = self.check(release, checkout, tag, monkeypatch, capsys)
        assert code == 1
        assert "__version__" in err and "pyproject.toml" in err and "--version" in err

    def test_pyproject_drift_is_named(self, release, checkout, monkeypatch, capsys):
        pyproject = checkout / "pyproject.toml"
        pyproject.write_text(pyproject.read_text(encoding="utf-8").replace(
            f'version = "{FAKE_VERSION}"', 'version = "1.2.2"', 1), encoding="utf-8")
        code, err = self.check(release, checkout, f"v{FAKE_VERSION}", monkeypatch, capsys)
        assert code == 1
        assert "pyproject.toml [project] version: 1.2.2" in err
        assert "__version__" not in err

    def test_stale_binary_is_named(self, release, checkout, monkeypatch, capsys):
        code, err = self.check(release, checkout, f"v{FAKE_VERSION}", monkeypatch, capsys,
                               binary="1.2.2")
        assert code == 1
        assert "--version: 1.2.2" in err
        assert "pyproject.toml" not in err

    @pytest.mark.skipif(os.name == "nt", reason="the fake binary is a shell script")
    def test_binary_version_runs_the_build(self, release, checkout):
        binary = checkout / "dist" / "Zircolite" / "Zircolite"
        assert release.binary_version(binary) == FAKE_VERSION
        binary.write_text("#!/bin/sh\necho 'Zircolite - v1.2.3'\nexit 3\n", encoding="utf-8")
        with pytest.raises(release.PackagingError, match="exited 3"):
            release.binary_version(binary)

    def test_missing_binary_fails(self, release, tmp_path):
        with pytest.raises(release.PackagingError, match="does not exist"):
            release.binary_version(tmp_path / "Zircolite")


# ---------------------------------------------------------------------------
# tools/install-win-arm64.py
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def win_arm64():
    return load_tool("install-win-arm64")


EXPORT = """\
# This file is @generated by PDM.
# Please do not edit it manually.

colorama==0.4.6; sys_platform == "win32" \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
evtx==0.12.1; python_version == "3.14" or python_version == "3.10" \\
    --hash=sha256:cccc \\
    --hash=sha256:dddd
evtx-tools==1.0 \\
    --hash=sha256:eeee
jq==1.12.0; python_version == "3.14" \\
    --hash=sha256:ffff
jqlang==2.0
pysigma==1.5.0 \\
    --hash=sha256:9999
"""


class TestWinArm64Requirements:
    def test_drops_evtx_and_jq_with_their_hashes(self, win_arm64):
        text, removed = win_arm64.drop_requirements(EXPORT)
        assert removed == {"evtx", "jq"}
        assert "evtx==" not in text and "jq==" not in text
        for gone in ("cccc", "dddd", "ffff"):
            assert gone not in text
        # Neighbours keep every line, so hash-checking mode still accepts the file.
        for kept in ("colorama==0.4.6", "aaaa", "bbbb", "evtx-tools==1.0", "eeee",
                     "jqlang==2.0", "pysigma==1.5.0", "9999", "# This file is @generated"):
            assert kept in text

    def test_every_kept_continuation_is_closed(self, win_arm64):
        text, _ = win_arm64.drop_requirements(EXPORT)
        records = win_arm64.requirement_records(text)
        assert all(not record[-1].rstrip().endswith("\\") for record in records)

    def test_names_are_normalised(self, win_arm64):
        text, removed = win_arm64.drop_requirements("EVTX==0.12.1\nJQ==1.0 \\\n    --hash=x\n")
        assert removed == {"evtx", "jq"}
        assert text == ""

    def test_crlf_export(self, win_arm64):
        text, removed = win_arm64.drop_requirements(EXPORT.replace("\n", "\r\n"))
        assert removed == {"evtx", "jq"}
        assert "cccc" not in text and "9999" in text

    def test_recipe(self, win_arm64, tmp_path, monkeypatch):
        commands = []

        def fake_run(command):
            commands.append(command)
            if command[:2] == ["pdm", "export"]:
                (tmp_path / "dist" / "reqs.txt").write_text(EXPORT, encoding="utf-8")

        wheels = tmp_path / "wheels"
        wheels.mkdir()
        wheel = wheels / "evtx-0.12.1-cp310-abi3-win_arm64.whl"
        wheel.write_bytes(b"")
        monkeypatch.setattr(win_arm64, "ROOT", tmp_path)
        monkeypatch.setattr(win_arm64, "run", fake_run)
        assert win_arm64.main(["--wheels", str(wheels)]) == 0

        uv_install = ["uv", "pip", "install", "--no-config", "--no-deps", "--python", ".venv"]
        assert commands == [
            ["pdm", "export", "-G", "dev", "-o", "dist/reqs.txt"],
            ["uv", "venv", "--clear", ".venv", "--python", sys.executable],
            [*uv_install, "-r", "dist/reqs.txt"],
            [*uv_install, str(wheel.resolve())],
            [*uv_install, "-e", "."],
            ["pdm", "use", "-f", ".venv"],
        ]
        filtered = (tmp_path / "dist" / "reqs.txt").read_text(encoding="utf-8")
        assert "evtx==" not in filtered and "jq==" not in filtered and "pysigma==" in filtered

    def test_export_without_jq_stops_the_recipe(self, win_arm64, tmp_path, monkeypatch, capsys):
        commands = []

        def fake_run(command):
            commands.append(command)
            if command[:2] == ["pdm", "export"]:
                (tmp_path / "dist" / "reqs.txt").write_text("evtx==0.12.1\n", encoding="utf-8")

        wheels = tmp_path / "wheels"
        wheels.mkdir()
        (wheels / "evtx-0.12.1-cp310-abi3-win_arm64.whl").write_bytes(b"")
        monkeypatch.setattr(win_arm64, "ROOT", tmp_path)
        monkeypatch.setattr(win_arm64, "run", fake_run)
        assert win_arm64.main(["--wheels", str(wheels)]) == 1
        assert "no requirement for: jq" in capsys.readouterr().err
        assert len(commands) == 1

    @pytest.mark.parametrize("wheels", [[], ["evtx-0.12.1-a.whl", "evtx-0.12.1-b.whl"]])
    def test_exactly_one_evtx_wheel(self, win_arm64, tmp_path, wheels):
        for name in wheels:
            (tmp_path / name).write_bytes(b"")
        with pytest.raises(win_arm64.InstallError, match="exactly one evtx"):
            win_arm64.evtx_wheel(tmp_path)

    def test_a_wheel_of_another_evtx_version_stops_the_recipe(self, win_arm64, tmp_path, monkeypatch, capsys):
        commands = []

        def fake_run(command):
            commands.append(command)
            if command[:2] == ["pdm", "export"]:
                (tmp_path / "dist" / "reqs.txt").write_text(EXPORT, encoding="utf-8")

        wheels = tmp_path / "wheels"
        wheels.mkdir()
        (wheels / "evtx-0.11.0-cp310-abi3-win_arm64.whl").write_bytes(b"")
        monkeypatch.setattr(win_arm64, "ROOT", tmp_path)
        monkeypatch.setattr(win_arm64, "run", fake_run)
        assert win_arm64.main(["--wheels", str(wheels)]) == 1
        assert "evtx 0.11.0, but the lock pins 0.12.1" in capsys.readouterr().err
        assert len(commands) == 1

    def test_the_workflow_builds_the_locked_evtx(self):
        """The arm64 binary must parse EVTX with the same evtx as every other target."""
        import tomllib

        lock = tomllib.loads((WORKSPACE_ROOT / "pdm.lock").read_text(encoding="utf-8"))
        locked = {package["version"] for package in lock["package"] if package["name"] == "evtx"}
        workflow = (WORKSPACE_ROOT / ".github" / "workflows" / "build_pyinstaller.yml").read_text(encoding="utf-8")
        built = re.findall(r"#\s*omerbenamram/pyevtx-rs tag (\S+)\n\s*PYEVTX_RS_COMMIT:", workflow)
        assert len(locked) == 1 and built == list(locked)


class TestSvgThemeVariants:
    """The README's fixed-palette copies of an explainer stay generated from it."""

    PICS = WORKSPACE_ROOT / "docs" / "pics"

    def test_every_copy_matches_its_source(self):
        tool = load_tool("svg-theme-variants")
        lights = sorted(self.PICS.glob("*-light.svg"))
        assert lights, "no fixed-palette copies in docs/pics"
        for light_path in lights:
            source = light_path.with_name(light_path.name.removesuffix("-light.svg") + ".svg")
            light, dark = tool.variants(source.read_text(encoding="utf-8"))
            for path, expected in zip(tool.copies(source), (light, dark), strict=True):
                assert path.read_text(encoding="utf-8") == expected, (
                    f"{path.name} is stale: run tools/svg-theme-variants.py docs/pics/{source.name}"
                )

    def test_each_copy_keeps_one_palette(self):
        tool = load_tool("svg-theme-variants")
        text = (self.PICS / "how-it-works.svg").read_text(encoding="utf-8")

        light, dark = tool.variants(text)

        for copy in (light, dark):
            assert "prefers-color-scheme" not in copy
            assert "prefers-reduced-motion" in copy
        assert "--paper: #eef1ef" in light
        assert "--paper: #0e191c" in dark

    def test_an_svg_without_a_dark_palette_is_refused(self):
        tool = load_tool("svg-theme-variants")

        with pytest.raises(ValueError, match="no `@media"):
            tool.variants("<svg><style>:root { --paper: #fff; }</style></svg>")
