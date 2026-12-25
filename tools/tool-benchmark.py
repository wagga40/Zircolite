#!/usr/bin/env python3
"""Time Zircolite, Hayabusa, Chainsaw and RSigma on the same logs.

Each tool uses its own rules. The order rotates each pass unless --only
selects one tool. Warm-up passes fill the page cache and are excluded from
the results. Rule preparation and detection counting are outside the timer.
--baseline-root, --hayabusa-previous, --chainsaw-previous and --rsigma-release
add a second version of a tool to the same session.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import msgspec
import psutil
import yaml

try:
    import resource
except ImportError:  # Windows: no rusage, so no CPU time
    resource = None

ROOT = Path(__file__).resolve().parent.parent
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# What each tool prints about the rules it loaded, read from its console
# output (and Zircolite's log file). Counts may carry thousands separators.
RULE_COUNT_PATTERNS = {
    "zircolite": {"loaded": r"\b(\d[\d,]*) rules? loaded\b"},
    "hayabusa": {"loaded": r"Total detection rules: ([\d,]+)",
                 "after channel filter": r"Detection rules enabled after channel filter: ([\d,]+)"},
    "chainsaw": {"loaded": r"Loaded ([\d,]+) detection rules"},
    "rsigma": {"loaded": r"Loaded ([\d,]+) rules\b"},
}

# Everything that can be timed, in the order of a pass, and the argument that turns it on.
# A second version is named after its tool, with a suffix. Zircolite always runs, unless
# --only names something else.
OPTIONS = {"zircolite": None, "zircolite-baseline": "baseline_root",
           "hayabusa": "hayabusa", "hayabusa-previous": "hayabusa_previous",
           "chainsaw": "chainsaw", "chainsaw-previous": "chainsaw_previous",
           "rsigma": "rsigma", "rsigma-release": "rsigma_release"}

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
AUDIT_CATEGORY = "process_creation_4688"

# Releases up to 0.31.0 yield each EVTX record in the nested shape of its XML
# (Event.System.*, Event.EventData.*), which Sigma rules do not name. This lifts
# the fields as `--evtx-shape flat` does on main. It runs on every event, so it
# changes only what the rules read: rewriting every field doubles RSigma's time.
RSIGMA_EVTX_FILTER = """
def scalar: if type == "object" then (if has("#text") then .["#text"] else . end) else . end;
def userdata:
    reduce to_entries[] as $item ({};
        . + (if ($item.value | type) == "object" then
            if ($item.value | has("#text")) then {($item.key): ($item.value | scalar)}
            else ($item.value | userdata) end
        else {($item.key): $item.value} end));
(.Event.System // {}) as $s
| . + ($s | del(.Provider, .TimeCreated, .Correlation, .Execution, .Security))
    + (.Event.UserData // {} | userdata)
    + (.Event.EventData // {} | if type != "object" then {} else . end)
| . + {EventID: ($s.EventID | scalar), Channel: $s.Channel, Computer: $s.Computer,
       Provider_Name: $s.Provider["#attributes"].Name}
"""


def tool_of(name):
    """The tool that a name of OPTIONS is a version of."""
    return name.partition("-")[0]


def load_run_sampled():
    """throughput-benchmark.py owns the process-tree RSS sampler; share it."""
    path = Path(__file__).with_name("throughput-benchmark.py")
    spec = importlib.util.spec_from_file_location("throughput_benchmark", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return module.run_sampled


def zircolite_prefix(args, name="zircolite"):
    if name == "zircolite-baseline":
        # Not resolved: a venv's interpreter is a link whose target does not know the venv.
        python = args.baseline_python.absolute() if args.baseline_python else sys.executable
        return [str(python), str(args.baseline_root / "zircolite.py")], args.baseline_root
    if args.zircolite:
        return [str(args.zircolite)], args.zircolite.parent
    return [sys.executable, str(ROOT / "zircolite.py")], ROOT


def zircolite_command(args, out, name="zircolite"):
    output = out / f"{name}.json"
    prefix, cwd = zircolite_prefix(args, name)
    command = [*prefix, "-e", str(args.events), "-r", str(args.zircolite_ruleset),
               "-o", str(output), "-l", str(out / f"{name}.log")]
    return command, cwd, output


def hayabusa_command(args, out, name="hayabusa"):
    binary, output = getattr(args, OPTIONS[name]), out / f"{name}.jsonl"
    source = "-d" if args.events.is_dir() else "-f"
    # -w skips the interactive rule wizard and keeps every default it would
    # offer; -q, -Q and -K only drop the banner, error log files and colour.
    command = [str(binary), "dfir-timeline", source, str(args.events),
               "-w", "-q", "-Q", "-K", "-C", "-t", "jsonl", "-o", str(output)]
    return command, binary.parent, output


def chainsaw_command(args, out, name="chainsaw"):
    binary, output = getattr(args, OPTIONS[name]), out / f"{name}.jsonl"
    mapping = args.chainsaw_mapping
    if name == "chainsaw-previous" and args.chainsaw_previous_mapping:
        mapping = args.chainsaw_previous_mapping
    command = [str(binary), "--no-banner", "hunt", str(args.events)]
    for directory in args.chainsaw_sigma:
        command.extend(["-s", str(directory)])
    if args.chainsaw_rules:
        command.extend(["-r", str(args.chainsaw_rules)])
    command.extend(["--mapping", str(mapping), "--jsonl", "-o", str(output)])
    return command, binary.parent, output


def rsigma_command(args, out):
    """Reuse one engine across the EVTX files, excluding unrelated files such as .DS_Store."""
    setup = out / "rsigma"
    output = out / "rsigma.ndjson"
    command = [str(args.rsigma), "engine", "eval", "--config", str(setup / "config.yml"),
               "--rules", str(setup / "rules"), "--pipeline", str(setup / "pipeline.yml"),
               "--evtx-shape", "flat", "--output-format", "ndjson", "--color", "never", "--output", str(output)]
    for event in args.rsigma_events:
        command.extend(["--event", f"@{event}"])
    return command, args.rsigma.parent, output


def rsigma_release_commands(args, out):
    """One run per EVTX file: `engine eval` read a single file up to 0.31.0."""
    setup = out / "rsigma"
    commands, outputs = [], []
    for index, event in enumerate(args.rsigma_events):
        output = out / f"rsigma-release-{index}.ndjson"
        commands.append([str(args.rsigma_release), "engine", "eval", "--config", str(setup / "config.yml"),
                         "--rules", str(setup / "rules"), "--pipeline", str(setup / "pipeline.yml"),
                         "--jq", RSIGMA_EVTX_FILTER, "--event", f"@{event}",
                         "--output-format", "ndjson", "--color", "never", "--output", str(output)])
        outputs.append(output)
    return commands, args.rsigma_release.parent, outputs


def rsigma_routes():
    """Use the same Windows log sources as the pySigma pipelines behind Zircolite's rules."""
    from sigma.pipelines.common import windows_logsource_mapping
    from sigma.pipelines.sysmon.sysmon import (
        sysmon_generic_logsource_additional_conditions,
        sysmon_generic_logsource_eventid_mapping,
    )
    from sigma.pipelines.windows.windows import windows_generic_category_channel_mapping

    categories = {
        category: {"Channel": SYSMON_CHANNEL, "EventID": event_ids,
                   **sysmon_generic_logsource_additional_conditions.get(category, {})}
        for category, event_ids in sysmon_generic_logsource_eventid_mapping.items()
    }
    for category, target in windows_generic_category_channel_mapping.items():
        categories[category] = {"Channel": windows_logsource_mapping[target["service"]], "EventID": target["EventID"]}
    return categories, windows_logsource_mapping


def rsigma_pipeline(categories, services):
    def step(identifier, kind, **logsource):
        return {"id": identifier, "type": kind,
                "rule_conditions": [{"type": "logsource", "product": "windows", **logsource}]}

    items = []
    routes = {**categories, AUDIT_CATEGORY: {"Channel": "Security", "EventID": 4688}}
    for name, fields in routes.items():
        # RSigma indexes a text ID by value, but a numeric ID by field presence.
        # Keep it separate from Channel so the index can use the more specific ID.
        conditions = fields.copy()
        ids = conditions.pop("EventID")
        ids = [str(value) for value in ids] if isinstance(ids, list) else str(ids)
        items.append({**step(f"event_{name}", "add_condition", category=name), "conditions": {"EventID": ids}})
        items.append({**step(f"category_{name}", "add_condition", category=name), "conditions": conditions})
    for name, channels in services.items():
        items.append({**step(f"service_{name}", "add_condition", service=name), "conditions": {"Channel": channels}})
    items.append({**step("audit_fields", "field_name_mapping", category=AUDIT_CATEGORY),
                  "mapping": {"Image": "NewProcessName", "ParentImage": "ParentProcessName",
                              "ProcessId": "NewProcessId", "ParentProcessId": "ProcessId"}})
    # Classic PowerShell stores unnamed values under Data.#text even in flat EVTX.
    classic = [{"category": name} for name in categories if name.startswith("ps_classic_")]
    for source in [*classic, {"service": "powershell-classic"}]:
        name = source.get("category", "powershell-classic")
        items.append({**step(f"data_{name}", "field_name_mapping", **source),
                      "mapping": {"Data": ["Data.#text", "Data"]}})
    return {"name": "tool_benchmark_windows", "priority": 10, "transformations": items}


def rsigma_rule_problem(document, categories, services):
    """Why a Sigma document is not given to RSigma, or None when it is.

    A rule whose log source the pipeline cannot route would run against every
    event, so it is left out, as Chainsaw leaves out what its mapping lacks.
    """
    if not isinstance(document, dict) or "detection" not in document:
        return "not a detection rule"
    logsource = document.get("logsource")
    if not isinstance(logsource, dict) or logsource.get("product") != "windows":
        return "not a Windows rule"
    if logsource.get("category") is not None and logsource["category"] not in categories:
        return "category not routed"
    if logsource.get("service") is not None and logsource["service"] not in services:
        return "service not routed"
    return None


def stage_rsigma_rules(directories, destination, categories, services):
    """Stage Windows rules and their Security variants outside the timed pass."""
    staged, variants, skipped = 0, 0, collections.Counter()
    for index, directory in enumerate(directories):
        for path in sorted(directory.rglob("*")):
            relative = path.relative_to(directory)
            if (not path.is_file() or path.suffix.lower() not in {".yml", ".yaml"}
                    or any(part.startswith(".") for part in relative.parts)):
                continue
            try:
                documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                skipped["unreadable"] += 1
                continue
            problem = ("several documents" if len(documents) != 1
                       else rsigma_rule_problem(documents[0], categories, services))
            if problem:
                skipped[problem] += 1
                continue
            target = destination / f"{index}-{directory.name}" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            staged += 1
            # Keep the two process sources separate. Combining Channel and EventID
            # lists would also admit Security 1 and Sysmon 4688. Both variants keep
            # the Sigma ID, so a match on both channels counts as one rule.
            rule = documents[0]
            if rule["logsource"].get("category") == "process_creation" and not rule["logsource"].get("service"):
                rule["logsource"]["category"] = AUDIT_CATEGORY
                audit = destination / "audit" / target.relative_to(destination)
                audit.parent.mkdir(parents=True, exist_ok=True)
                audit.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
                variants += 1
    return {"staged": staged, "audit_variants": variants, "skipped": dict(sorted(skipped.items()))}


def prepare_rsigma(args, out):
    setup = out / "rsigma"
    setup.mkdir()
    categories, services = rsigma_routes()
    given = stage_rsigma_rules(args.rsigma_sigma, setup / "rules", categories, services)
    if not given["staged"]:
        raise RuntimeError("no Sigma rule RSigma can route was found under --rsigma-sigma")
    # JSON is YAML. The explicit config keeps a user's own rsigma.yaml out of the run.
    (setup / "pipeline.yml").write_text(json.dumps(rsigma_pipeline(categories, services), indent=1) + "\n")
    (setup / "config.yml").write_text('{"version": 1}\n')
    return given


def count_zircolite(path):
    """(detections, distinct rules) from Zircolite's JSON array of rule results.

    A merged ruleset ships one Sigma rule once per log source, under one id, so
    rules are counted by id to stay comparable with the other tools.
    """
    results = msgspec.json.decode(path.read_bytes())
    detections = sum(len(result.get("matches", [])) for result in results)
    return detections, len({result.get("id") or result.get("title") for result in results})


def count_jsonl(paths, rule_key, fallback_key):
    """(detections, distinct rules) from one-hit-per-line JSON outputs."""
    detections, rules = 0, set()
    for path in paths:
        with path.open("rb") as handle:
            for line in handle:
                if line.strip():
                    record = msgspec.json.decode(line)
                    detections += 1
                    rules.add(record.get(rule_key) or record.get(fallback_key))
    return detections, len(rules)


COUNTERS = {
    "zircolite": lambda paths: count_zircolite(paths[0]),
    "hayabusa": lambda paths: count_jsonl(paths, "RuleID", "RuleTitle"),
    "chainsaw": lambda paths: count_jsonl(paths, "id", "name"),
    "rsigma": lambda paths: count_jsonl(paths, "rule_id", "rule_title"),
}

COMMANDS = {"zircolite": zircolite_command, "hayabusa": hayabusa_command, "chainsaw": chainsaw_command}


def tool_runs(name, args, out):
    """The commands one pass of a tool runs in turn, their directory and their outputs."""
    if name == "rsigma-release":
        return rsigma_release_commands(args, out)
    command, cwd, output = (rsigma_command(args, out) if name == "rsigma"
                            else COMMANDS[tool_of(name)](args, out, name))
    return [command], cwd, [output]


def rules_loaded(name, text):
    text = ANSI.sub("", text)
    counts = {}
    for label, pattern in RULE_COUNT_PATTERNS[tool_of(name)].items():
        match = re.search(pattern, text)
        if match:
            counts[label] = int(match.group(1).replace(",", ""))
    return counts


def tool_version(name, args):
    tool = tool_of(name)
    if tool == "zircolite":
        prefix, cwd = zircolite_prefix(args, name)
        # Without -l the probe leaves a zircolite.log in cwd: the checkout, or
        # the directory of the binary under test.
        command = [*prefix, "-v", "-l", os.devnull]
    else:
        binary = getattr(args, OPTIONS[name])
        command, cwd = [str(binary), "help" if tool == "hayabusa" else "--version"], binary.parent
    completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True,  # noqa: S603
                               errors="replace", timeout=120, check=False)
    match = re.search(rf"{tool}\s*(?:-\s*)?v?(\d+(?:\.\d+)+)", ANSI.sub("", completed.stdout + completed.stderr),
                      re.IGNORECASE)
    return match.group(1) if match else None


def git_head(path):
    """Commit and date of the checkout holding path, when it is one."""
    try:
        completed = subprocess.run(["git", "-C", str(path), "log", "-1", "--format=%H %cI"],  # noqa: S603, S607
                                   capture_output=True, text=True, check=False)
    except OSError:
        return None
    return completed.stdout.strip() or None


def busy_cpu_seconds():
    """CPU seconds the whole machine has spent busy since boot, over all cores."""
    times = psutil.cpu_times()
    return sum(getattr(times, field, 0.0) for field in ("user", "nice", "system", "irq", "softirq"))


def children_cpu_seconds():
    """User and system time of every child reaped so far, with the children they reaped."""
    if resource is None:
        return None
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def own_cpu_seconds():
    times = psutil.Process().cpu_times()
    return times.user + times.system


def wait_until_idle(max_cores, quiet_seconds=3, *, clock=time.monotonic, sleep=time.sleep, busy=busy_cpu_seconds):
    """Wait until the machine uses less than max_cores for quiet_seconds in a row.

    Nothing of the benchmark runs meanwhile, so whatever is busy is other work.
    Returns the seconds waited.
    """
    start = previous_time = clock()
    previous_busy = busy()
    quiet = 0
    while quiet < quiet_seconds:
        sleep(1.0)
        now, current = clock(), busy()
        cores = (current - previous_busy) / max(now - previous_time, 1e-6)
        previous_time, previous_busy = now, current
        quiet = quiet + 1 if cores < max_cores else 0
    return clock() - start


def events_summary(events, files=None):
    # Hidden files (.DS_Store and the like) are not logs any tool would read.
    if files is None:
        files = [events] if events.is_file() else sorted(
            p for p in events.rglob("*") if p.is_file() and not p.name.startswith("."))
    return {"path": str(events), "files": len(files), "bytes": sum(p.stat().st_size for p in files)}


def markdown_table(tools):
    lines = ["| Tool | Version | Rules loaded | Wall time (median, min-max) | CPU time | Peak RSS | Detections "
             "| Rules matched |",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    for name, data in tools.items():
        seconds = [run["seconds"] for run in data["runs"]]
        peak = statistics.median(run["peak_rss_mib"] for run in data["runs"])
        cpu = [run["cpu_seconds"] for run in data["runs"] if run["cpu_seconds"] is not None]
        loaded = " / ".join(f"{count:,}" for count in data["rules_loaded"].values()) or "?"
        lines.append(f"| {name} | {data['version'] or '?'} | {loaded} "
                     f"| {statistics.median(seconds):.1f} s ({min(seconds):.1f}-{max(seconds):.1f}) "
                     f"| {f'{statistics.median(cpu):.1f} s' if cpu else '?'} "
                     f"| {peak:,.0f} MiB | {data['detections']:,} | {data['rules_matched']:,} |")
    return "\n".join(lines)


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True, help="Log file or directory every tool reads")
    parser.add_argument("--only", choices=OPTIONS, help="Run and probe just this tool")
    parser.add_argument("--zircolite", type=Path,
                        help="Zircolite executable (default: this checkout under the current interpreter)")
    parser.add_argument("--zircolite-ruleset", type=Path, default=ROOT / "rules" / "rules_windows_merged.json")
    parser.add_argument("--baseline-root", type=Path,
                        help="Checkout of another Zircolite version, run with the same ruleset")
    parser.add_argument("--baseline-python", type=Path, help="Python executable with the baseline's dependencies")
    parser.add_argument("--hayabusa", type=Path, help="Hayabusa binary; its rules/ and config/ are read beside it")
    parser.add_argument("--hayabusa-previous", type=Path,
                        help="Hayabusa binary of another version, with its own rules/ and config/ beside it")
    parser.add_argument("--chainsaw", type=Path, help="Chainsaw binary")
    parser.add_argument("--chainsaw-previous", type=Path, help="Chainsaw binary of another version, given the same rules")
    parser.add_argument("--chainsaw-sigma", type=Path, action="append", default=[],
                        help="Sigma rules directory for Chainsaw (repeatable)")
    parser.add_argument("--chainsaw-mapping", type=Path, help="Chainsaw mapping file for Sigma rules")
    parser.add_argument("--chainsaw-previous-mapping", type=Path,
                        help="Mapping file of --chainsaw-previous (default: that of --chainsaw-mapping)")
    parser.add_argument("--chainsaw-rules", type=Path, help="Chainsaw's own rules directory")
    parser.add_argument("--rsigma", type=Path, help="RSigma binary, built with its evtx feature")
    parser.add_argument("--rsigma-release", type=Path,
                        help="RSigma binary up to 0.31.0, run once per EVTX file with a jq filter that flattens it")
    parser.add_argument("--rsigma-sigma", type=Path, action="append", default=[],
                        help="Sigma rules directory whose Windows rules RSigma is given (repeatable)")
    parser.add_argument("--idle-cores", type=float,
                        help="Before each run, wait until the machine uses fewer cores than this for 3 s")
    parser.add_argument("--runs", type=int, default=3, help="Timed passes")
    parser.add_argument("--warmup", type=int, default=1, help="Unrecorded passes run first")
    parser.add_argument("--report", type=Path,
                        help="JSON report (default: a new file in the system temporary directory)")
    args = parser.parse_args(argv)
    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be positive and --warmup not negative")
    if args.idle_cores is not None and args.idle_cores <= 0:
        parser.error("--idle-cores must be positive")
    enabled = [name for name, option in OPTIONS.items() if option is None or getattr(args, option)]
    if args.only and args.only not in enabled:
        parser.error(f"--only {args.only} needs --{OPTIONS[args.only].replace('_', '-')}")
    if args.baseline_root and not (args.baseline_root / "zircolite.py").is_file():
        parser.error("--baseline-root needs a checkout with zircolite.py")
    if args.baseline_python and not args.baseline_root:
        parser.error("--baseline-python needs --baseline-root")
    if args.chainsaw_previous_mapping and not args.chainsaw_previous:
        parser.error("--chainsaw-previous-mapping needs --chainsaw-previous")
    args.tools = [args.only] if args.only else enabled
    chainsaw, rsigma = ([name for name in args.tools if tool_of(name) == tool] for tool in ("chainsaw", "rsigma"))
    if chainsaw and (args.chainsaw_mapping is None or not (args.chainsaw_sigma or args.chainsaw_rules)):
        parser.error(f"--{chainsaw[0]} needs --chainsaw-mapping and --chainsaw-sigma or --chainsaw-rules")
    if rsigma and not args.rsigma_sigma:
        parser.error(f"--{rsigma[0]} needs --rsigma-sigma")
    args.events = args.events.resolve()
    if rsigma:
        paths = [args.events] if args.events.is_file() else args.events.rglob("*")
        args.rsigma_events = sorted(
            p for p in paths if p.is_file() and p.suffix.lower() == ".evtx"
            and not any(part.startswith(".") for part in p.relative_to(args.events).parts))
        if not args.rsigma_events:
            parser.error(f"no EVTX files found under {args.events}")
    for name in ("zircolite", "zircolite_ruleset", "baseline_root", "hayabusa", "hayabusa_previous", "chainsaw",
                 "chainsaw_previous", "chainsaw_mapping", "chainsaw_previous_mapping", "chainsaw_rules", "rsigma",
                 "rsigma_release"):
        if getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).resolve())
    args.chainsaw_sigma = [directory.resolve() for directory in args.chainsaw_sigma]
    args.rsigma_sigma = [directory.resolve() for directory in args.rsigma_sigma]
    return args


def timed_pass(run_sampled, commands, cwd, console):
    """Measure commands run in turn; return the exit code, resource usage and console output.

    Times add up over the commands. Peak memory does not, as only one of them runs at a time.
    """
    busy, children, own = busy_cpu_seconds(), children_cpu_seconds(), own_cpu_seconds()
    seconds, peak, scope, transcript = 0.0, 0, "process-tree", ""
    for command in commands:
        code, elapsed, rss, command_scope, _ = run_sampled(command, console, cwd=cwd)
        transcript += console.read_text(errors="replace")
        if code:
            return code, None, transcript
        seconds, peak = seconds + elapsed, max(peak, rss)
        if command_scope != "process-tree":
            scope = command_scope
    cpu = foreign = None
    if children is not None:
        cpu = children_cpu_seconds() - children
        # Whatever else kept the machine busy during the run, in cores. The
        # benchmark's own sampling is not counted as other work.
        other = busy_cpu_seconds() - busy - cpu - (own_cpu_seconds() - own)
        foreign = max(0.0, other / seconds) if seconds else 0.0
    return 0, {"seconds": seconds, "peak_rss_mib": peak / 1024**2, "rss_scope": scope,
               "cpu_seconds": cpu, "foreign_cores": foreign}, transcript


def main(argv=None):
    args = parse_arguments(argv)
    run_sampled = load_run_sampled()
    names = args.tools
    tools = {name: {"version": tool_version(name, args), "rules_loaded": {}, "runs": []} for name in names}
    expected = {}
    with tempfile.TemporaryDirectory(prefix="tool-benchmark-") as directory:
        out = Path(directory)
        rsigma = [name for name in names if tool_of(name) == "rsigma"]
        if rsigma:
            given = prepare_rsigma(args, out)
            for name in rsigma:
                tools[name]["rules_given"] = given
        for index in range(args.warmup + args.runs):
            offset = index % len(names)
            for name in names[offset:] + names[:offset]:
                commands, cwd, outputs = tool_runs(name, args, out)
                log = out / f"{name}.log"  # Only Zircolite writes one.
                for stale in (*outputs, log):
                    stale.unlink(missing_ok=True)
                waited = wait_until_idle(args.idle_cores) if args.idle_cores else 0.0
                code, run, transcript = timed_pass(run_sampled, commands, cwd, out / f"{name}.console")
                if code:
                    raise RuntimeError(f"{name} exited {code}: {transcript[-4000:]}")
                run["waited_seconds"] = waited
                detections, rules = COUNTERS[tool_of(name)](outputs)
                if name in rsigma:
                    summaries = re.findall(r"Processed (\d+) EVTX records, (\d+) matches", ANSI.sub("", transcript))
                    if len(summaries) != len(commands) or sum(int(found) for _, found in summaries) != detections:
                        raise RuntimeError(f"RSigma EVTX summary missing or inconsistent: {transcript[-2000:]}")
                    run["records"] = sum(int(records) for records, _ in summaries)
                counts = (detections, rules, run.get("records"))
                if expected.setdefault(name, counts) != counts:
                    raise RuntimeError(f"{name} changed its result between passes: {counts} != {expected[name]}")
                label = "warm-up" if index < args.warmup else f"pass {index - args.warmup + 1}"
                cpu = "" if run["cpu_seconds"] is None else (
                    f" {run['cpu_seconds']:8.1f}s CPU {run['foreign_cores']:4.2f} other cores")
                print(f"{label:8} {name:18} {run['seconds']:8.2f}s{cpu} {run['peak_rss_mib']:9.1f} MiB "
                      f"{detections:>10,} detections", flush=True)
                if index < args.warmup:
                    continue
                if log.exists():
                    transcript += log.read_text(errors="replace")
                tools[name]["rules_loaded"] = rules_loaded(name, transcript)
                tools[name]["runs"].append(run)
                tools[name]["commands"] = commands
                tools[name]["detections"], tools[name]["rules_matched"] = detections, rules
    for data in tools.values():
        data["median_seconds"] = statistics.median(run["seconds"] for run in data["runs"])
    sources = {}
    if "zircolite" in tools:
        sources["zircolite_ruleset_sha256"] = hashlib.sha256(args.zircolite_ruleset.read_bytes()).hexdigest()
        sources["zircolite_commit"] = git_head(ROOT)
    if "zircolite-baseline" in tools:
        sources["zircolite_baseline_commit"] = git_head(args.baseline_root)
    for name in names:
        if tool_of(name) == "hayabusa":
            sources[f"{OPTIONS[name]}_rules"] = git_head(getattr(args, OPTIONS[name]).parent / "rules")
    if "rsigma" in tools:
        sources["rsigma_commit"] = git_head(args.rsigma.parent)
    for name in ("chainsaw", "rsigma"):
        if any(tool_of(used) == name for used in names):
            for directory in getattr(args, f"{name}_sigma"):
                sources[f"{name}_sigma:{directory.name}"] = git_head(directory)
    report = {"platform": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count(),
              "memory_gib": round(psutil.virtual_memory().total / 1024**3, 1),
              "events": events_summary(args.events, args.rsigma_events if args.only in rsigma else None),
              "runs": args.runs, "warmup": args.warmup,
              "idle_cores": args.idle_cores, "sources": sources, "tools": tools}
    report_path = args.report
    if report_path is None:
        with tempfile.NamedTemporaryFile(prefix="tool-benchmark-", suffix=".json", delete=False) as saved:
            report_path = Path(saved.name)
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Report: {report_path}")
    print(markdown_table(tools))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
