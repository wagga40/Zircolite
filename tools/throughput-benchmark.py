#!/usr/bin/env python3
"""Compare complete CLI runs, process-tree RSS, and normalized detections.

Use --events/--ruleset for a real corpus, or --scenario for generated JSON/CSV
workloads. Generation and result comparison are outside the timed region.
"""

from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import suppress
from copy import deepcopy
from itertools import dropwhile
from pathlib import Path

import duckdb
import orjson
import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.process_tree import descendants  # noqa: E402
from zircolite import jsonstream  # noqa: E402
from zircolite.streaming import select_flatten_kernel  # noqa: E402

VARIANTS = {
    "baseline": [],
    "reference": ["--flatten-backend", "python", "--rule-prefilter", "off"],
    "python-auto": ["--flatten-backend", "python", "--rule-prefilter", "auto"],
    "python-literal": ["--flatten-backend", "python", "--rule-prefilter", "literal"],
    "cython-off": ["--flatten-backend", "cython", "--rule-prefilter", "off"],
    "cython-auto": ["--flatten-backend", "cython", "--rule-prefilter", "auto"],
    "cython-literal": ["--flatten-backend", "cython", "--rule-prefilter", "literal"],
    "current": [],
    "disk": ["--working-db", "disk"],
}
EXPORTS = ("json", "csv", "ndjson", "timesketch", "navigator", "summary",
           "timeline-jsonl", "timeline-csv", "package")
EXPORT_TEMPLATES = {
    "ndjson": "exportNDJSON.tmpl", "timesketch": "exportForTimesketch.tmpl",
    "navigator": "exportForAttackNavigator.tmpl", "summary": "exportSummaryCSV.tmpl",
}


def make_corpus(directory, scenario, events, files):
    directory.mkdir()
    files = 1 if scenario == "large" else min(events, files)
    array_mode = scenario in ("array", "array-gzip")
    sample = None
    if scenario == "evtx-derived":
        from evtx import PyEvtxParser

        record = next(iter(PyEvtxParser(str(ROOT / "tests/fixtures/sample_bitsadmin.evtx")).records_json()))
        sample = orjson.loads(record["data"])
    for index in range(files):
        count = events // files + (index < events % files)
        suffix = ".json" if array_mode else ".csv" if scenario == "csv" else ".jsonl"
        if scenario in ("gzip", "array-gzip"):
            suffix += ".gz"
        path = directory / f"events{index}{suffix}"
        opener = gzip.open if scenario in ("gzip", "array-gzip") else open
        with opener(path, "wt", encoding="utf-8", newline="") as output:
            writer = None
            if array_mode:
                output.write("[")
            for n in range(count):
                row = {
                    "EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "CommandLine": "cmd.exe /c whoami" if n % 100 == 0 else "cmd.exe /c echo hello",
                    "Image": "C:\\Windows\\System32\\cmd.exe", "RecordNum": n,
                    "Computer": "HOST", "User": "DOMAIN\\User",
                }
                if scenario == "mixed":
                    row[f"Extra{index % 8}"] = str(n)
                if scenario == "sparse" and n % 100:
                    row["CommandLine"] = None
                if scenario == "linux":
                    row.update(Channel="Linux-Sysmon/Operational",
                               Image="/usr/bin/uname" if n % 100 == 0 else "/usr/bin/printf",
                               CommandLine="uname -a" if n % 100 == 0 else "printf hello")
                if sample is not None:
                    row = deepcopy(sample)
                    row["Event"]["System"]["EventRecordID"] = n + 1
                    data = row["Event"]["EventData"]
                    data["ProcessId"] = n + 1000
                    if n % 100:
                        data.update(Image="C:\\Windows\\System32\\cmd.exe",
                                    CommandLine="cmd.exe /c echo hello",
                                    OriginalFileName="Cmd.Exe", Description="Windows Command Processor",
                                    CurrentDirectory="C:\\Windows\\System32\\")
                if scenario == "csv":
                    if writer is None:
                        writer = csv.DictWriter(output, fieldnames=list(row))
                        writer.writeheader()
                    writer.writerow(row)
                else:
                    if array_mode and n:
                        output.write(",")
                    output.write(orjson.dumps(row).decode() + "\n")
            if array_mode:
                output.write("]")
    rules = directory.parent / "rules.json"
    query = "SELECT * FROM logs WHERE EventID=1"
    if scenario != "noisy":
        needle = {"evtx-derived": "bitsadmin", "linux": "uname"}.get(scenario, "whoami")
        query += f" AND CommandLine LIKE '%{needle}%' ESCAPE '\\'"
    rules.write_bytes(orjson.dumps([{"id": "benchmark", "title": "Benchmark rule", "level": "high", "rule": [query]}]))
    return rules


def fingerprint(path, *, strict=False):
    """Hash a multiset of events, or whole rule results when layouts are identical."""
    count, digest_sum = 0, 0
    # Verification runs in the harness after the measured CLI exits. A noisy
    # rule can hold far more than the ingestion parser's per-event size cap.
    for result in orjson.loads(path.read_bytes()):
        if strict:
            # Parallel files finish in arbitrary order. Within a result the order,
            # row IDs, rule metadata and duplicate rows must all survive.
            digest = hashlib.sha256(orjson.dumps(result, option=orjson.OPT_SORT_KEYS)).digest()
            digest_sum = (digest_sum + int.from_bytes(digest, "big")) % (1 << 256)
            count += len(result.get("matches", []))
            continue
        for match in result.get("matches", []):
            canonical = [result.get("id"), result.get("title"),
                         {k: v for k, v in match.items() if k != "row_id"}]
            digest = hashlib.sha256(orjson.dumps(canonical, option=orjson.OPT_SORT_KEYS)).digest()
            digest_sum = (digest_sum + int.from_bytes(digest, "big")) % (1 << 256)
            count += 1
    return count, f"{digest_sum:064x}"


def runtime_versions(python, cwd):
    """Use the requested interpreter, even when an older checkout lacks a dependency."""
    describe = """import importlib.metadata as metadata, json, sqlite3, sys
libraries = {}
for name in sys.argv[1:]:
    try:
        libraries[name] = metadata.version(name)
    except metadata.PackageNotFoundError:
        libraries[name] = None
print(json.dumps({"python": sys.version, "sqlite": sqlite3.sqlite_version, "libraries": libraries}))
"""
    names = ("PyYAML", "pyahocorasick", "pyroaring", "evtx", "orjson", "duckdb", "pysigma", "pysigma-backend-sqlite")
    return json.loads(subprocess.check_output([python, "-c", describe, *names], cwd=cwd))  # noqa: S603 -- measured interpreter


def source_fingerprint(root):
    digest = hashlib.sha256()
    for path in sorted((root / "zircolite").glob("*.py")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def package_fingerprint(path, *, verified_tables=None):
    """Compare decoded schemas, rows (including links), and stable metadata."""
    with (zipfile.ZipFile(path) as archive, tempfile.TemporaryDirectory() as directory,
          duckdb.connect(config={"threads": 1, "memory_limit": "2GB",
                                 "autoinstall_known_extensions": False,
                                 "autoload_known_extensions": False}) as connection):
        if archive.testzip() is not None:
            raise RuntimeError("Package ZIP checksum failure")
        raw = archive.read("data/manifest.js")
        manifest = orjson.loads(raw[len(b"__zircolite.manifest("):-3])
        tables = {}
        for item in manifest["files"]:
            decoded = Path(directory) / "payload"
            payload_hash = hashlib.sha256()
            size = 0
            with decoded.open("wb") as handle:
                for index, name in enumerate(item["chunks"]):
                    content = archive.read(name)
                    args = orjson.loads(b"[" + content[len(b"__zircolite.chunk("):-3] + b"]")
                    if args[:2] != [item["name"], index]:
                        raise RuntimeError(f"Package chunk identity failure: {name}")
                    block = base64.b64decode(args[2], validate=True)
                    payload_hash.update(block)
                    size += len(block)
                    handle.write(block)
            if payload_hash.hexdigest() != item["sha256"] or size != item["bytes"]:
                raise RuntimeError(f"Package payload checksum failure: {item['name']}")
            if item["kind"] not in ("data", "index"):
                continue
            # Identical bytes have identical decoded rows. Every pass still checks
            # the ZIP, chunk identities, size and digest against the fresh manifest.
            key = (item["name"], item["sha256"])
            if verified_tables is not None and key in verified_tables:
                tables[item["name"]] = verified_tables[key]
                continue
            reader = ("SELECT * FROM read_parquet(?, file_row_number=true)" if item["name"] == "explore.parquet"
                      else "SELECT * FROM read_parquet(?)")
            cursor = connection.execute(reader, [str(decoded)])
            schema = [(column[0], str(column[1])) for column in cursor.description]
            count, digest_sum = 0, 0
            while rows := cursor.fetchmany(512):
                for row in rows:
                    digest = hashlib.sha256(orjson.dumps(row)).digest()
                    digest_sum = (digest_sum + int.from_bytes(digest, "big")) % (1 << 256)
                    count += 1
            tables[item["name"]] = {"schema": schema, "rows": count, "digest": f"{digest_sum:064x}"}
            if verified_tables is not None:
                verified_tables[key] = tables[item["name"]]
        manifest.pop("created", None)
        # Parquet encoding and chunk boundaries can change without changing data.
        manifest["files"] = [{"name": item["name"], "kind": item["kind"]}
                             if item["kind"] in ("data", "index") else item for item in manifest["files"]]
        canonical = {"manifest": manifest, "tables": tables}
        return manifest["totals"]["events"], hashlib.sha256(
            orjson.dumps(canonical, option=orjson.OPT_SORT_KEYS)).hexdigest()


def export_fingerprint(kind, path, *, detections_only=False):
    """Validate exports outside timing; ignore row order and detection row IDs.

    Package UIDs and links are retained; physical Parquet encoding and creation
    timestamps are excluded from comparison.
    """
    if kind == "json":
        return fingerprint(path)
    if kind == "package":
        return package_fingerprint(path)
    elif kind in ("csv", "summary", "timeline-csv"):
        with path.open(encoding="utf-8", newline="") as handle:
            # A worker may expose additional empty columns in a CSV union.
            rows = [{k: v for k, v in row.items() if v != ""}
                    for row in csv.DictReader(dropwhile(lambda line: not line.strip(), handle),
                                              delimiter=";" if kind == "csv" else ",")]
    elif kind == "navigator":
        layer = orjson.loads(path.read_bytes())
        layer["techniques"] = sorted(layer["techniques"],
                                     key=lambda item: orjson.dumps(item, option=orjson.OPT_SORT_KEYS))
        rows = [layer]
    else:
        rows = [orjson.loads(line) for line in path.read_bytes().splitlines() if line.strip()]
    count, digest_sum = 0, 0
    ignored = {"row_id", "rule_count"} if kind == "csv" and detections_only else {"row_id"}
    for row in rows:
        canonical = {k: v for k, v in row.items() if k not in ignored}
        digest = hashlib.sha256(orjson.dumps(canonical, option=orjson.OPT_SORT_KEYS)).digest()
        digest_sum = (digest_sum + int.from_bytes(digest, "big")) % (1 << 256)
        count += 1
    return count, f"{digest_sum:064x}"


def visible_bytes(roots):
    """Total size of the files under roots, as far as a walk can see them.

    Zircolite deletes its working directories while the sampler walks them.
    os.walk skips a directory that vanishes between being listed and being
    read; Path.rglob raised FileNotFoundError there before Python 3.12.
    """
    total = 0
    for root in roots:
        for directory, _, files in os.walk(root):
            for name in files:
                with suppress(OSError):
                    total += os.stat(os.path.join(directory, name)).st_size
    return total


def run_sampled(command, log, *, cwd=ROOT, temp_dir=None, package_dir=None, env=None):
    """Run a command to completion, sampling the RSS of its whole process tree.

    Returns (exit code, wall seconds, peak RSS bytes, RSS scope, peak bytes
    visible under temp_dir). The scope is "parent-only" when child processes
    could not be inspected, so worker memory is missing from the peak.
    """
    peak = 0
    disk_peak = 0
    tree_access = True
    start = time.perf_counter()
    with log.open("wb") as transcript, subprocess.Popen(  # noqa: S603
        command, cwd=cwd, env=env, stdout=transcript, stderr=subprocess.STDOUT
    ) as child:
        process = psutil.Process(child.pid)
        while child.poll() is None:
            try:
                rss = process.memory_info().rss
                try:
                    for descendant in descendants(process):
                        try:
                            rss += descendant.memory_info().rss
                        except psutil.NoSuchProcess:
                            pass
                        except (psutil.Error, OSError):
                            tree_access = False
                except (psutil.Error, OSError):
                    tree_access = False
                peak = max(peak, rss)
            except (psutil.Error, OSError):
                pass
            if temp_dir is not None:
                roots = [temp_dir]
                if package_dir is not None:
                    roots.extend(package_dir.glob("tmp-zircolite-package-*"))
                disk_peak = max(disk_peak, visible_bytes(roots))
            time.sleep(0.02)
        code = child.wait()
    elapsed = time.perf_counter() - start
    return code, elapsed, peak, "process-tree" if tree_access else "parent-only", disk_peak


def measure(command, output, log, *, cwd=ROOT, temp_dir=None, performance_path=None,
            export="json", artifact=None, env=None, verified_tables=None, strict=False):
    before = os.times()
    code, elapsed, peak, rss_scope, disk_peak = run_sampled(
        command, log, cwd=cwd, temp_dir=temp_dir, package_dir=artifact if export == "package" else None, env=env)
    after = os.times()
    cpu = (after.children_user - before.children_user + after.children_system - before.children_system
           if os.name == "posix" else None)
    if code:
        raise RuntimeError(f"CLI exited {code}: {log.read_text(errors='replace')[-4000:]}")
    if export == "csv":
        count, digest = export_fingerprint("csv", output, detections_only=True)
    else:
        count, digest = fingerprint(output, strict=strict)
    if export == "package":
        packages = list(artifact.glob("zircolite-package-*.zip"))
        if len(packages) != 1:
            raise RuntimeError(f"Expected one package, found {len(packages)}")
        artifact = packages[0]
        export_count, export_digest = package_fingerprint(artifact, verified_tables=verified_tables)
    elif export == "json":
        export_count, export_digest = count, digest
    else:
        export_count, export_digest = export_fingerprint(export, artifact or output)
    artifact = artifact or output
    # Quiet mode suppresses worker presentation, but failure summaries still
    # identify broken rules and incomplete ingestion.
    transcript = log.read_text(errors="replace")
    if any(message in transcript for message in ("could not be evaluated", "failed to process", "Partial ingest")):
        raise RuntimeError(f"Incomplete benchmark run: {transcript[-4000:]}")
    metrics = json.loads(performance_path.read_text()) if performance_path else None
    if metrics and metrics["status"] != "complete":
        raise RuntimeError(f"Incomplete benchmark run: {metrics['status']}")
    return {"seconds": elapsed, "cpu_seconds": cpu, "peak_rss_mib": peak / 1024**2,
            "visible_temp_peak_mib": disk_peak / 1024**2,
            "matches": count, "fingerprint": digest,
            "export_records": export_count, "export_fingerprint": export_digest,
            "output_bytes": artifact.stat().st_size,
            "detection_bytes": output.stat().st_size,
            "rss_scope": rss_scope, "performance": metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path)
    parser.add_argument("--ruleset", type=Path)
    parser.add_argument("--config", type=Path, default=ROOT / "config/config.yaml")
    parser.add_argument("--scenario", choices=("many-small", "large", "mixed", "sparse", "gzip", "array", "array-gzip", "csv", "noisy", "transforms", "evtx-derived", "linux"), default="mixed")
    parser.add_argument("--event-count", type=int, default=100000)
    parser.add_argument("--files", type=int, default=4)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--passes", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=0, help="Untimed passes per combination before measurement")
    parser.add_argument("--strict-parity", action="store_true",
                        help="Compare complete JSON results, row IDs, match order and ingestion counts per mode")
    parser.add_argument("--exports", nargs="+", choices=EXPORTS, default=["json"])
    parser.add_argument("--cache", choices=("warm", "cold", "off"), default="warm",
                        help="Isolated rule/viewer caches: reuse, clear each run, or disable")
    parser.add_argument("--modes", nargs="+", choices=("auto", "sequential", "thread", "process"), default=["sequential", "thread", "process"])
    parser.add_argument("--variants", nargs="+", choices=tuple(VARIANTS), default=["reference", "current"])
    parser.add_argument("--baseline-root", type=Path, help="Preserved checkout for the baseline variant")
    parser.add_argument("--baseline-python", type=Path, help="Python executable with the baseline dependencies")
    parser.add_argument("--rule-count", type=int, default=1, help="Distinct generated literal queries; use 32+ to exercise automatic filtering")
    parser.add_argument("--sqlite-cache-mib", type=int, default=64, help="Cache budget for disk variant")
    parser.add_argument("--report", type=Path, help="JSON report (default: a new file in the system temporary directory)")
    args = parser.parse_args()
    if any(n < 1 for n in (args.event_count, args.files, args.workers, args.passes, args.rule_count)):
        parser.error("counts must be positive")
    if args.events and not args.ruleset:
        parser.error("--events requires --ruleset")
    if args.sqlite_cache_mib < 1:
        parser.error("--sqlite-cache-mib must be positive")
    if args.warmup < 0:
        parser.error("--warmup must be non-negative")
    if "baseline" in args.variants and (args.baseline_root is None or not (args.baseline_root / "zircolite.py").is_file()):
        parser.error("baseline requires --baseline-root with zircolite.py")
    with tempfile.TemporaryDirectory(prefix="zircolite-benchmark-") as directory:
        temp = Path(directory)
        if args.events:
            events, rules = args.events.resolve(), args.ruleset.resolve()
        else:
            events = temp / "inputs"
            files = max(32, args.files) if args.scenario == "many-small" else args.files
            rules = make_corpus(events, args.scenario, args.event_count, files)
            if args.rule_count > 1:
                generated = orjson.loads(rules.read_bytes())
                generated.extend({"id": f"negative-{i}", "title": f"Absent literal {i}", "level": "high",
                                  "rule": [f"SELECT * FROM logs WHERE CommandLine LIKE '%absent-needle-{i}%'"]}  # noqa: S608 -- generated integer identifiers
                                 for i in range(args.rule_count - 1))
                rules.write_bytes(orjson.dumps(generated))
            if args.ruleset:
                rules = args.ruleset.resolve()
        combinations = [(variant, mode, export) for variant in args.variants
                        for mode in args.modes for export in args.exports]
        def result_key(variant, mode, export):
            key = mode if args.variants == ["current"] else f"{variant}/{mode}"
            return key if args.exports == ["json"] else f"{key}/{export}"
        results: dict[str, list] = {result_key(*combo): [] for combo in combinations}
        expected: dict[str, tuple[int, str]] = {}
        expected_exports: dict[tuple[str, str], tuple[int, str]] = {}
        expected_counts = {}
        verified_tables: dict = {}
        # Interleave modes to reduce bias from run order and warmed filesystem caches.
        for repeat in range(-args.warmup, args.passes):
            offset = repeat % len(combinations)
            for variant, mode, export in combinations[offset:] + combinations[:offset]:
                destination = temp / "outputs"
                shutil.rmtree(destination, ignore_errors=True)
                destination.mkdir()
                output = destination / ("detections.csv" if export == "csv" else "detections.json")
                log = temp / "console.txt"
                cli_root = args.baseline_root.resolve() if variant == "baseline" else ROOT
                python = str(args.baseline_python.absolute()) if variant == "baseline" and args.baseline_python else sys.executable
                prefix = [python, str(cli_root / "zircolite.py")]
                command = [*prefix, "-e", str(events),
                           "-r", str(rules), "-c", str(args.config.resolve()), "-o", str(output),
                           "--logfile", str(temp / "run.log"), "--quiet"]
                artifact = output
                if export == "csv":
                    command.append("--csv")
                elif export in EXPORT_TEMPLATES:
                    artifact = destination / "export.txt"
                    command.extend(["-t", str(cli_root / "templates" / EXPORT_TEMPLATES[export]),
                                    "-T", str(artifact)])
                elif export.startswith("timeline-"):
                    artifact = destination / ("timeline." + export.removeprefix("timeline-"))
                    command.extend(["--timeline", str(artifact)])
                elif export == "package":
                    artifact = destination
                    command.extend(["--package", "--package-dir", str(destination)])
                cache = temp / "cache" / variant
                if args.cache == "cold":
                    shutil.rmtree(cache, ignore_errors=True)
                env = os.environ.copy()
                env.pop("ZIRCOLITE_ANALYSIS_CACHE", None)
                env.pop("ZIRCOLITE_NO_CACHE", None)
                env["ZIRCOLITE_CACHE_DIR"] = str(cache)
                if args.cache == "off":
                    env["ZIRCOLITE_NO_CACHE"] = "1"
                if mode != "auto":
                    command.append("--no-auto-mode")
                baseline_cli = cli_root / "zircolite" / "cli.py"
                supports_metrics = variant != "baseline" or (
                    baseline_cli.is_file() and "--performance-json" in baseline_cli.read_text()
                )
                metrics_path = temp / "performance.json" if supports_metrics else None
                if metrics_path:
                    command.extend(["--performance-json", str(metrics_path)])
                command.extend(VARIANTS[variant])
                working = temp / "working"
                working.mkdir(exist_ok=True)
                env.update(TMPDIR=str(working), TEMP=str(working), TMP=str(working))
                command.extend(["--working-db-dir", str(working)])
                if variant == "disk":
                    command.extend(["--sqlite-cache-mib", str(args.sqlite_cache_mib)])
                if mode == "sequential":
                    command.append("--no-parallel")
                elif mode != "auto":
                    command.extend(["--executor", mode, "--parallel-workers", str(args.workers)])
                if args.scenario == "transforms" and not args.events:
                    command.append("--all-transforms")
                run = measure(command, output, log, cwd=cli_root, temp_dir=working, performance_path=metrics_path,
                              export=export, artifact=artifact, env=env, verified_tables=verified_tables,
                              strict=args.strict_parity)
                if args.scenario in ("evtx-derived", "linux") and not args.events and not run["matches"]:
                    raise RuntimeError("Known-positive generated corpus produced no detections")
                identity = run["matches"], run["fingerprint"]
                family = "csv" if export == "csv" else "json"
                if args.strict_parity:
                    family = f"{mode}/{export}"
                    metrics = run["performance"]
                    if not metrics:
                        raise RuntimeError("--strict-parity requires --performance-json support in both checkouts")
                    counts = tuple(metrics[k] for k in ("events", "filtered_events", "time_filtered_events"))
                    if counts != expected_counts.setdefault(family, counts):
                        raise RuntimeError(f"Ingestion mismatch in {variant}/{mode}/{export}")
                if identity != expected.setdefault(family, identity):
                    raise RuntimeError(f"Detection mismatch in {variant}/{mode}/{export}")
                export_identity = run["export_records"], run["export_fingerprint"]
                if export_identity != expected_exports.setdefault((mode, export), export_identity):
                    raise RuntimeError(f"Export mismatch in {variant}/{mode}/{export}")
                key = result_key(variant, mode, export)
                if repeat >= 0:
                    results[key].append(run)
                label = "warmup " if repeat < 0 else ""
                print(f"{label}{key:24} {run['seconds']:.3f}s  {run['peak_rss_mib']:.1f} MiB  {run['matches']} matches", flush=True)
                if any(working.iterdir()):
                    raise RuntimeError(f"Working database leaked after {key}")
        report = {"python": sys.version, "platform": platform.platform(), "cpus": os.cpu_count(),
                  "strict_parity": args.strict_parity,
                  "flattening": select_flatten_kernel("auto").__name__,
                  "sqlite": sqlite3.sqlite_version, "scenario": "external" if args.events else args.scenario,
                  "workers": args.workers, "results": results,
                  "event_count_requested": args.event_count, "files_requested": args.files,
                  "modes": args.modes, "exports": args.exports, "warmup": args.warmup, "cache": args.cache,
                  "source_sha256": source_fingerprint(ROOT),
                  "baseline_sha256": source_fingerprint(args.baseline_root) if args.baseline_root else None,
                  "baseline_python": str(args.baseline_python.absolute()) if args.baseline_python else sys.executable,
                  "rule_count_requested": args.rule_count,
                  "config_sha256": hashlib.sha256(args.config.read_bytes()).hexdigest(),
                  "variants": args.variants, "sqlite_cache_mib": args.sqlite_cache_mib,
                  "ruleset_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
                  "temp_scope": "visible working databases, temporary directory and package staging; excludes unlinked files",
                  "json_array_backend": getattr(jsonstream.ijson, "backend", "stdlib"),
                  "median_seconds": {mode: statistics.median(r["seconds"] for r in runs) for mode, runs in results.items()}}
        try:
            report["ijson"] = importlib.metadata.version("ijson")
        except importlib.metadata.PackageNotFoundError:
            report["ijson"] = None
        report["runtimes"] = {"current": runtime_versions(sys.executable, ROOT)}
        report["libraries"] = report["runtimes"]["current"]["libraries"]
        if "baseline" in args.variants:
            report["runtimes"]["baseline"] = runtime_versions(report["baseline_python"], args.baseline_root)
        report_path = args.report
        if report_path is None:
            with tempfile.NamedTemporaryFile(prefix="zircolite-benchmark-", suffix=".json", delete=False) as saved:
                report_path = Path(saved.name)
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Report: {report_path}")
        print(json.dumps(report["median_seconds"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
