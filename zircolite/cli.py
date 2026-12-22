"""
Command-line interface for Zircolite.

Argument parsing, file discovery, log type detection and run orchestration.
The processing modes themselves live in ``zircolite/processing.py``; this
module wires them to the flags. ``zircolite.py`` at the repository root is a
shim that calls :func:`main`, as is ``python -m zircolite``.
"""

# Standard libs
import argparse
import difflib
import logging
import os
import random
import re
import shutil
import string
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NoReturn

# External libs - Rich for styled terminal output
from rich.logging import RichHandler
from rich.panel import Panel
from rich.table import Table

# Rich argparse for colored --help output
try:
    from rich_argparse import RawDescriptionRichHelpFormatter as _RichHelpFormatter

    class _ZircoliteHelpFormatter(_RichHelpFormatter):
        @staticmethod
        def group_name_formatter(name: str) -> str:  # type: ignore[override]
            return name.title().replace("Yaml", "YAML")

    RawDescriptionRichHelpFormatter: Any = _ZircoliteHelpFormatter
    _HAS_RICH_ARGPARSE = True
except ImportError:
    RawDescriptionRichHelpFormatter = None  # type: ignore[assignment,misc]
    _HAS_RICH_ARGPARSE = False

# Import from package
from zircolite import (
    # YAML configuration
    ConfigLoader,
    DetectionResult,
    # Log type detection
    LogTypeDetector,
    MemoryTracker,
    # Config dataclasses
    RulesetConfig,
    StrictParseError,
    TemplateConfig,
    __version__,
    analyze_files_and_recommend_mode,
    avoid_files,
    build_attack_summary,
    check_if_exists,
    # Rich console
    console,
    create_default_config_file,
    format_by_name,
    format_from_args,
    has_explicit_format,
    init_logger,
    is_quiet,
    make_file_link,
    print_banner,
    print_error_panel,
    print_mode_recommendation,
    print_section,
    quit_on_error,
    run_config,
    select_files,
    # UI/UX helpers
    set_quiet_mode,
)

# Bundled asset resolution
from zircolite.assets import (
    bundled_path,
    resolve_default_path,
    resolve_shipped_ruleset,
    resolve_shipped_template,
    shipped_copy_shadowed_by,
)
from zircolite.config import RULE_LEVELS
from zircolite.config_loader import TIMELINE_SCOPES
from zircolite.console import (
    literal,
    make_detection_counter,
    send_console_to_stderr,
)
from zircolite.correlations import TIMESTAMP_FORMATS
from zircolite.evtx_slices import CHUNKS_PER_MIB, SLICE_CHUNKS
from zircolite.exports import ExportError, ExportSpool, write_spooled

# Input format registry
from zircolite.formats import ALIAS_EXTENSIONS, DEFAULT_EXTENSION, EXTENSION_FALLBACKS
from zircolite.fulltext import FIELD as FULLTEXT_FIELD
from zircolite.fulltext import needs_fulltext, reserved_name_users
from zircolite.package_spool import PackageError, PackageSpool, rule_index
from zircolite.parallel import slice_chunks_for
from zircolite.performance import STAGE_LABELS, aggregate_stages, write_performance_report

# Processing modes and context (from the dedicated processing module)
from zircolite.processing import (
    OutputPathConflict,
    ProcessingContext,
    check_output_paths,
    create_extractor,
    expand_db_path,
    plan_work_items,
    process_db_input,
    process_parallel_streaming,
    process_perfile_streaming,
    process_unified_streaming,
)
from zircolite.progress import Steps
from zircolite.rule_selection import STATUSES, tag_problem
from zircolite.run_config import DEFAULTS, EARLY_DESTS, flatten_groups
from zircolite.shutdown import (
    install_signal_handler,
    is_shutdown_requested,
    request_shutdown,
)
from zircolite.sqlscan import empty_value_columns
from zircolite.timeline import (
    DEFAULT_TIMELINE,
    TIMELINE_FORMATS,
    Presentation,
    TimelineConfigError,
    TimelineError,
    TimelineSpool,
    TimelineStats,
    TimezoneError,
    all_scope_columns,
    build_timeline,
    format_instant,
    load_presentation,
    rank_sources,
    resolve_timezone,
    timeline_format,
)
from zircolite.utils import (
    COMPRESSED_SUFFIXES,
    estimate_input_size,
    usable_cpus,
    visible_memory,
)

################################################################
# NOTE: ProcessingContext and all process_* functions live in
# zircolite/processing.py – imported above.
################################################################


################################################################
# ARGUMENT PARSING
################################################################
# Environment variable read for the archive password when neither
# --archive-password nor --ask-archive-password is given. Unlike argv, the
# environment of a process is readable only by its owner (and root).
ARCHIVE_PASSWORD_ENV = "ZIRCOLITE_ARCHIVE_PASSWORD"  # noqa: S105 -- a variable name, not a secret


def _slice_size(value: str) -> int | str:
    """``auto`` or a whole number of MiB, for --slice-size."""
    if value == "auto":
        return value
    try:
        size = int(value)
    except ValueError:
        size = 0
    if size < 1:
        raise argparse.ArgumentTypeError("must be auto or a whole number of MiB, 1 or more")
    return size


def _slice_chunks(args: argparse.Namespace, input_type: str, file_list: list[Path]) -> int:
    """How many chunks an EVTX slice spans in this run.

    Left on auto, the run sizes them for its input and its machine, unless
    --no-auto-mode asks for nothing to be chosen.
    """
    if args.slice_size != "auto":
        return args.slice_size * CHUNKS_PER_MIB
    if input_type != "evtx" or args.no_auto_mode:
        return SLICE_CHUNKS
    memory_mb: float | None
    try:
        memory_mb = visible_memory()[0] / 1024**2
    except Exception:
        # The workload analysis assumes a machine too when psutil cannot tell.
        memory_mb = None
    total = sum(estimate_input_size(path) for path in file_list)
    return slice_chunks_for(total, usable_cpus(), memory_mb)


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    command = Path(sys.executable).name if getattr(sys, "frozen", False) else "python3 zircolite.py"
    examples = (
        "Examples (from the source checkout)\n"
        f"  {command} -e tests/fixtures/sample_bitsadmin.evtx\n"
        f"  {command} -e tests/fixtures -r rules/rules_windows_sysmon.json\n"
        f"  {command} -e tests/fixtures/sample_bitsadmin.evtx --timeline"
    )
    parser = argparse.ArgumentParser(
        usage="%(prog)s [-e PATH] [options]", description=examples,
        formatter_class=RawDescriptionRichHelpFormatter if _HAS_RICH_ARGPARSE else argparse.RawDescriptionHelpFormatter,
    )

    # Input files and filtering/selection options
    logs_input_args = parser.add_argument_group('INPUT FILES AND FILTERING')
    logs_input_args.add_argument("-e", "--evtx", "--events", help="Log file or directory. Scan each input format separately", type=str, metavar="PATH")
    logs_input_args.add_argument("-s", "--select", help="Process only files with filenames containing the specified string (applied before exclusions)", action='append', nargs='+', metavar="STR")
    logs_input_args.add_argument("-a", "--avoid", help="Skip files with filenames containing the specified string", action='append', nargs='+', metavar="STR")
    logs_input_args.add_argument("-f", "--fileext", help="File extension of the log files to process", type=str, metavar="EXT")
    logs_input_args.add_argument("-fp", "--file-pattern", help="Python Glob pattern to select files (only works with directories)", type=str, metavar="GLOB")
    logs_input_args.add_argument("--no-recursion", help="Search for log files only in the specified directory (disable recursive search)", action="store_true")
    archive_password_args = logs_input_args.add_mutually_exclusive_group()
    archive_password_args.add_argument("--archive-password", help=f"Password for encrypted ZIP or 7-Zip archives. Visible to other local users in the process list: prefer --ask-archive-password or the {ARCHIVE_PASSWORD_ENV} environment variable", type=str, metavar="PASSWORD")
    archive_password_args.add_argument("--ask-archive-password", help="Prompt for the password of encrypted ZIP or 7-Zip archives without echoing it", action="store_true")

    # Events filtering options
    event_args = parser.add_argument_group(
        'EVENTS FILTERING',
        description="Time bounds are inclusive and use UTC (YYYY-MM-DDTHH:MM:SS). "
                    "The time filter keeps events without a readable timestamp.",
    )
    event_args.add_argument("-A", "--after", help=f"Drop events dated before this time (default {DEFAULTS['after']})", type=str, default=None, metavar="TIME")
    event_args.add_argument("-B", "--before", help=f"Drop events dated after this time (default {DEFAULTS['before']})", type=str, default=None, metavar="TIME")
    event_args.add_argument("--no-event-filter", help="Disable early filtering by Channel and EventID. File and time filters still apply", action='store_true')

    # Attached to a titled group rather than the parser root, so the format
    # flags appear under their own heading in --help alongside every other
    # group instead of above them under a bare "Options:".
    event_formats_args = parser.add_argument_group(
        'INPUT FORMATS'
    ).add_mutually_exclusive_group()
    event_formats_args.add_argument("-j", "--json-input", "--jsononly", "--jsonline", "--jsonl", help="Input logs are in JSON lines format", action='store_true')
    event_formats_args.add_argument("--json-array-input", "--jsonarray", "--json-array", help="Input logs are in JSON array format", action='store_true')
    event_formats_args.add_argument("--db-input", "-D", "--dbonly", help="Use a previously saved database file (time range filters will not work)", action='store_true')
    event_formats_args.add_argument("-S", "--sysmon-linux-input", "--sysmon4linux", "--sysmon-linux", help="Process Sysmon for Linux log files (default extension: '.log')", action='store_true')
    event_formats_args.add_argument("-AU", "--auditd-input", "--auditd", help="Process Auditd log files (default extension: '.log')", action='store_true')
    event_formats_args.add_argument("-x", "--xml-input", "--xml", help="Process EVTX files converted to XML format (default extension: '.xml')", action='store_true')
    event_formats_args.add_argument("--evtxtract-input", "--evtxtract", help="Process log files extracted with EVTXtract (default extension: '.log')", action='store_true')
    event_formats_args.add_argument("--csv-input", "--csvonly", help="Process log files in CSV format (extension: '.csv')", action='store_true')

    # Ruleset options
    rulesets_formats_args = parser.add_argument_group('RULES AND RULESETS')
    rulesets_formats_args.add_argument("-r", "--ruleset", help="Sigma ruleset in JSON (Zircolite format) or YAML/directory of YAML files (Native Sigma format)", action='append', nargs='+', metavar="PATH")
    rulesets_formats_args.add_argument("-sr", "--save-ruleset", help="Save converted ruleset (from Sigma to Zircolite format) to disk", action='store_true')
    rulesets_formats_args.add_argument("-p", "--pipeline", help="Use specified pipeline for native Sigma rulesets (YAML). Examples: 'sysmon', 'windows-logsources', 'windows-audit'. Use '--pipeline-list' to see available pipelines.", action='append', nargs='+', metavar="NAME")
    rulesets_formats_args.add_argument("--timestamp-format", choices=TIMESTAMP_FORMATS, default=None, help=f"How the time field is written, for correlation rules converted from native Sigma rulesets (YAML): ISO 8601 (iso) or Unix seconds, milliseconds or microseconds (default: {DEFAULTS['timestamp_format']}). Compiled JSON rulesets keep the format they were converted with")
    rulesets_formats_args.add_argument("-pl", "--pipeline-list", help="List all installed pysigma pipelines", action='store_true')
    rulesets_formats_args.add_argument("--min-level", choices=RULE_LEVELS, default=None, help="Load only the rules at this level or above; a rule without a level counts as informational")
    rulesets_formats_args.add_argument("-R", "--rulefilter", help="Remove rules from ruleset by matching rule title (case sensitive)", action='append', nargs='*', metavar="TITLE")
    rulesets_formats_args.add_argument("--rule-status", type=str.lower, choices=STATUSES, action='append', nargs='+', metavar="STATUS", help=f"Load only the rules with one of these statuses: {', '.join(STATUSES)}; a rule without a status counts as experimental")
    rulesets_formats_args.add_argument("--include-tag", action='append', nargs='+', metavar="TAG", help="Load only the rules carrying one of these tags or a tag below one, ignoring case: attack.t1059 selects attack.t1059.001")
    rulesets_formats_args.add_argument("--exclude-tag", action='append', nargs='+', metavar="TAG", help="Leave out the rules carrying one of these tags or a tag below one; wins over --include-tag")
    rulesets_formats_args.add_argument("--test-rules", help="JSON file with rule test cases (true-positive / true-negative events per rule)", type=str, metavar="TEST_FILE")

    # Output formats and output files options
    output_formats_args = parser.add_argument_group('OUTPUT FORMATS AND FILES')
    output_formats_args.add_argument("-o", "--outfile", help="Output file for detected events (default: detected_events.json, or detected_events.csv with --csv)", type=str, default=None, metavar="FILE")
    output_formats_args.add_argument(
        "--csv",
        "--csv-output",
        help=(
            "Output results in CSV format, one row per matched event with every result "
            "field as a column (empty fields included). Rejects more than one ruleset."
        ),
        action="store_true",
    )
    output_formats_args.add_argument("--csv-delimiter", help=f"Delimiter for CSV output (default: '{DEFAULTS['csv_delimiter']}')", type=str, default=None, metavar="CHAR")
    output_formats_args.add_argument("--keepflat", "--keep-flat", nargs="?", const=True, default=None, metavar="FILE",
                                     help="Save the flattened events as JSONL, to FILE or to flattened_events_<RAND>.json")
    output_formats_args.add_argument("--profile-rules", help="Time each rule execution and print a performance report at the end", action='store_true')
    output_formats_args.add_argument("-d", "--dbfile", "--db-file", help="Save ingested events to SQLite. Add --no-event-filter to retain events for other rules", type=str, metavar="FILE")
    output_formats_args.add_argument("-l", "--logfile", "--log-file", help=f"Log file name (default: {DEFAULTS['logfile']})", default=None, type=str, metavar="FILE")
    output_formats_args.add_argument("-L", "--limit", "--limit-results", help=f"Discard rules matching more events than this (alerts, for a correlation rule), per input database: per file in per-file mode, across the whole corpus when the run uses one database (--unified-db, or auto mode choosing it) (default: {DEFAULTS['limit']}, i.e. no limit)", type=int, default=None, metavar="N")

    timeline_args = parser.add_argument_group('TIMELINE')
    timeline_args.add_argument("--timeline", nargs="?", const=DEFAULT_TIMELINE, default=None, metavar="FILE", help=f"Write every ingested event and correlation alert in time order by default: CSV, JSONL for a .jsonl or .ndjson name, or JSONL on stdout for '-' (default name: {DEFAULT_TIMELINE})")
    timeline_args.add_argument("--timeline-scope", choices=TIMELINE_SCOPES, default=None,
                               help=f"Timeline rows: detections, or all ingested records plus correlation alerts (default: {DEFAULTS['timeline_scope']})")
    timeline_args.add_argument("--timeline-profile", default=None, metavar="NAME", help=f"Timeline columns: minimal, standard, full, or a profile of --timeline-config (default: {DEFAULTS['timeline_profile']})")
    timeline_args.add_argument("--timeline-config", default=None, metavar="FILE", help=f"Timeline profiles, column fields and Details settings (default: {DEFAULTS['timeline_config']})")
    timeline_args.add_argument("--keep-duplicates", action="store_true", help="Keep repeated detection rows with --timeline-scope detections. The all-events timeline keeps every collected copy.")
    timeline_args.add_argument("--timezone", default=None, metavar="TZ", help=f"Time zone of the timeline's timestamps: UTC, local, an offset such as +02:00, or a name such as Europe/Paris (default: {DEFAULTS['timezone']})")

    # Advanced configuration options
    config_formats_args = parser.add_argument_group('ADVANCED CONFIGURATION')
    config_formats_args.add_argument("-c", "--config", help="JSON or YAML file containing field mappings and exclusions", type=str, default="config/config.yaml", action=_StoreGiven, metavar="FILE")
    config_formats_args.add_argument("-LE", "--logs-encoding", help="Encoding of the source files, for the formats read as text: Sysmon for Linux, Auditd, EVTXtract and CSV (XML uses the encoding declared in the document, JSON is read as UTF-8)", type=str, metavar="ENC")
    config_formats_args.add_argument("-q", "--quiet", help="Show the final results, warnings and errors. Suppress the banner and progress.", action='store_true')
    config_formats_args.add_argument("--full-file-list", help="After a multi-file run, list every file instead of the 5 with the most detections", action='store_true')
    config_formats_args.add_argument("--debug", help="Enable debug logging", action='store_true')
    config_formats_args.add_argument("-n", "--nolog", "--no-log", help="Don't create the log file or the detections output file (files requested explicitly with --template, --dbfile, --keepflat, --package or --timeline are still written)", action='store_true')
    config_formats_args.add_argument("-U", "--update-rules", help="Update rulesets in the 'rules' directory", action='store_true')
    config_formats_args.add_argument("-v", "--version", help="Display Zircolite version", action='store_true')
    config_formats_args.add_argument("--timefield", "--time-field", help="Timestamp column after field mappings (default auto-detected, falling back to SystemTime). Time filters can try another column if this one is absent", type=str, default=None, metavar="FIELD")
    config_formats_args.add_argument("--unified-db", "--all-in-one", help="Force unified database mode (all files in one DB, enables cross-file correlation)", action='store_true')
    config_formats_args.add_argument("--no-auto-mode", help="Disable automatic mode selection. Add --unified-db to correlate across files", action='store_true')
    config_formats_args.add_argument("--strict", help="Strict EVTX parsing: stop on corrupted or malformed chunks instead of skipping them. Forces sequential processing (default: lenient, recovers as many events as possible)", action='store_true')
    config_formats_args.add_argument("--add-index", help="Create an index on the given column(s). Can be repeated or list multiple columns (e.g. --add-index Channel EventID).", action='append', nargs='+', metavar="COL", default=None)
    config_formats_args.add_argument("--remove-index", help="Drop the given index name(s) after creation. Can be repeated or list multiple (e.g. --remove-index idx_channel idx_eventid).", action='append', nargs='+', metavar="IDX", default=None)
    config_formats_args.add_argument("--auto-index", help="Inspect the loaded ruleset and auto-create indices on the top-N columns that the most rules filter on (default N=5 when used without an explicit number). Combine with --add-index for additional manually chosen columns.", type=int, nargs='?', const=5, default=None, metavar="N")

    performance_args = parser.add_argument_group('PERFORMANCE')
    performance_args.add_argument("--performance-json", default=None, metavar="PATH", help="Write scan status, timings, accelerator use and sampled memory to JSON. Check status for partial scans even on exit 0")
    performance_args.add_argument("--working-db", choices=("memory", "disk"), default=None, help="Working database storage (default: memory); independent of --dbfile export")
    performance_args.add_argument("--working-db-dir", default=None, metavar="DIR", help="Existing directory for temporary working databases (default: system temporary directory)")
    performance_args.add_argument("--sqlite-cache-mib", type=int, default=None, metavar="MIB", help="Page cache budget per disk database in MiB (default: 64); not a process memory limit")
    performance_args.add_argument("--flatten-backend", choices=("auto", "python", "cython"), default=None, help="Flattening implementation (default: auto uses Cython when built, otherwise Python)")
    performance_args.add_argument("--rule-prefilter", choices=("auto", "off", "literal"), default=None, help="Literal candidate filtering verified by SQLite (default: auto for sufficiently large databases and rulesets)")
    performance_args.add_argument("--build-rule-cache", action="store_true", help="Pre-generate the rule SQL analysis cache and exit. Seeds all bundled JSON rulesets by default, or the rulesets passed with -r / --ruleset (and -p / --pipeline)")

    # Transform options
    transform_args = parser.add_argument_group('TRANSFORMS')
    transform_args.add_argument("--all-transforms", help="Enable all defined transforms (overrides enabled_transforms list)", action='store_true')
    transform_args.add_argument("--transform-category", help="Enable transforms by category name (can be repeated). Use '--transform-list' to see available categories.", action='append', dest='transform_categories', metavar="CATEGORY")
    transform_args.add_argument("--transform-list", help="List available transform categories and their transforms, then exit", action='store_true')

    # YAML configuration file options
    yaml_config_args = parser.add_argument_group('YAML CONFIGURATION FILE')
    yaml_config_args.add_argument("--yaml-config", "-Y", help="YAML configuration file (CLI arguments override file settings)", type=str, metavar="FILE")
    yaml_config_args.add_argument("--generate-config", help="Generate a default YAML configuration file and exit", type=str, metavar="OUTPUT_FILE")

    # Parallel processing options
    parallel_args = parser.add_argument_group('PARALLEL PROCESSING')
    parallel_args.add_argument("-P", "--no-parallel", help="Disable automatic parallel processing (parallel is enabled by default when beneficial)", action='store_true')
    parallel_args.add_argument("-w", "--parallel-workers", help="Maximum number of parallel workers (default: auto-detect based on CPU/memory)", type=int, metavar="N")
    parallel_args.add_argument("--executor", choices=("auto", "thread", "process"), default=None, help="File worker executor (default: auto selects processes for 32 MiB or more of input when CPU and memory allow two workers)")
    parallel_args.add_argument("--slice-size", metavar="MIB", type=_slice_size, default=None, help="How much of a large EVTX file one slice spans, in MiB (default: auto, which takes 128, or less for a small input or little memory per CPU core)")
    parallel_args.add_argument("--parallel-memory-limit", help=f"Memory usage threshold percentage before throttling (default: {DEFAULTS['parallel_memory_limit']:g})", type=float, default=None, metavar="PERCENT")

    # Templating and package options
    templating_formats_args = parser.add_argument_group('TEMPLATING AND PACKAGE')
    templating_formats_args.add_argument("-t", "--template", help="Jinja2 template to use for output generation", type=str, action='append', nargs='+', metavar="FILE")
    templating_formats_args.add_argument("-T", "--templateOutput", "--template-output", help="Output file for Jinja2 template results", type=str, action='append', nargs='+', metavar="FILE")
    templating_formats_args.add_argument("--template-append", help="Append to template output files instead of overwriting them. Useful for accumulating results across multiple runs (e.g. cumulative NDJSON exports). Note: not all templates produce append-safe output (single-document JSON layers will become invalid).", action='store_true', dest='template_append')
    templating_formats_args.add_argument("--timesketch", help="Write detections using the Timesketch template to timesketch-<RAND>.jsonl", action='store_true')
    templating_formats_args.add_argument("--navigator-output", help="Shortcut: generate ATT&CK Navigator layer JSON and write to navigator-<RAND>.json (or specify a custom filename)", type=str, metavar="OUTPUT_FILE", nargs='?', const="")
    templating_formats_args.add_argument("-G", "--package", help="Create a package for the Zircolite Viewer: every event of the run plus the detections, in one zip opened offline with a web browser", action='store_true')
    templating_formats_args.add_argument("--package-dir", help="Existing directory to write the package to (default: the working directory)", type=str, default=None, metavar="DIR")
    templating_formats_args.add_argument("--package-explore-index", action="store_true",
                                         help="Build a viewer package with a chronological index for Explore")

    return parser.parse_args()


def resolve_archive_password(
    args: argparse.Namespace, logger: logging.Logger
) -> None:
    """Fill ``args.archive_password`` from the first channel that has one.

    Order: ``--archive-password`` (kept for compatibility, with a warning,
    since argv is world-readable through /proc and ps and lands in shell
    history), then ``--ask-archive-password`` (an interactive prompt), then
    the :data:`ARCHIVE_PASSWORD_ENV` environment variable. Records which
    one was used in ``args.archive_unlock_channel``.
    """
    if getattr(args, 'archive_password', None) is not None:
        args.archive_unlock_channel = "argv"
        logger.warning(
            "[!] --archive-password exposes the password to other local users "
            "through the process list and keeps it in shell history. Prefer "
            f"--ask-archive-password or the {ARCHIVE_PASSWORD_ENV} environment variable."
        )
        return
    if getattr(args, 'ask_archive_password', False):
        import getpass

        args.archive_password = getpass.getpass("Archive password: ") or None
        args.archive_unlock_channel = "prompt"
        return
    from_env = os.environ.get(ARCHIVE_PASSWORD_ENV)
    if from_env:
        args.archive_password = from_env
        args.archive_unlock_channel = "env"


################################################################
# FILE DISCOVERY AND INPUT TYPE DETECTION
################################################################
def _format_flag_extension(args: argparse.Namespace) -> str:
    """Extension implied by the format flags alone (ignores args.fileext)."""
    spec = format_from_args(args)
    # A format without its own extension (SQLite) must not narrow a directory
    # scan, so it falls back to the default format's extension.
    return spec.default_extension or DEFAULT_EXTENSION


def get_file_extension(args: argparse.Namespace) -> str:
    """Determine file extension based on input type."""
    if args.fileext and (stripped := args.fileext.lstrip(".")):
        return stripped
    return _format_flag_extension(args)


def _has_explicit_format_flag(args: argparse.Namespace) -> bool:
    """Check if the user has set an explicit format flag on the CLI."""
    return has_explicit_format(args)


class _StoreGiven(argparse.Action):
    """Store the value and note that it was typed, even when it equals the default."""

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        setattr(namespace, f"_{self.dest}_given", True)


def _announce_local_default(value: str, parts: tuple[str, ...], remedy: str, logger: logging.Logger) -> None:
    """Warn when a default nobody asked for is taken from the working directory.

    A relative default such as ``config/config.yaml`` resolves against the
    working directory first. A copy there is usually a deliberate local
    override, but one inside a directory the analyst was handed changes the
    mappings, the rules or the output without any sign of it. Only defaults
    are announced: naming the file on the command line says which one is meant.
    """
    shipped = shipped_copy_shadowed_by(value, *parts)
    if shipped is not None:
        logger.warning(
            f"[yellow]   [!] Using {literal(Path(value).resolve())} from the working directory "
            f"instead of the shipped {literal(shipped)} ({remedy} to choose explicitly and "
            f"silence this)[/]"
        )


def _resolve_config_path(value: str, given: bool, remedy: str, logger: logging.Logger) -> str:
    """Where a relative path under config/ is read from: the working directory, else the install.

    The default is the most common such value, not the only one. Only a value
    already rooted at config/ may fall back, or `-c mine/config.yaml` would
    quietly load the bundled file instead of reporting that it is missing.
    """
    path = Path(value)
    if path.is_absolute() or path.parent != Path("config"):
        return value
    if not given:
        _announce_local_default(value, ("config", path.name), remedy, logger)
    return resolve_default_path(value, "config", path.name)


def _is_explicit(args: argparse.Namespace, dest: str, unset: Any = None) -> bool:
    """Whether *dest* was set by the user rather than left at its default.

    ``run_config.resolve`` records this on the namespace. Namespaces built by
    hand (library callers, tests) never went through it, so they fall back to
    comparing against the value that means "not set".
    """
    explicit = getattr(args, "_explicit", None)
    if explicit is None:
        return getattr(args, dest, unset) != unset
    return dest in explicit


def _fileext_is_explicit(args: argparse.Namespace) -> bool:
    """Whether --fileext (or its YAML equivalent) was set by the user.

    ``discover_files`` overwrites ``args.fileext`` with the format-derived
    default, so callers cannot recover this from the namespace afterwards.
    """
    return _is_explicit(args, "fileext")


def discover_files(
    args: argparse.Namespace, logger: logging.Logger
) -> list[Path]:
    """Discover log files based on path and filters."""
    explicit_ext = _fileext_is_explicit(args)
    args.fileext = get_file_extension(args)

    log_path = Path(args.evtx)
    log_list: list[Path] = []
    if log_path.is_dir():
        fn_glob = log_path.rglob if not args.no_recursion else log_path.glob
        if args.file_pattern or explicit_ext:
            pattern = args.file_pattern or f"*.{args.fileext}"
            log_list = [p for p in fn_glob(pattern) if p.is_file()]
        else:
            spec = format_from_args(args)
            extensions = {f".{args.fileext}"}
            extensions.update(
                ext for ext in ALIAS_EXTENSIONS
                if EXTENSION_FALLBACKS[ext].format_name == spec.name
            )
            suffixes = tuple(
                ext + compression
                for ext in extensions
                for compression in ("", *COMPRESSED_SUFFIXES)
            )
            candidates = [p for p in fn_glob("*") if p.is_file()]
            log_list = [p for p in candidates if p.name.lower().endswith(suffixes)]
            # The extension is only a guess until auto-detection has run, so an
            # empty result here usually means the directory holds another
            # format. Widen to every file so detection gets something to look
            # at; the caller re-discovers with the detected format's suffixes.
            if not log_list:
                log_list = candidates
        # Directory order is the filesystem's: sorted on APFS and NTFS, hashed
        # on ext4. A unified database numbers events in the order files are
        # read, so the same directory must give the same run everywhere.
        log_list.sort()
    elif log_path.is_file():
        log_list = [log_path]
    else:
        quit_on_error("[red]    [-] Unable to find events from submitted path[/]", logger)

    file_list = avoid_files(select_files(log_list, args.select), args.avoid)
    if not file_list:
        quit_on_error("[red]    [-] No file found. Please verify filters, directory or the extension with '--fileext' or '--file-pattern'[/]", logger)

    return [Path(p) for p in file_list]


def get_input_type(args: argparse.Namespace) -> str:
    """Determine input type for streaming processor from explicit CLI flags."""
    return format_from_args(args).name


_TIMEFIELD_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9]")


def _mapped_timestamp_field(
    field: str, config: dict | None, *, raw: bool, path: str | None = None,
) -> str:
    """Map raw timestamp names while preserving conventional flattened names."""
    mapped = (config or {}).get("mappings", {}).get(path or field) if path or raw else None
    return mapped if mapped is not None else _TIMEFIELD_SANITIZE_RE.sub("", field)


def _apply_detection_result(
    args: argparse.Namespace,
    detection: "DetectionResult",
    logger: logging.Logger,
    field_mappings_config: dict | None = None,
) -> str:
    """
    Apply a DetectionResult to the args namespace and return the input_type.

    Sets the appropriate CLI flag on args so that downstream code
    (extractor creation, file extension logic, etc.) works correctly.
    When detection failed (log_source "unknown"), still use detection.input_type
    if it is a known format (e.g. json from extension fallback), otherwise
    default to evtx.
    """
    input_type = detection.input_type
    spec = format_by_name(input_type)
    # EVTX has no flag of its own, so an unknown source that resolves to it
    # (or to nothing) is indistinguishable from a failed detection.
    if spec is None or not spec.has_cli_flag:
        if detection.log_source == "unknown":
            return "evtx"
    else:
        setattr(args, spec.args_flag, True)

    # Update timefield if detection found a timestamp and user didn't override.
    # Explicit mappings take precedence over the flattener's name sanitization.
    if detection.timestamp_field and not _is_explicit(args, "timefield", "SystemTime"):
        args.timefield = _mapped_timestamp_field(
            detection.timestamp_field, field_mappings_config,
            raw=detection.timestamp_field_is_raw, path=detection.timestamp_field_path,
        )

    return input_type


def auto_detect_log_type(
    file_list: list[Path], args, logger,
    field_mappings_config: dict | None = None,
) -> str:
    """
    Automatically detect log type from the provided files.

    Analyzes file content and structure to determine the log format.
    If an explicit format flag was set by the user, this is skipped.

    Args:
        file_list: List of discovered log files
        args: Parsed CLI arguments
        logger: Logger instance
        field_mappings_config: Optional field mappings config (for timestamp detection fields)

    Returns:
        The detected input_type string
    """
    # If user set an explicit format flag, respect it
    if _has_explicit_format_flag(args):
        input_type = get_input_type(args)
        logger.debug(f"Using explicit format flag: {input_type}")
        return input_type

    # Load timestamp detection fields from config if available
    ts_fields = None
    if field_mappings_config:
        ts_config = field_mappings_config.get("timestamp_detection", {})
        ts_fields = ts_config.get("detection_fields")

    detector = LogTypeDetector(
        logger=logger,
        timestamp_detection_fields=ts_fields,
        archive_password=getattr(args, 'archive_password', None),
    )

    # Use batch detection for better accuracy. The early timestamp detection
    # in main() already ran detect_batch over the same files: reuse it instead
    # of reading every file twice.
    detection = getattr(args, '_early_detection', None)
    early_files = getattr(args, '_early_detection_files', None)
    if (
        detection is not None
        and early_files is not None
        and set(map(str, early_files)) != set(map(str, file_list))
    ):
        detection = None  # file set changed (re-discovery): re-run
    if detection is None:
        try:
            detection = detector.detect_batch(file_list)
        except ValueError as e:
            # e.g. password-protected archive without --archive-password
            quit_on_error(f"[red]    [-] {literal(e)}[/]", logger)

    logger.info(
        f"[+] Auto-detected log type: "
        f"[cyan]{detection.log_source}[/] "
        f"([yellow]{detection.input_type}[/]) "
        f"- confidence: [{'green' if detection.confidence == 'high' else 'yellow' if detection.confidence == 'medium' else 'red'}]"
        f"{detection.confidence}[/]"
    )
    if detection.details:
        logger.debug(f"    Detection details: {detection.details}")
    if detection.timestamp_field and not _is_explicit(args, "timefield", "SystemTime"):
        # The name can come from the log's own keys, so it is evidence.
        logger.info(f"[+] Auto-detected timestamp field: [cyan]{literal(detection.timestamp_field)}[/]")
    if detection.suggested_pipeline:
        logger.debug(f"    Suggested pipeline: {detection.suggested_pipeline}")

    if detection.confidence == "low":
        logger.warning(
            "[yellow]   [!] Low confidence detection. "
            "Consider using explicit format flags (-j, -x, -S, -AU, etc.)[/]"
        )

    # Apply detection result to args
    input_type = _apply_detection_result(args, detection, logger, field_mappings_config)

    # If detection changed the format from default, update the file extension
    # for directory scanning (re-discover files if needed)
    return input_type


################################################################
# YAML CONFIGURATION
################################################################


def _print_transform_categories(config_path: str, logger) -> bool:
    """Print available transform categories and their transforms.

    Returns True on success, False when the config cannot be loaded or
    contains no categories.
    """
    from zircolite.utils import load_field_mappings
    try:
        config = load_field_mappings(config_path, logger=logger)
    except (FileNotFoundError, ValueError) as e:
        logger.error(f"[red]    [-] {literal(e)}[/]")
        return False

    categories = config.get("transform_categories", {})
    if not categories:
        logger.info("[yellow]    [!] No transform categories defined in config.[/]")
        return False

    table = Table(title="Transform Categories", show_lines=True)
    table.add_column("Category", style="cyan", min_width=15)
    table.add_column("Transforms", style="white")
    table.add_column("Count", style="green", justify="right")

    for cat_name, cat_transforms in sorted(categories.items()):
        table.add_row(cat_name, ", ".join(cat_transforms), str(len(cat_transforms)))

    console.print(table)
    return True


def _read_yaml_quietly(path: str | None) -> tuple[bool, Any]:
    """Best-effort YAML read for the pre-logger phase.

    Returns ``(loaded, raw)`` so :func:`resolve_run_config` can reuse a
    successful parse instead of reading the file twice. Any error is left for
    :func:`resolve_run_config`, which has a logger and reports it properly.
    """
    if not path:
        return False, {}
    try:
        from zircolite.utils import safe_load

        with open(path, encoding='utf-8') as f:
            raw = safe_load(f)
    except Exception:
        return False, {}
    return True, {} if raw is None else raw


def resolve_logging_args(args: argparse.Namespace) -> None:
    """Resolve the settings the logger is built from, before it exists.

    ``debug``, ``no_output`` and ``log_file`` decide how the logger is
    constructed, and a ``timeline`` of ``-`` sends the console to stderr before
    the banner, so they cannot wait for the validated merge. Everything else
    is resolved by :func:`resolve_run_config`.
    """
    loaded, raw = _read_yaml_quietly(args.yaml_config)
    if loaded:
        args._early_yaml_raw = raw
    run_config.resolve(args, raw if isinstance(raw, dict) else {}, only=EARLY_DESTS)


def _cli_yaml_overrides(args: argparse.Namespace) -> frozenset[str]:
    """YAML keys supplied on the CLI so stale file values do not block overrides."""
    overrides: set[str] = set()
    if args.evtx:
        overrides.add("input.path")
    if args.ruleset:
        overrides.add("rules.rulesets")
    if getattr(args, "after", None) is not None:
        overrides.add("time_filter.after")
    if getattr(args, "before", None) is not None:
        overrides.add("time_filter.before")
    if getattr(args, "limit", None) is not None:
        overrides.add("processing.limit")
    if getattr(args, "csv_delimiter", None) is not None:
        overrides.add("output.csv_delimiter")
    if getattr(args, "auto_index", None) is not None:
        overrides.add("processing.auto_index")
    if getattr(args, "parallel_workers", None) is not None:
        overrides.add("parallel.max_workers")
    if getattr(args, "csv", False):
        overrides.add("output.format")
    return frozenset(overrides)


def resolve_run_config(args, logger) -> argparse.Namespace:
    """Resolve CLI arguments against the YAML config file, if one was given."""
    if not args.yaml_config:
        return run_config.resolve(args, {}, skip=EARLY_DESTS)

    try:
        config_loader = ConfigLoader(logger=logger)
        if hasattr(args, "_early_yaml_raw"):
            raw = args._early_yaml_raw
            delattr(args, "_early_yaml_raw")
        else:
            raw = config_loader.load_yaml(args.yaml_config)
        yaml_config = config_loader.parse_config(raw)

        # Every issue here names something the run cannot honour: a key that
        # will be ignored, a ruleset that is not there, a format that does not
        # exist. Warning and carrying on meant Zircolite ran with something
        # other than what the file asked for and still exited 0 -- a typo'd
        # `input.format` fell back to EVTX and reported zero detections. All of
        # them are reported together so one run names every problem.
        issues = config_loader.validate_config(
            yaml_config,
            cli_overrides=_cli_yaml_overrides(args),
            rules_only=bool(getattr(args, "build_rule_cache", False)),
        )
        if issues:
            for issue in issues:
                logger.error(f"[red]    [-] Config error: {literal(issue)}[/]")
            sys.exit(1)

        run_config.resolve(args, raw, skip=EARLY_DESTS)

        logger.info(f"[+] Configuration loaded and merged from: {make_file_link(args.yaml_config)}")

    except FileNotFoundError as e:
        logger.error(f"[red]    [-] {literal(e)}[/]")
        sys.exit(1)
    except SystemExit:
        raise
    except Exception as e:
        logger.error(f"[red]    [-] Error loading YAML config: {literal(e)}[/]")
        if logger.isEnabledFor(logging.DEBUG):
            console.print_exception(show_locals=False)
        sys.exit(1)

    return args


################################################################
# POST-PROCESSING
################################################################
def _prepare_package(
    args: argparse.Namespace,
    rulesets: list[Any],
    logger: logging.Logger,
    *,
    rule_keys: Any = None,
) -> PackageSpool:
    """Check what --package needs before any file is read, then open its spool.

    A missing viewer or a duckdb that cannot write Parquet used to surface
    only after a long run; the package directory is where the spool lives, so
    the final move into place is a rename on one filesystem.
    """
    target = Path(args.package_dir) if args.package_dir else Path(".")
    if args.package_dir and not target.is_dir():
        reason = "is not a directory" if target.exists() else "does not exist"
        quit_on_error(f"[red]    [-] Cannot create the package: {literal(args.package_dir)} {reason}[/]", logger)
    try:
        from zircolite import package
        package.check_duckdb()
        package.find_viewer()
    except (ImportError, PackageError) as exc:
        quit_on_error(f"[red]    [-] Cannot create the package: {literal(exc)}[/]", logger)
    try:
        directory = Path(tempfile.mkdtemp(prefix="tmp-zircolite-package-", dir=target)).resolve()
    except OSError as exc:
        quit_on_error(f"[red]    [-] Cannot create the package: {literal(exc)}[/]", logger)
    # The processes copying a large part hold memory too, so the flags that
    # bound file workers bound them as well; -w 0 means auto, as it does there.
    workers = getattr(args, "parallel_workers", None)
    max_processes = 1 if getattr(args, "no_parallel", False) else (None if not workers else max(1, workers))
    return PackageSpool(
        directory=str(directory),
        time_field=args.timefield or "",
        timestamp_format=getattr(args, "timestamp_format", None) or "iso",
        rule_keys=rule_keys if rule_keys is not None else rule_index(rulesets),
        max_processes=max_processes,
    )


def _write_package(ctx: ProcessingContext, args: argparse.Namespace) -> bool:
    """Build the package from the spooled parts. False if it was not written."""
    from zircolite import package
    from zircolite.core import runnable_rules

    spool = ctx.package_spool
    if spool is None:
        ctx.logger.error("[red]    [-] Cannot create the package: no spool was prepared for this run[/]")
        return False
    if ctx.package_errors:
        for error in ctx.package_errors[:5]:
            ctx.logger.error(f"[red]    [-] Cannot create the package: {literal(error)}[/]")
        return False
    if args.db_input:
        mode = "database input"
    elif args.unified_db:
        mode = "unified"
    elif ctx.workers_used > 1:
        mode = "per-file, parallel"
    else:
        mode = "per-file"
    # Database input ignores --after and --before (_warn_ignored_db_flags says so).
    applied = not args.db_input
    run = package.RunInfo(
        zircolite_version=__version__, mode=mode,
        executor=args.executor if ctx.workers_used > 1 else "sequential",
        timestamp_format=spool.timestamp_format,
        after=ctx.time_after_str if applied else None, before=ctx.time_before_str if applied else None,
        limit=ctx.limit, rules_loaded=len(runnable_rules(ctx.rulesets or [])),
    )
    failed = sorted({source for record in ctx.performance_files if record.get("status") == "failed"
                     for source in record.get("sources") or ()})
    destination = Path(args.package_dir) if args.package_dir else Path(".")
    ctx.logger.info("[+] Building the package")
    try:
        from .analysis_cache import default_directory

        with Steps() as steps:
            target = package.PackageBuilder(spool, logger=ctx.logger, cache_directory=default_directory(),
                                            explore_index=getattr(args, "package_explore_index", False)).build(
                viewer=package.find_viewer(), parts=ctx.package_parts, rulesets=ctx.rulesets, run=run,
                failed_sources=failed, expected_events=ctx.total_events, destination=destination,
                progress=steps, cleanup_spools=True)
    except (PackageError, OSError) as exc:
        ctx.logger.error(f"[red]    [-] Cannot create the package: {literal(exc)}[/]")
        return False
    ctx.logger.info(f"[+] Package written to: {make_file_link(str(target))}")
    ctx.written_reports.append(("Package", str(target)))
    return True


def _timeline_outputs(args: argparse.Namespace) -> list[str]:
    return [args.timeline] if args.timeline and args.timeline != "-" else []


def _named_paths(args: argparse.Namespace) -> dict[str, list[str]]:
    """The paths this run was told to read or write, by the option that names them."""
    named = {
        "evtx": [args.evtx],
        "ruleset": [item for entry in args.ruleset or ()
                    for item in (entry if isinstance(entry, list) else [entry])],
        "config": [args.config],
        "yaml_config": [args.yaml_config],
        "timeline_config": [args.timeline_config],
        "template": [template for spec in args.template or () for template in spec],
        "dbfile": [args.dbfile],
        "performance_json": [args.performance_json],
        "timeline": _timeline_outputs(args),
        "templateOutput": _template_outputs(args),
        # True when the name is left to Zircolite; only a name can collide.
        "keepflat": [getattr(args, "keepflat", None)],
    }
    if not args.nolog:
        named["outfile"] = [args.outfile]
        named["logfile"] = [args.logfile]
    return {dest: [path for path in paths if isinstance(path, str) and path] for dest, paths in named.items()}


def _same_file(first: Path, second: Path) -> bool:
    """Whether two paths name one file: by name or, when both exist, on disk.

    The second test is what sees a hard link, and another spelling of a name
    on a filesystem that ignores case.
    """
    if first.resolve() == second.resolve():
        return True
    return first.exists() and second.exists() and first.samefile(second)


def _shares_named_path(dest: str, path: str, args: argparse.Namespace,
                       skip: frozenset[str] = frozenset()) -> bool:
    """Whether another option of this run names the file ``path`` does.

    ``dest`` is the option holding ``path``: two options given the same file
    are told apart by it, where comparing the paths alone would let both pass.
    """
    target = Path(path)
    return any(_same_file(target, Path(other))
               for name, paths in _named_paths(args).items() if name != dest and name not in skip
               for other in paths)


def _refuse_output(label: str, path: Any, problem: str, hint: str) -> NoReturn:
    print_error_panel("Invalid Output Path", f"The {label} {literal(path)} {problem}.", hint)
    sys.exit(2)


_SHARED = ("is also another input, ruleset or output of this run", "Write it to a separate file.")


def _check_named_output(label: str, dest: str, args: argparse.Namespace) -> None:
    """Refuse an output that would replace, or later be read as, something else the run names."""
    path = getattr(args, dest, None)
    if not isinstance(path, str) or not path:
        _refuse_output(label, path, "must name a file", "Give the path of the file to write.")
    try:
        target = Path(path).resolve()
        if _shares_named_path(dest, path, args):
            problem, hint = _SHARED
        elif target.is_dir() or not target.parent.is_dir():
            problem = "must name a file in an existing directory"
            hint = "Create the directory, or name a file in one."
        elif args.evtx and (source := Path(args.evtx).resolve()).is_dir() and target.is_relative_to(source):
            problem = "is inside the input directory, where a later run would read it as events"
            hint = "Write it outside the logs."
        else:
            return
    except (TypeError, ValueError, OSError) as exc:
        problem, hint = f"cannot be used: {exc}", ""
    _refuse_output(label, path, problem, hint)


def _check_outputs_replace_nothing(args: argparse.Namespace) -> None:
    """Refuse a detections file or a template output that another option also names.

    The input files are left to ``check_output_paths``, which compares them
    once they are discovered and says which input an output would replace.
    """
    inputs = frozenset({"evtx"})
    outputs = [("template output", "templateOutput", output) for output in _template_outputs(args)]
    if not args.nolog:
        outputs.append(("detections file", "outfile", args.outfile))
    for label, dest, path in outputs:
        try:
            shared = isinstance(path, str) and bool(path) and _shares_named_path(dest, path, args, inputs)
        except (TypeError, ValueError, OSError):
            # An unusable path fails where it is opened, with the error that says why.
            continue
        if shared:
            _refuse_output(label, path, *_SHARED)


def _timeline_flags_given(args: argparse.Namespace) -> list[str]:
    """The flags depending on ``--timeline`` typed on the command line.

    Read before the configuration file is merged: in a configuration file they
    are settings for the runs that write a timeline, not a request.
    """
    return [flag for flag, dest in (
        ("--timeline-scope", "timeline_scope"),
        ("--timeline-profile", "timeline_profile"),
        ("--timeline-config", "timeline_config"),
        ("--keep-duplicates", "keep_duplicates"),
        ("--timezone", "timezone"),
    ) if getattr(args, dest, None) not in (None, False)]


def _check_timeline_options(args: argparse.Namespace, flags_given: list[str],
                            logger: logging.Logger) -> tuple[Presentation, tuple[str, ...]] | None:
    """Validate ``--timeline`` and the flags that depend on it before any work starts.

    Returns the presentation and the profile's columns, or None without a
    timeline. A dependent flag typed without one would do nothing at all.
    """
    if not args.timeline:
        if flags_given:
            listed = (" and ".join(flags_given) if len(flags_given) <= 2
                      else f"{', '.join(flags_given[:-1])} and {flags_given[-1]}")
            print_error_panel(
                "Invalid Configuration",
                f"{listed} only apply to a timeline.",
                "Add --timeline, or drop them.",
            )
            sys.exit(2)
        return None
    if getattr(args, "test_rules", None):
        print_error_panel("Invalid Configuration", "--test-rules runs no logs, so it has no timeline to write.",
                          "Drop --timeline, or run the logs without --test-rules.")
        sys.exit(2)
    if timeline_format(args.timeline) is None:
        if Path(args.timeline).suffix.lower() == ".json":
            hint = "Name it .jsonl: one JSON object per line streams, where a JSON array cannot."
        else:
            hint = f"Name a {', '.join(TIMELINE_FORMATS)} file, or '-' for JSONL on stdout."
        print_error_panel("Invalid Timeline", f"{literal(args.timeline)} is neither CSV nor JSONL.", hint)
        sys.exit(2)
    if args.timeline != "-":
        _check_named_output("timeline", "timeline", args)

    args.timeline_config = _resolve_config_path(args.timeline_config, _is_explicit(args, "timeline_config"),
                                                "pass --timeline-config", logger)
    try:
        presentation = load_presentation(args.timeline_config)
    except TimelineConfigError as exc:
        logger.error(f"[red]    [-] Invalid timeline configuration: {literal(exc)}[/]")
        print_error_panel(
            "Invalid Timeline Configuration",
            literal(exc),
            "Fix the configuration file or omit --timeline-config to use the default.",
        )
        sys.exit(1)
    try:
        resolve_timezone(args.timezone)
    except TimezoneError as exc:
        print_error_panel("Invalid Timeline", f"Unknown time zone: {literal(exc)}", "Leave it unset to keep UTC.")
        sys.exit(2)
    columns = presentation.profiles.get(args.timeline_profile)
    if columns is None:
        close = difflib.get_close_matches(args.timeline_profile, presentation.profiles, n=1)
        hint = f"Profiles in {literal(args.timeline_config)}: {literal(', '.join(presentation.profiles))}"
        if close:
            hint = f"Did you mean '{literal(close[0])}'? {hint}"
        print_error_panel(
            "Invalid Timeline",
            f"There is no timeline profile {literal(args.timeline_profile)}.",
            hint,
        )
        sys.exit(2)
    return presentation, columns


def _prepare_timeline(
    args: argparse.Namespace,
    rulesets: list[Any],
    presentation: Presentation,
    columns: tuple[str, ...],
    logger: logging.Logger,
    *,
    rule_keys: Any = None,
) -> TimelineSpool:
    """Open the spool beside the timeline, as the package does, so the parts share its disk."""
    fmt = timeline_format(args.timeline) or "csv"
    if args.timeline_scope == "all":
        columns = all_scope_columns(columns, args.timeline_profile, fmt)
    if args.timeline == "-":
        target = Path(args.working_db_dir) if args.working_db_dir else None
    else:
        target = Path(args.timeline).resolve().parent
        if not target.is_dir():
            quit_on_error(f"[red]    [-] Cannot write the timeline: {literal(target)} is not a directory[/]", logger)
    try:
        directory = Path(tempfile.mkdtemp(prefix="tmp-zircolite-timeline-", dir=target)).resolve()
    except OSError as exc:
        quit_on_error(f"[red]    [-] Cannot write the timeline: {literal(exc)}[/]", logger)
    return TimelineSpool(
        directory=str(directory),
        columns=columns,
        presentation=presentation,
        fmt=fmt,
        scope=args.timeline_scope,
        timezone=args.timezone,
        time_field=args.timefield or "",
        timestamp_format=getattr(args, "timestamp_format", None) or "iso",
        rule_keys=rule_keys if rule_keys is not None else rule_index(rulesets),
    )


def _prepare_exports(kinds: set[str], outputs: list[str], time_field: str, logger: logging.Logger) -> ExportSpool:
    """Open the spool beside the first row export, so the final copy stays on its disk.

    A destination whose directory takes no new files, such as ``/dev/stdout``,
    falls back to the system temporary directory.
    """
    directory = None
    for base in (Path(outputs[0]).resolve().parent if outputs else None, None):
        try:
            directory = Path(tempfile.mkdtemp(prefix="tmp-zircolite-exports-", dir=base)).resolve()
            break
        except OSError as exc:
            error = exc
    if directory is None:
        quit_on_error(f"[red]    [-] Cannot write the template exports: {literal(error)}[/]", logger)
    return ExportSpool(directory=str(directory), kinds=tuple(sorted(kinds)), time_field=time_field or "")


def _spooled_exports(
    ctx: ProcessingContext,
    summaries: list[dict[str, Any]] | None = None,
    consumers: Counter[str] | None = None,
) -> Callable[[str, str, bool], None]:
    """Writes a spooled export from the parts the rules filled, in the order they were filled."""
    def write(kind: str, output: str, append: bool) -> None:
        if ctx.export_errors:
            raise ExportError("; ".join(ctx.export_errors[:3]))
        if ctx.export_spool is None or kind not in ctx.export_spool.kinds:
            # The template was not a spooled export when the run started: its
            # rows were never written, and an empty file would pass for none.
            raise ExportError(f"the {kind} rows were not collected during this run")
        can_move = consumers is not None and consumers[kind] == 1 and kind != "sarif"
        with Steps() as steps:
            write_spooled(
                output,
                [record.files[kind] for record in ctx.export_parts if kind in record.files],
                append,
                lambda done, total: steps("Writing", done, total, item=Path(output).name),
                kind=kind,
                summaries=summaries if kind == "sarif" else None,
                move=can_move,
            )
    return write


def _write_timeline(ctx: ProcessingContext, args: argparse.Namespace) -> TimelineStats | None:
    """Sort the spooled parts into the timeline. None if it was not written."""
    spool = ctx.timeline_spool
    if spool is None:
        return None
    if ctx.timeline_errors:
        for error in ctx.timeline_errors[:5]:
            ctx.logger.error(f"[red]    [-] Cannot write the timeline: {literal(error)}[/]")
        return None
    try:
        total = sum(part.rows for part in ctx.timeline_parts)
        with Steps() as steps:
            steps("Writing the timeline", 0, total, events=0)
            stats = build_timeline(
                spool, ctx.timeline_parts, args.timeline, keep_duplicates=args.keep_duplicates,
                progress=lambda done, total: steps("Writing the timeline", done, total, events=done),
                merge_progress=lambda done, total: steps("Merging timeline runs", done, total),
            )
    except (TimelineError, OSError, ValueError) as exc:
        ctx.logger.error(f"[red]    [-] Cannot write the timeline: {literal(exc)}[/]")
        return None
    where = "stdout" if args.timeline == "-" else make_file_link(args.timeline)
    ctx.logger.info(f"[+] Timeline written to {where} ([magenta]{stats.rows:,}[/] rows)")
    return stats


def _timeline_incomplete_sources(records: list[dict], selected: list[Path], interrupted: bool) -> list[str]:
    """Collect incomplete inputs and any inputs left unprocessed when interrupted."""
    recorded: set[str] = set()
    incomplete: set[str] = set()
    slice_indices: dict[str, set[int]] = {}
    slice_counts: dict[str, int] = {}
    for record in records:
        sources = record["sources"]
        # A record partial through rule errors alone read every input; without
        # either explanation, its inputs are the ones in doubt.
        unreadable = record.get("incomplete_sources") or ([] if record.get("rule_errors") else sources)
        if input_slice := record.get("input_slice"):
            source = input_slice["source"]
            slice_indices.setdefault(source, set()).add(input_slice["index"])
            slice_counts[source] = input_slice["count"]
            sources = [source]
            unreadable = [source] if unreadable else []
        recorded.update(sources)
        if record["status"] in ("failed", "running", "interrupted"):
            incomplete.update(sources)
        elif record["status"] == "partial":
            incomplete.update(unreadable)
    if interrupted:
        incomplete.update(str(path) for path in selected if str(path) not in recorded)
        incomplete.update(source for source, indices in slice_indices.items() if len(indices) < slice_counts[source])
    return sorted(incomplete)


def handle_templating(
    ctx: ProcessingContext,
    results: list[Any],
    args: argparse.Namespace,
) -> bool:
    """Handle template generation and package creation. False if a template failed."""
    succeeded = True
    if ctx.ready_for_templating:
        from zircolite.templates import TemplateEngine

        tmpl_config = TemplateConfig(
            template=args.template,
            template_output=args.templateOutput,
            time_field=ctx.time_field,
            append=getattr(args, 'template_append', False),
        )
        template_generator = TemplateEngine(tmpl_config, logger=ctx.logger,
                                            sources=getattr(ctx, "template_sources", None))
        spooled = None
        if ctx.export_spool is not None:
            consumers: Counter[str] = Counter()
            export_map = template_generator.row_exports()
            for spec in args.template or ():
                if (kind := export_map.get(spec[0])) is not None:
                    consumers[kind] += 1
            spooled = _spooled_exports(ctx, summaries=results, consumers=consumers)
        succeeded = template_generator.run(results, spooled=spooled)
        ctx.written_reports.extend(("Export", path) for path in template_generator.written_outputs)

    if ctx.package:
        # A package the user asked for and did not get is a failed run
        succeeded = _write_package(ctx, args) and succeeded
    return succeeded


def collapse_results_by_rule(all_results: list[Any]) -> list[dict[str, Any]]:
    """One entry per rule, with its per-file counts summed.

    Per-file, parallel and multi-database runs each append a result entry per
    file, so a rule matching in three files arrived three times. Counting those
    entries reported `3/1 rules matched (300.0%)`. Only --unified-db was ever free of it.
    """
    collapsed: dict[Any, dict[str, Any]] = {}
    for result in all_results or []:
        if not isinstance(result, dict):
            continue
        key = result.get("id") or result.get("title")
        existing = collapsed.get(key)
        if existing is None:
            collapsed[key] = dict(result)
        else:
            for field in ("count", "alert_count", "event_count"):
                if field in result or field in existing:
                    existing[field] = existing.get(field, 0) + result.get(field, 0)
    return list(collapsed.values())


def _summary_count(value: int) -> str:
    """Display an event, match or timeline count in the shared count color."""
    return f"[count]{value:,}[/]"


def _add_run_metrics(summary_table: Table, memory_tracker: MemoryTracker, processing_time: float,
                     total_events: int, workers_used: int, performance: dict | None, filtered_events: int,
                     time_filtered_events: int, event_filter_active: bool) -> None:
    memory_tracker.sample()
    peak_memory, _ = memory_tracker.get_stats()
    if performance:
        stage_lines = [f"{STAGE_LABELS[name]}  [time]{seconds:.3f}s[/]"
                       for name, seconds in performance["stage_seconds"].items()]
        if workers_used > 1:
            stage_lines.insert(0, "Summed across workers (stages can overlap)")
        summary_table.add_row("  Stage times", "\n".join(stage_lines))
        backends: dict[str, int] = {}
        filters = []
        for record in performance["files"]:
            info = record["flattening"]
            label = f"{literal(info['requested'])} → [stat.value]{literal(info['selected'])}[/]"
            if info.get("reason"):
                label += f" ({literal(info['reason'])})"
            backends[label] = backends.get(label, 0) + 1
            filters.extend(record["prefilter"])
        summary_table.add_row("  Flattening", ", ".join(backends) or "unused")
        applied = sum(item.get("applied_queries", 0) for item in filters)
        eligible = sum(item.get("eligible_queries", 0) for item in filters)
        broad = sum(item.get("broad_bypasses", 0) for item in filters)
        reasons = sorted({item["reason"] for item in filters if item.get("reason")}
                         | {reason for item in filters for reason in item.get("skipped_columns", {}).values()})
        summary_table.add_row("  Literal filter", f"[stat.value]{applied:,}[/] queries filtered / "
                              f"[stat.value]{eligible:,}[/] eligible, [stat.value]{broad:,}[/] broad bypasses")
        if reasons:
            summary_table.add_row("", "[dim]" + "; ".join(reasons) + "[/]")
        executor = performance["settings"]["executor_selected"]
        summary_table.add_row("  Executor", f"[stat.value]{literal(executor)}[/]")

    if processing_time > 0 and total_events > 0:
        throughput = total_events / processing_time
        summary_table.add_row("↗ Throughput", f"[green]{throughput:,.0f}[/] events/s")

    # Workers (if parallel)
    if workers_used > 1:
        summary_table.add_row("⋈ Workers", f"[stat.value]{workers_used:,}[/]")

    # Memory
    if peak_memory > 0:
        mem_str = memory_tracker.format_memory(peak_memory)
        memory_label = "▥ Sampled peak RSS" if performance else "▥ Peak memory"
        scope = " (process tree)" if memory_tracker.complete_scope else " (incomplete process tree)"
        summary_table.add_row(memory_label, f"[stat.value]{mem_str}[/]" + (scope if performance else ""))

    if event_filter_active or filtered_events:
        scanned = total_events + filtered_events + time_filtered_events
        fraction = f" ([cyan]{total_events / scanned:.1%}[/] of events passed the filters)" if scanned else ""
        summary_table.add_row("  Log source", f"{_summary_count(filtered_events)} events filtered out{fraction}")
    if time_filtered_events:
        summary_table.add_row("  Time range", f"{_summary_count(time_filtered_events)} events outside --after/--before")


# More outputs of one kind than this are counted rather than listed.
_REPORTS_LISTED = 3


def _report_rows(reports: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """One summary row per output, or one per kind when a run wrote many of them (a database per file)."""
    by_label: dict[str, list[str]] = {}
    for label, path in reports:
        by_label.setdefault(label, []).append(path)
    rows: list[tuple[str, str]] = []
    for label, paths in by_label.items():
        if len(paths) <= _REPORTS_LISTED:
            rows.extend((label, make_file_link(path)) for path in paths)
            continue
        folders = sorted({str(Path(path).parent) for path in paths})
        where = make_file_link(folders[0]) if len(folders) == 1 else f"{len(folders):,} folders"
        rows.append((label, f"{len(paths):,} files in {where}"))
    return rows


def _format_timeline_bound(microseconds: int, zone: Any) -> str:
    text = format_instant(microseconds, zone)
    head, offset = text[:19].replace("T", " "), text[26:]
    return f"{head}{'Z' if offset == '+00:00' else offset}"


def print_stats(
    memory_tracker: MemoryTracker,
    start_time: float,
    all_results: list[Any] | None = None,
    files_processed: int = 0,
    total_events: int = 0,
    workers_used: int = 1,
    filtered_events: int = 0,
    time_filtered_events: int = 0,
    event_filter_active: bool = False,
    total_rules: int = 0,
    outfile: str | None = None,
    performance: dict | None = None,
    timeline: tuple[str, TimelineStats, bool] | None = None,
    timeline_scope: str = DEFAULTS["timeline_scope"],
    timeline_incomplete_sources: list[str] | None = None,
    timeline_timezone: str = DEFAULTS["timezone"],
    reports: list[tuple[str, str]] | None = None,
    ruleset_load_failed: bool = False,
) -> None:
    """Print final execution statistics with a Rich summary dashboard.

    ``timeline`` is the destination, what was written and whether duplicates
    were kept.
    """
    processing_time = performance["wall_seconds"] if performance else time.time() - start_time
    duration = (f"{int(processing_time // 60)}m {int(processing_time % 60)}s"
                if processing_time >= 60 else f"{processing_time:.1f}s")
    status = performance["status"] if performance else "complete"
    color = {"complete": "green", "partial": "yellow", "interrupted": "yellow", "failed": "red"}[status]
    summary_table = Table.grid(padding=(0, 2), expand=True)
    summary_table.add_column(style="dim", no_wrap=True)
    summary_table.add_column(ratio=1, overflow="fold")
    summary_table.add_row("  Status", f"[bold {color}]Scan {status}[/]")
    if ruleset_load_failed:
        summary_table.add_row("", "[yellow]Could not load all requested rulesets[/]")
    failed_rules = sorted({title for record in (performance or {}).get("files", ())
                           for title in record.get("rule_errors", {})})
    if failed_rules:
        rule_names = ", ".join(literal(title) for title in failed_rules[:3])
        more = " …" if len(failed_rules) > 3 else ""
        summary_table.add_row("", f"[yellow]Could not evaluate {len(failed_rules):,} rule(s): {rule_names}{more}[/]")

    summary_table.add_row("◷ Duration", f"[time]{duration}[/]")
    summary_table.add_row("▤ Files", f"[stat.value]{files_processed:,}[/]" + (" selected" if status != "complete" else ""))
    summary_table.add_row("≡ Events", _summary_count(total_events))
    _add_run_metrics(summary_table, memory_tracker, processing_time, total_events, workers_used,
                     performance, filtered_events, time_filtered_events, event_filter_active)

    results = collapse_results_by_rule(all_results or [])
    severity_counts: Counter[str] = Counter()
    event_matches = correlation_alerts = 0
    for result in results:
        count = result.get("count", 0)
        severity_counts[result.get("rule_level", "unknown").lower()] += count
        if result.get("result_type") == "correlation":
            correlation_alerts += count
        else:
            event_matches += count

    if any(severity_counts.values()):
        summary_table.add_row("◎ Detections", make_detection_counter(severity_counts))
    elif not total_rules and timeline_scope == "all" and timeline is not None:
        summary_table.add_row("◎ Detections", "No rules evaluated")
    elif status == "complete":
        summary_table.add_row("◎ Detections", "No detections")
    else:
        summary_table.add_row("◎ Detections", "No matches reported before the scan ended")

    if total_rules:
        ratio = len(results) / total_rules
        percentage = "<0.1%" if 0 < ratio < 0.001 else f"{ratio:.1%}"
        filled = min(16, round(16 * ratio))
        bar = "█" * filled + "░" * (16 - filled)
        summary_table.add_row("◫ Coverage", f"[stat.value]{len(results):,}/{total_rules:,}[/] rules matched "
                              f"([cyan]{percentage}[/])  [dim]{bar}[/]")
    if event_matches or correlation_alerts:
        matched = []
        if event_matches:
            matched.append(f"{_summary_count(event_matches)} event {'match' if event_matches == 1 else 'matches'}")
        if correlation_alerts:
            matched.append(f"{_summary_count(correlation_alerts)} correlation {'alert' if correlation_alerts == 1 else 'alerts'}")
        rules = "rule" if len(results) == 1 else "rules"
        summary_table.add_row("∑ Matched", f"{' and '.join(matched)} across [stat.value]{len(results):,}[/] {rules}")

    if outfile:
        summary_table.add_row("↳ Detections file", make_file_link(outfile))
    for label, value in _report_rows(reports or ()):
        summary_table.add_row(f"↳ {label}", value)
    if timeline is not None:
        destination, written, kept = timeline
        where = "[file]stdout[/]" if destination == "-" else make_file_link(destination)
        timeline_rows = f"{_summary_count(written.rows)} rows → {where}"
        span = None
        if written.first_instant is not None and written.last_instant is not None:
            try:
                zone = resolve_timezone(timeline_timezone)
            except TimezoneError:
                zone = None
            span = (f"{_format_timeline_bound(written.first_instant, zone)} → "
                    f"{_format_timeline_bound(written.last_instant, zone)}")
        if timeline_scope == "all":
            summary_table.add_row("◷ Timeline", timeline_rows)
            if span is not None:
                summary_table.add_row("  Timeline span", f"[time]{span}[/]")
            summary_table.add_row("  Timeline events",
                                  f"{_summary_count(written.events)} source rows, "
                                  f"{_summary_count(written.matched_events)} with direct matches")
            summary_table.add_row("  Timeline matches",
                                  f"{_summary_count(written.direct_matches)} direct matches, "
                                  f"{_summary_count(written.correlations)} correlation rows")
            summary_table.add_row("  Timeline links",
                                  f"{_summary_count(written.unlinked)} unlinked results, "
                                  f"{_summary_count(written.unresolved)} unresolved evidence references")
            summary_table.add_row("  Timeline times", f"{_summary_count(written.unparsed)} without a parseable time, listed last")
            if performance and performance["status"] in ("interrupted", "partial"):
                causes = [cause for cause, present in (
                    ("inputs read in part", timeline_incomplete_sources), ("rule errors", failed_rules),
                    ("rulesets not loaded", ruleset_load_failed)) if present]
                reason = ("interrupted" if performance["status"] == "interrupted"
                          else ", ".join(causes) or "incomplete inputs or rule evaluation")
                summary_table.add_row("  Timeline status", f"[yellow]Partial ({reason})[/]")
                sources = timeline_incomplete_sources or []
                names = Counter(Path(source).name for source in sources)
                for source in sources:
                    name = Path(source).name
                    summary_table.add_row("", make_file_link(source, name if names[name] == 1 else source))
        else:
            notes = ["duplicates kept" if kept else f"{_summary_count(written.duplicates)} duplicate(s) dropped"]
            if written.unparsed:
                notes.append(f"{_summary_count(written.unparsed)} without a parseable time, listed last")
            summary_table.add_row("◷ Timeline", f"{timeline_rows} ({'; '.join(notes)})")
            if span is not None:
                summary_table.add_row("  Timeline span", f"[time]{span}[/]")

    print_section("Results")
    console.print(Panel(summary_table, title="[bold cyan]Summary[/]", border_style="dim cyan", padding=(0, 1)))

    if attack_panel := build_attack_summary(results):
        console.print(attack_panel)

################################################################
# PROCESSING DISPATCH
################################################################
def _package_copy_splits(args: argparse.Namespace) -> bool:
    """Whether --package may copy a working database with several processes.

    Other processes can read only a database file, so only --working-db disk
    lets the copy split; -w and --no-parallel then still bound it.
    """
    return bool(getattr(args, "package", False)) and getattr(args, "working_db", None) == "disk"


def _warn_ignored_db_flags(
    args: argparse.Namespace, logger: logging.Logger
) -> None:
    """Warn when CLI flags incompatible with DB input mode were supplied."""
    ignored: list[str] = []
    if args.unified_db:
        ignored.append("--unified-db")
    if getattr(args, 'no_auto_mode', False):
        ignored.append("--no-auto-mode")
    if getattr(args, 'no_parallel', False) and not _package_copy_splits(args):
        ignored.append("--no-parallel")
    if getattr(args, 'add_index', None):
        ignored.append("--add-index")
    if getattr(args, 'remove_index', None):
        ignored.append("--remove-index")
    if getattr(args, 'keepflat', False):
        ignored.append("--keepflat")
    if getattr(args, 'dbfile', None):
        ignored.append("--dbfile")
    if getattr(args, 'strict', False):
        ignored.append("--strict")
    # A password taken from the environment was not asked for on this run,
    # so it is not reported as an ignored flag.
    if getattr(args, 'archive_password', None):
        channel = getattr(args, "archive_unlock_channel", "argv")
        if channel == "argv":
            ignored.append("--archive-password")
        elif channel == "prompt":
            ignored.append("--ask-archive-password")
    if getattr(args, 'no_event_filter', False):
        ignored.append("--no-event-filter")
    if getattr(args, 'logs_encoding', None):
        ignored.append("--logs-encoding")
    # Time filtering happens during ingestion, which DB input skips entirely.
    # --timefield is not listed: it still drives templates and correlation SQL.
    if getattr(args, 'after', None) not in (None, DEFAULTS['after']):
        ignored.append("--after")
    if getattr(args, 'before', None) not in (None, DEFAULTS['before']):
        ignored.append("--before")
    if ignored:
        logger.warning(
            f"[yellow]DB input mode: the following flags have no effect and will be "
            f"ignored: {', '.join(ignored)}[/]"
        )


def _correlation_rule_count(rulesets: list[dict[str, Any]]) -> int:
    return sum(1 for rule in rulesets if rule.get("correlation"))


def _warn_correlations_across_databases(count: int, databases: int, logger: logging.Logger) -> None:
    if count and databases > 1:
        logger.warning(
            f"[yellow]   [!] Each of the {databases} databases is analysed on its own: the "
            f"{count} correlation rule(s) do not see events across databases[/]"
        )


def _warn_empty_value_rules(
    field_config: dict[str, Any] | None,
    rulesets: list[dict[str, Any]],
    config_path: str | Path,
    logger: logging.Logger,
) -> None:
    """Name the rules a config that drops empty strings keeps from matching."""
    if field_config is None or "" not in (field_config.get("useless") or ()):
        return
    titles = [
        str(rule.get("title", rule.get("id", "?")))
        for rule in rulesets
        if not (rule.get("correlation") or rule.get("result_type") == "correlation")
        and any(
            isinstance(query, str) and empty_value_columns(query)
            for query in rule.get("rule") or ()
        )
    ]
    if not titles:
        return
    examples = ", ".join(literal(title) for title in titles[:3])
    if len(titles) > 3:
        # The console never shows debug lines, so the full list is only in the log file.
        examples += f" (--debug writes all {len(titles)} to the log file)"
    logger.warning(
        f"[yellow]   [!] {literal(config_path)} drops empty values (\"\" under useless): "
        f"{len(titles)} rule(s) test a field for '' or with |exists and may evaluate empty "
        f"fields differently than written (a test for '' or |exists cannot match one, a filter "
        f"on '' stops excluding it), e.g. {examples}. Remove \"\" from useless to evaluate them "
        f"as written[/]"
    )
    logger.debug(f"Rules defeated by dropping empty values: {literal(', '.join(titles))}")


def _template_outputs(args: argparse.Namespace) -> list[str]:
    """Every -T path, including the ones --timesketch and --navigator-output add."""
    return [output for spec in args.templateOutput or () for output in spec]


def _run_processing(
    ctx: ProcessingContext,
    args: argparse.Namespace,
    logger: logging.Logger,
) -> tuple[Any, Any, list[Path] | None, float]:
    """Run the main processing pipeline and return all state needed by main().

    Returns:
        (zircolite_core, all_results, log_list, phase_setup_end)
    """
    zircolite_core = None
    log_list = None
    all_results = []

    # Load field mappings config early (needed for auto-detection), reusing any
    # copy already read during early timestamp detection in _main().
    field_mappings_config = ctx.raw_config
    if not args.db_input and field_mappings_config is None:
        from zircolite.utils import load_field_mappings
        try:
            field_mappings_config = load_field_mappings(args.config, logger=logger)
            ctx.raw_config = field_mappings_config
        except Exception:
            field_mappings_config = None

    phase_setup_end = time.perf_counter()

    correlations = _correlation_rule_count(ctx.rulesets)

    # ----- DB input mode (explicit -D) -----
    if args.db_input:
        _warn_ignored_db_flags(args, logger)
        db_files = expand_db_path(Path(args.evtx), args, logger)
        check_output_paths(_template_outputs(args), db_files, "Template output")
        check_output_paths(_timeline_outputs(args), db_files, "Timeline")
        if ctx.timeline_spool is not None and ctx.timeline_spool.scope == "all":
            ctx.timeline_spool.source_ranks = rank_sources(str(f) for f in db_files)
        _warn_correlations_across_databases(correlations, len(db_files), logger)
        ctx.parent_metrics.data["seconds"]["setup"] += time.perf_counter() - phase_setup_end
        zircolite_core, all_results = process_db_input(ctx, args, file_list=db_files)
        # Report the databases actually scanned, not a hardcoded 1
        return zircolite_core, all_results, db_files, phase_setup_end

    # ----- File input mode -----
    check_if_exists(
        args.config,
        "[red]    [-] Cannot find mapping file, you can get the default one here : "
        "https://github.com/wagga40/Zircolite/blob/master/config/config.yaml [/]",
        logger,
    )

    # The extension in force before auto-detection may run. Reading the
    # registry rather than assuming EVTX keeps an explicit format flag from
    # looking like a change and triggering a needless second directory walk.
    original_ext = args.fileext or _format_flag_extension(args)
    fileext_from_cli = _fileext_is_explicit(args)
    file_list = discover_files(args, logger)
    log_list = file_list

    # Auto-detect log type
    if not is_quiet() and not _has_explicit_format_flag(args):
        with console.status("[bold cyan]Auto-detecting log type...", spinner="dots"):
            input_type = auto_detect_log_type(file_list, args, logger, field_mappings_config)
    else:
        input_type = auto_detect_log_type(file_list, args, logger, field_mappings_config)

    # Re-discover files if auto-detection changed the expected extension.
    # Only when the extension was auto-derived: an explicit --fileext wins.
    if Path(args.evtx).is_dir() and not args.file_pattern and not fileext_from_cli:
        new_ext = _format_flag_extension(args)
        if new_ext != original_ext:
            args.fileext = new_ext
            old_count = len(file_list)
            file_list = discover_files(args, logger)
            log_list = file_list
            if len(file_list) != old_count:
                logger.info(
                    f"[+] Re-discovered [yellow]{len(file_list)}[/] file(s) "
                    f"for input format '{input_type}'"
                )

    check_output_paths(_template_outputs(args), file_list, "Template output")
    check_output_paths(_timeline_outputs(args), file_list, "Timeline")
    if ctx.timeline_spool is not None and ctx.timeline_spool.scope == "all":
        ctx.timeline_spool.source_ranks = rank_sources(str(f) for f in file_list)
    ctx.time_field = args.timefield
    # Auto-detection may have chosen the time field after the spools were opened.
    for spool in (ctx.package_spool, ctx.timeline_spool, ctx.export_spool):
        if spool is not None:
            spool.time_field = ctx.time_field

    # DB input mode (auto-detected SQLite file)
    if args.db_input:
        _warn_ignored_db_flags(args, logger)
        _warn_correlations_across_databases(correlations, len(file_list), logger)
        ctx.parent_metrics.data["seconds"]["setup"] += time.perf_counter() - phase_setup_end
        zircolite_core, all_results = process_db_input(ctx, args, file_list=file_list)
        return zircolite_core, all_results, log_list, phase_setup_end

    # Only now is a SQLite file known for what it is: its values were stored by
    # the run that built it, so useless never applied to them.
    _warn_empty_value_rules(field_mappings_config, ctx.rulesets, args.config, logger)
    if field_mappings_config and needs_fulltext(ctx.rulesets):
        reserved = reserved_name_users(field_mappings_config)
        if reserved:
            quit_on_error(
                f"[red]    [-] {FULLTEXT_FIELD} is reserved for keyword search, which the loaded rules use: "
                f"rename it in {literal(args.config)} ({literal('; '.join(reserved))})[/]",
                logger,
            )

    ctx.slice_chunks = _slice_chunks(args, input_type, file_list)

    # Auto-select processing mode
    use_parallel = False
    parallel_workers = 1
    stats: dict[str, Any] = {}

    # Flags whose contract needs one file at a time. --strict has to abort the
    # whole run on a parse error, but a worker exception can only be logged and
    # counted, so in parallel the flag would quietly do nothing.
    # --profile-rules times rules against one database at a time.
    sequential_reasons = [
        flag
        for flag, enabled in (
            ("--strict", getattr(args, 'strict', False)),
            ("--profile-rules", getattr(args, 'profile_rules', False)),
        )
        if enabled
    ]
    force_sequential = bool(sequential_reasons)

    # Workers are counted, and a run found too big for them or not, by what
    # they are handed: slices wherever a file is cut, so the plan comes first.
    # Only processes read slices side by side: threads would queue on the GIL.
    work_list: list[Any] | None = None
    has_slices = False
    requested_executor = getattr(args, "executor", "thread")
    if (not args.unified_db and not getattr(args, "no_parallel", False) and not force_sequential
            and (requested_executor == "process" or (requested_executor == "auto" and not args.no_auto_mode))):
        planned = plan_work_items(ctx, input_type, file_list)
        work_list = planned
        has_slices = len(planned) > len(file_list)
    sliced: dict[str, Any] = {"work_items": work_list} if has_slices else {}

    # A correlation only sees the events of its database, and per-file and
    # parallel modes give every file a database of its own.
    unified_for_correlations = False
    if correlations and len(file_list) > 1 and not args.unified_db:
        if args.no_auto_mode:
            logger.warning(
                f"[yellow]   [!] --no-auto-mode keeps one database per file, so the {correlations} "
                "correlation rule(s) see one file at a time: add --unified-db to correlate across files[/]"
            )
        else:
            args.unified_db = unified_for_correlations = True
            ignored = [
                flag for flag, applies in (
                    ("--executor process", getattr(args, "executor", None) == "process" and _is_explicit(args, "executor")),
                    ("--parallel-workers",
                     _is_explicit(args, "parallel_workers") and not _package_copy_splits(args)),
                ) if applies
            ]
            if ignored:
                logger.warning(
                    f"[yellow]   [!] {' and '.join(ignored)} ignored: correlation rules need "
                    "every file in one database[/]"
                )

    if not args.no_auto_mode and not args.unified_db:
        recommended_mode, reason, stats = analyze_files_and_recommend_mode(
            file_list, getattr(args, "executor", "thread"),
            auto_mode=True, max_workers=getattr(args, "parallel_workers", None), **sliced,
        )
        forced_workers = getattr(args, 'parallel_workers', None)
        print_mode_recommendation(
            recommended_mode, reason, stats,
            show_parallel=True, forced_workers=forced_workers,
        )
        if recommended_mode == 'unified' and getattr(args, 'executor', 'thread') != 'process':
            args.unified_db = True
        if not args.unified_db and not getattr(args, 'no_parallel', False) and not force_sequential:
            if stats.get('parallel_recommended', False):
                use_parallel = True
                parallel_workers = stats.get('parallel_workers', 1)
            elif forced_workers and forced_workers > 1 and (len(file_list) > 1 or has_slices):
                use_parallel = True
                parallel_workers = forced_workers
    elif args.unified_db:
        reason = (
            f"{correlations} correlation rule(s) need every file in one database"
            if unified_for_correlations else "forced"
        )
        logger.info(f"[+] [cyan]Database mode:[/] [green]UNIFIED[/] ({reason})")
        logger.info("")
    else:
        if not getattr(args, 'no_parallel', False) and not force_sequential and (len(file_list) > 1 or has_slices):
            _, _, stats = analyze_files_and_recommend_mode(
                file_list, getattr(args, "executor", "thread"),
                auto_mode=False, max_workers=getattr(args, "parallel_workers", None), **sliced,
            )
            forced_workers = getattr(args, 'parallel_workers', None)
            if stats.get('parallel_recommended', False):
                use_parallel = True
                parallel_workers = stats.get('parallel_workers', 1)
            elif forced_workers and forced_workers > 1:
                # An explicit worker count is a deliberate override, exactly as
                # in the auto-mode branch above
                use_parallel = True
                parallel_workers = forced_workers

    if force_sequential and len(file_list) > 1:
        logger.info(
            f"[+] [cyan]Sequential mode:[/] {' and '.join(sequential_reasons)} "
            "requires one file at a time (parallel disabled)."
        )
    if getattr(args, 'profile_rules', False):
        if args.unified_db:
            logger.info(
                "[+] [cyan]Note:[/] --profile-rules with --unified-db reports per-rule "
                "timings against the combined dataset, not per-file breakdowns."
            )
        logger.info("")

    # Streaming processing (single-pass pipeline)
    if (getattr(args, 'executor', 'thread') == 'process' and (len(file_list) > 1 or has_slices)
            and not args.unified_db and not args.no_parallel and not force_sequential):
        use_parallel = True
    if has_slices and not (use_parallel and stats.get("executor") == "process"):
        # No process pool for these slices: a single file is read whole, and
        # threads plan their own.
        work_list = None
        has_slices = False
        use_parallel = use_parallel and len(file_list) > 1
    if use_parallel:
        # The workload analysis sized its worker count for this executor.
        args.executor, executor_reason = stats["executor"], stats["executor_reason"]
        logger.info(f"[+] Executor: {args.executor} ({executor_reason})")
    elif getattr(args, "executor", "thread") == "auto":
        args.executor = "thread"
    if args.executor == "thread" and args.slice_size == "auto" and ctx.slice_chunks != SLICE_CHUNKS:
        # Smaller slices are for a pool of processes: threads take them one
        # after another, and each one more only costs.
        ctx.slice_chunks = SLICE_CHUNKS
        work_list = None
    extractor = create_extractor(args, logger, input_type)

    if use_parallel and len(file_list) > 1 and getattr(args, "dbfile", None):
        logger.error(
            "[red]    [-] Saving the database to a file (--dbfile) is not supported when "
            "processing multiple files in parallel. Use --unified-db to get a single "
            "database file, or disable parallel with --no-parallel to save one database per file.[/]"
        )
        sys.exit(2)

    ctx.parent_metrics.data["seconds"]["setup"] += time.perf_counter() - phase_setup_end
    if use_parallel and not args.unified_db and (len(file_list) > 1 or has_slices):
        zircolite_core, all_results = process_parallel_streaming(
            ctx, file_list, input_type, extractor, args, parallel_workers, work_list=work_list
        )
    elif args.unified_db:
        zircolite_core, all_results = process_unified_streaming(
            ctx, file_list, input_type, extractor, args
        )
    else:
        zircolite_core, all_results = process_perfile_streaming(
            ctx, file_list, input_type, extractor, args
        )

    return zircolite_core, all_results, log_list, phase_setup_end


def _normalize_and_validate_rule_selection(args: argparse.Namespace) -> None:
    """Flatten and validate CLI/YAML rule-selection filters, exiting 2 on invalid values."""
    if args.rulefilter:
        args.rulefilter = [item for sublist in args.rulefilter for item in sublist]
    if args.rulefilter and "" in args.rulefilter:
        print_error_panel(
            "Invalid Rule Filter",
            "An empty --rulefilter (or rules.filters entry) is part of every title, "
            "so it would remove every rule.",
            "Give the text of the titles to skip, e.g. -R 'Noisy Rule'",
        )
        sys.exit(2)
    for dest in ("rule_status", "include_tag", "exclude_tag"):
        setattr(args, dest, flatten_groups(getattr(args, dest)) or None)
    tag_problems = [
        problem for tag in (args.include_tag or []) + (args.exclude_tag or [])
        if (problem := tag_problem(tag))
    ]
    if tag_problems:
        print_error_panel(
            "Invalid Rule Selection",
            literal("; ".join(tag_problems)),
            "Give whole tags, each as its own value, e.g. --include-tag attack.execution attack.t1059",
        )
        sys.exit(2)


def _bundled_ruleset_paths() -> tuple[Path, list[Path]]:
    """Locate the bundled ``rules/`` directory and its JSON rulesets for cache seeding."""
    local = Path("rules")
    if local.is_dir():
        local_rules = sorted(local.rglob("rules_*.json"))
        if local_rules:
            return local, local_rules
    shipped = bundled_path("rules")
    return shipped, (sorted(shipped.rglob("rules_*.json")) if shipped.is_dir() else [])


def _seed_after_update(rules_dir: Path, *, strict: bool, logger: logging.Logger) -> int:
    """Seed the rule analysis cache from ``rules_dir`` after ``-U`` succeeds."""
    from zircolite import analysis_cache

    if analysis_cache.default_directory() is None:
        if strict:
            logger.error("[red]    [-] Cannot build rule analysis cache: ZIRCOLITE_NO_CACHE is set[/]")
            return 1
        logger.debug("Skipping rule analysis cache seeding: ZIRCOLITE_NO_CACHE is set")
        return 0

    rulesets = sorted(rules_dir.rglob("rules_*.json"))
    if not rulesets:
        if strict:
            logger.error(f"[red]    [-] No rules_*.json rulesets found in {literal(rules_dir)}[/]")
            return 1
        return 0

    try:
        status = (
            console.status("[bold cyan]Building rule analysis cache...", spinner="dots")
            if not is_quiet() else nullcontext()
        )
        with status:
            cache_path = analysis_cache.seed(rulesets)
    except (ValueError, OSError) as exc:
        if strict:
            logger.error(f"[red]    [-] Cannot build rule analysis cache: {literal(exc)}[/]")
            return 1
        logger.warning(f"[yellow]    [!] Could not update rule analysis cache: {literal(exc)}[/]")
        return 0

    logger.info(
        f"[+] Rule analysis cache ready ({len(rulesets)} ruleset{'s' if len(rulesets) != 1 else ''}): "
        f"{make_file_link(str(cache_path))}"
    )
    return 0


def _run_build_rule_cache(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Pre-generate the rule SQL analysis cache for bundled or explicit rulesets."""
    from zircolite import analysis_cache
    from zircolite.rules import RulesetHandler, UnknownPipelineError

    if analysis_cache.default_directory() is None:
        logger.error("[red]    [-] Cannot build rule analysis cache: ZIRCOLITE_NO_CACHE is set[/]")
        return 1

    if args.ruleset:
        flattened = [item for sublist in args.ruleset for item in sublist]
        resolved_rulesets = [resolve_shipped_ruleset(item) for item in flattened]
        _normalize_and_validate_rule_selection(args)
        ruleset_config = RulesetConfig(
            ruleset=resolved_rulesets,
            pipeline=args.pipeline,
            save_ruleset=False,
            time_field=args.timefield,
            timestamp_format=args.timestamp_format,
            min_level=args.min_level,
            rule_filters=args.rulefilter,
            statuses=args.rule_status,
            include_tags=args.include_tag,
            exclude_tags=args.exclude_tag,
        )
        try:
            status = (
                console.status("[bold cyan]Loading rulesets and building rule analysis cache...", spinner="dots")
                if not is_quiet() else nullcontext()
            )
            with status:
                rulesets_manager = RulesetHandler(
                    ruleset_config, logger=logger, prepare_execution=False,
                )
                if rulesets_manager.ruleset_load_failed or not rulesets_manager.rulesets:
                    logger.error(
                        "[red]    [-] Cannot build rule analysis cache: "
                        "ruleset loading failed or matched no rules[/]"
                    )
                    return 1
                cache_path = analysis_cache.seed_rules(rulesets_manager.rulesets)
        except UnknownPipelineError as exc:
            print_error_panel(
                "Unknown Pipeline",
                literal(exc),
                f"List installed pipelines with '--pipeline-list'. {literal(exc.hint)}.",
            )
            return 2
        except (ValueError, OSError) as exc:
            logger.error(f"[red]    [-] Cannot build rule analysis cache: {literal(exc)}[/]")
            return 1
        count = len(rulesets_manager.rulesets)
        logger.info(
            f"[+] Rule analysis cache ready ({count} rule{'s' if count != 1 else ''}): "
            f"{make_file_link(str(cache_path))}"
        )
        return 0

    rules_dir, rulesets = _bundled_ruleset_paths()
    if not rulesets:
        logger.error(f"[red]    [-] No rules_*.json rulesets found in {literal(rules_dir)}[/]")
        return 1
    if rules_dir == Path("rules"):
        _announce_local_default("rules", ("rules",), "pass -r", logger)
    try:
        status = (
            console.status("[bold cyan]Building rule analysis cache...", spinner="dots")
            if not is_quiet() else nullcontext()
        )
        with status:
            cache_path = analysis_cache.seed(rulesets)
    except (ValueError, OSError) as exc:
        logger.error(f"[red]    [-] Cannot build rule analysis cache: {literal(exc)}[/]")
        return 1
    logger.info(
        f"[+] Rule analysis cache ready ({len(rulesets)} ruleset{'s' if len(rulesets) != 1 else ''}): "
        f"{make_file_link(str(cache_path))}"
    )
    return 0


################################################################
# MAIN
################################################################
def main() -> None:
    # PyInstaller workers re-enter the executable; divert them before argparse.
    from multiprocessing import freeze_support
    freeze_support()
    started = time.perf_counter()
    tracker_holder: list[MemoryTracker] = []
    try:
        _main(tracker_holder, started)
    finally:
        if tracker_holder:
            tracker_holder[0].stop()
        if "zircolite.prefilter" in sys.modules:
            from zircolite.prefilter import clear_prepared_rules

            clear_prepared_rules()


def _main(tracker_holder: list[MemoryTracker], start_time: float) -> None:
    version = __version__
    args = parse_arguments()
    timeline_flags = _timeline_flags_given(args)

    install_signal_handler()

    # Handle generate-config before logging setup
    if args.generate_config:
        try:
            create_default_config_file(args.generate_config)
        except (FileExistsError, OSError) as e:
            print_error_panel(
                "Cannot Write Configuration",
                literal(e),
                "Choose a different path or remove the existing file.",
            )
            sys.exit(2)
        sys.exit(0)

    # Set up quiet mode before any output
    if args.quiet:
        set_quiet_mode(True)

    # Handle --version before touching any log file so read-only CWDs never
    # fail and -q still prints the requested version line to stdout.
    if args.version:
        print_banner(version)
        print(f"Zircolite - v{version}")
        sys.exit(0)

    # Init logging. A YAML config can set debug/log_file/no_output, and those
    # have to be known before the logger exists
    logfile_from_cli = args.logfile is not None
    read_only_info = bool(
        args.transform_list or args.pipeline_list or (args.build_rule_cache and not args.update_rules)
    )
    resolve_logging_args(args)
    if args.timeline == "-":
        send_console_to_stderr()
    if args.nolog or (read_only_info and not logfile_from_cli):
        args.logfile = None
    try:
        logger = init_logger(args.debug, args.logfile)
    except OSError as exc:
        print_error_panel(
            "Cannot Open Log File",
            f"Cannot open log file {literal(args.logfile)}: {literal(exc)}",
            "Choose a writable path with -l <path>, or disable the log file with -n / --no-log.",
        )
        sys.exit(2)

    # In quiet mode, suppress INFO-level console output (file handler keeps everything)
    if args.quiet:
        for handler in logger.handlers:
            if isinstance(handler, RichHandler):
                handler.setLevel(logging.WARNING)

    # Print Rich banner (single source of truth from console module)
    print_banner(version)

    memory_tracker = MemoryTracker(logger=logger)
    tracker_holder.append(memory_tracker)

    if args.update_rules:
        from zircolite.rules import RulesUpdater

        updater = RulesUpdater(logger=logger)
        logger.info(f"[+] Updating rules in {make_file_link(str(updater.rules_dir))}")
        # A failed update must fail the command: an image build that runs -U
        # would otherwise ship the rulesets it already had.
        if not updater.run():
            sys.exit(1)
        sys.exit(_seed_after_update(
            Path(updater.rules_dir), strict=bool(args.build_rule_cache), logger=logger,
        ))

    if args.build_rule_cache:
        args = resolve_run_config(args, logger)
        sys.exit(_run_build_rule_cache(args, logger))

    print_section("Setup")
    args.config = _resolve_config_path(args.config, getattr(args, "_config_given", False), "pass -c", logger)

    if args.transform_list:
        sys.exit(0 if _print_transform_categories(args.config, logger) else 1)

    # Resolve CLI arguments against the YAML configuration file, if any. This
    # also applies the built-in defaults, so it must run even without -Y.
    args = resolve_run_config(args, logger)
    if args.package_explore_index:
        args.package = True
    resolve_archive_password(args, logger)

    # Apply --timesketch shortcut
    if getattr(args, 'timesketch', False):
        rand_4 = ''.join(random.SystemRandom().choice(string.ascii_uppercase + string.digits) for _ in range(4))
        out_name = f"timesketch-{rand_4}.jsonl"
        if args.template is None:
            args.template = []
        if args.templateOutput is None:
            args.templateOutput = []
        _announce_local_default("templates/exportForTimesketch.tmpl",
                                ("templates", "exportForTimesketch.tmpl"), "use -t/-T", logger)
        args.template.append([resolve_default_path(
            "templates/exportForTimesketch.tmpl", "templates", "exportForTimesketch.tmpl"
        )])
        args.templateOutput.append([out_name])

    # Apply --navigator-output shortcut
    if getattr(args, 'navigator_output', None) is not None:
        rand_4 = ''.join(random.SystemRandom().choice(string.ascii_uppercase + string.digits) for _ in range(4))
        nav_out = args.navigator_output or f"navigator-{rand_4}.json"
        if args.template is None:
            args.template = []
        if args.templateOutput is None:
            args.templateOutput = []
        _announce_local_default("templates/exportForAttackNavigator.tmpl",
                                ("templates", "exportForAttackNavigator.tmpl"), "use -t/-T", logger)
        args.template.append([resolve_default_path(
            "templates/exportForAttackNavigator.tmpl", "templates", "exportForAttackNavigator.tmpl"
        )])
        args.templateOutput.append([nav_out])

    # --pipeline-list exits once the pipelines are listed, before any timeline exists.
    timeline_choice = None if args.pipeline_list else _check_timeline_options(args, timeline_flags, logger)
    all_timeline = timeline_choice is not None and args.timeline_scope == "all"

    # Handle rulesets
    if args.ruleset:
        flattened = [item for sublist in args.ruleset for item in sublist]
        args.ruleset = [resolve_shipped_ruleset(item) for item in flattened]
    else:
        _announce_local_default("rules/rules_windows_merged.json",
                                ("rules", "rules_windows_merged.json"), "pass -r", logger)
        args.ruleset = [
            resolve_default_path(
                "rules/rules_windows_merged.json",
                "rules", "rules_windows_merged.json",
            )
        ]

    # Fail-fast validations run before LogTypeDetector and RulesetHandler so
    # trivial flag errors do not pay for log probing or Sigma conversion.
    is_test_rules = bool(getattr(args, "test_rules", None))
    events_after: time.struct_time | None = None
    events_before: time.struct_time | None = None
    ready_for_templating = False
    if not args.pipeline_list:
        if not is_test_rules and not args.evtx:
            print_error_panel(
                "Missing Input",
                "No events source path provided.",
                "Use '-e <PATH TO LOGS>' or '--events <PATH TO LOGS>'"
            )
            sys.exit(2)
        if args.csv and len(args.ruleset) > 1:
            csv_source = (
                "the configuration file (output.format: csv)"
                if getattr(args, '_csv_from_yaml', False)
                else "--csv"
            )
            print_error_panel(
                "Invalid Configuration",
                "CSV output is not supported with multiple rulesets.",
                f"CSV output was enabled via {literal(csv_source)}. Use a single ruleset for CSV output."
            )
            sys.exit(2)

        # Only when CSV is actually being written: a delimiter set in a config file
        # otherwise aborted an unrelated JSON run over a value nothing would read.
        if args.csv and len(args.csv_delimiter) != 1:
            # csv.DictWriter would raise mid-run, after the output file was opened
            # and truncated, leaving a zero-byte CSV and a bare traceback
            print_error_panel(
                "Invalid Configuration",
                f"The CSV delimiter must be exactly one character (got {literal(repr(args.csv_delimiter))}).",
                "Use a single character, e.g. --csv-delimiter ';'"
            )
            sys.exit(2)

        # "All" already includes every category, so passing both means one of them
        # was going to be ignored. Silently is the wrong way to do that.
        if args.all_transforms and args.transform_categories:
            print_error_panel(
                "Invalid Configuration",
                "--all-transforms and --transform-category cannot be combined: "
                "--all-transforms already enables every category.",
                "Drop one of the two."
            )
            sys.exit(2)

        _normalize_and_validate_rule_selection(args)

        logger.info("[+] Checking prerequisites")

        from zircolite.config import ProcessingConfig

        try:
            processing_options = ProcessingConfig(**{
                name: getattr(args, name) for name in (
                    "working_db", "working_db_dir", "sqlite_cache_mib",
                    "flatten_backend", "rule_prefilter",
                )
            })
            if processing_options.flatten_backend == "cython":
                from zircolite.streaming import select_flatten_kernel

                select_flatten_kernel("cython")
        except (ValueError, RuntimeError, OSError) as exc:
            quit_on_error(f"[red]    [-] {literal(exc)}[/]", logger)

        if not is_test_rules:
            # Parse timestamps
            for flag, value in (('--after', args.after), ('--before', args.before)):
                try:
                    time.strptime(value, '%Y-%m-%dT%H:%M:%S')
                except Exception:
                    quit_on_error(
                        f"[red]    [-] Wrong timestamp format for {flag}: '{literal(value)}'. Expected 'YYYY-MM-DDTHH:MM:SS'[/]",
                        logger,
                    )
            events_after = time.strptime(args.after, '%Y-%m-%dT%H:%M:%S')
            events_before = time.strptime(args.before, '%Y-%m-%dT%H:%M:%S')
            if events_after >= events_before:
                quit_on_error(
                    f"[red]    [-] --after '{literal(args.after)}' must be earlier than --before '{literal(args.before)}'[/]",
                    logger,
                )

            # Check templates
            if args.template is None and args.templateOutput is not None:
                quit_on_error(
                    "[red]    [-] --templateOutput requires --template (-t) to be set[/]",
                    logger,
                )
            if args.template is not None:
                # A relative templates/... path has to resolve from the install as well,
                # so a -t or a YAML config written once works from any directory.
                args.template = [
                    [resolve_shipped_template(entry) for entry in template]
                    for template in args.template
                ]
                if args.csv:
                    quit_on_error("[red]    [-] You cannot use templates in CSV mode[/]", logger)
                if args.templateOutput is None or len(args.template) != len(args.templateOutput):
                    n_tmpl = len(args.template)
                    n_out = len(args.templateOutput) if args.templateOutput else 0
                    quit_on_error(f"[red]    [-] Number of --templateOutput values ({n_out}) must match --template count ({n_tmpl})[/]", logger)
                for template in args.template:
                    if len(template) > 1:
                        quit_on_error(
                            f"[red]    [-] Only one template per -t/--template flag is supported (got: {literal(' '.join(template))})[/]",
                            logger,
                        )
                    check_if_exists(
                        template[0],
                        f"[red]    [-] Cannot find template: {literal(template[0])}. Default templates are available here: https://github.com/wagga40/Zircolite/tree/master/templates[/]",
                        logger,
                    )
                for output_spec in args.templateOutput:
                    if len(output_spec) > 1:
                        quit_on_error(
                            f"[red]    [-] Only one output file per -T/--templateOutput flag is supported (got: {literal(' '.join(output_spec))})[/]",
                            logger,
                        )
                ready_for_templating = True

            # --limit -1 disables the limit; any other non-positive value would silently
            # discard every detection (execute_ruleset drops results with count > limit)
            if args.limit == 0 or args.limit < -1:
                quit_on_error(
                    "[red]    [-] --limit must be a positive integer (or -1 to disable)[/]",
                    logger,
                )

            # CSV mode adjustments (the .csv output name is applied while resolving)
            if args.csv:
                ready_for_templating = False

            if args.dbfile and Path(args.dbfile).exists():
                print_error_panel(
                    "Database File Exists",
                    f"The database file '{literal(args.dbfile)}' already exists.",
                    "Remove the existing file or choose a different path with --dbfile."
                )
                sys.exit(2)

            _check_outputs_replace_nothing(args)
            if args.performance_json is not None:
                _check_named_output("performance report", "performance_json", args)
            # Database input never flattens, so it has no such file to place.
            if isinstance(args.keepflat, str) and not args.db_input:
                if args.keepflat == "-":
                    print_error_panel("Invalid Output Path", "The flattened events cannot go to standard output.",
                                      "Name a file, or use --keepflat alone for a generated name.")
                    sys.exit(2)
                _check_named_output("flattened events file", "keepflat", args)

    # Early timestamp detection: resolve the effective time field *before* ruleset
    # conversion so that correlation rule SQL references the correct column name.
    # The full auto_detect_log_type still runs later inside _run_processing for
    # format flags, file re-discovery, etc.; this only updates args.timefield.
    cached_field_mappings = None
    if (
        args.evtx
        and not args.pipeline_list
        and not is_test_rules
        and not _is_explicit(args, "timefield", "SystemTime")
        and not _has_explicit_format_flag(args)
        and Path(args.evtx).exists()
    ):
        try:
            from zircolite.utils import load_field_mappings
            cached_field_mappings = load_field_mappings(args.config, logger=logger)
        except Exception:
            cached_field_mappings = None
        _ts_fields = None
        if cached_field_mappings:
            _ts_cfg = cached_field_mappings.get("timestamp_detection", {})
            _ts_fields = _ts_cfg.get("detection_fields")
        _early_files = list(discover_files(args, logger))
        if _early_files:
            _detector = LogTypeDetector(
                logger=logger,
                timestamp_detection_fields=_ts_fields,
                archive_password=getattr(args, 'archive_password', None),
            )
            try:
                _detection = _detector.detect_batch(_early_files)
            except ValueError as e:
                # e.g. password-protected archive without --archive-password
                quit_on_error(f"[red]    [-] {literal(e)}[/]", logger)
            # Cache for auto_detect_log_type so detection does not run twice
            args._early_detection = _detection
            args._early_detection_files = _early_files
            if _detection.timestamp_field:
                args.timefield = _mapped_timestamp_field(
                    _detection.timestamp_field, cached_field_mappings,
                    raw=_detection.timestamp_field_is_raw, path=_detection.timestamp_field_path,
                )

    # Load rulesets (with spinner for visual feedback during pySigma conversion)
    logger.info("[+] Loading rulesets")
    ruleset_config = RulesetConfig(
        ruleset=args.ruleset,
        pipeline=args.pipeline,
        save_ruleset=args.save_ruleset,
        time_field=args.timefield,
        timestamp_format=args.timestamp_format,
        min_level=args.min_level,
        rule_filters=args.rulefilter,
        statuses=args.rule_status,
        include_tags=args.include_tag,
        exclude_tags=args.exclude_tag,
    )
    from zircolite import analysis_cache
    from zircolite.rules import RulesetHandler, UnknownPipelineError

    if not args.pipeline_list:
        analysis_cache.enable()
    try:
        with console.status("[bold cyan]Loading and converting rulesets...", spinner="dots") if not is_quiet() else nullcontext():
            rulesets_manager = RulesetHandler(ruleset_config, logger=logger, list_pipelines_only=args.pipeline_list,
                                             allow_empty_selection=all_timeline)
    except UnknownPipelineError as e:
        print_error_panel(
            "Unknown Pipeline",
            literal(e),
            f"List installed pipelines with '--pipeline-list'. {literal(e.hint)}.",
        )
        sys.exit(2)
    if args.pipeline_list:
        sys.exit(0)
    if _is_explicit(args, "timestamp_format") and not rulesets_manager.yaml_paths:
        logger.warning(
            "[yellow]   [!] --timestamp-format only applies to rules converted from native Sigma "
            "rulesets (YAML): compiled JSON rulesets keep the format they were converted with[/]"
        )

    # Nothing was going to be applied to the events. The empty result file this
    # would otherwise write is indistinguishable from a clean run that found
    # nothing, so anything reading the exit code calls a failed run a success.
    selection_flags = rulesets_manager.selection.flags()
    if not rulesets_manager.rulesets and not rulesets_manager.empty_selection_allowed:
        if rulesets_manager.loaded_rule_count and selection_flags:
            quit_on_error(
                f"[red]    [-] No rules to execute: [cyan]{', '.join(selection_flags)}[/] "
                f"left out all {rulesets_manager.loaded_rule_count} rule(s) loaded[/]",
                logger,
            )
        quit_on_error(
            "[red]    [-] No rules to execute: check the ruleset(s) given to "
            "[cyan]--ruleset[/][/]",
            logger,
        )

    # Handle --test-rules: validate rules against test cases and exit
    if is_test_rules:
        from zircolite.console import print_rule_test_results
        from zircolite.core import ZircoliteCore
        check_if_exists(args.test_rules, f"[red]    [-] Cannot find test file: {literal(args.test_rules)}[/]", logger)
        logger.info(f"[+] Running rule tests from: {make_file_link(args.test_rules)}")
        _test_core = ZircoliteCore(args.config, logger=logger)
        _test_core.load_ruleset_from_var(rulesets_manager.rulesets)
        try:
            test_results = _test_core.run_rule_tests(args.test_rules)
        except ValueError as e:
            _test_core.close()
            quit_on_error(f"[red]    [-] {literal(e)}[/]", logger)
        _test_core.close()
        print_section("Rule Testing")
        print_rule_test_results(test_results)
        # A test case naming a rule that is not in the ruleset never runs, so
        # treating it as a pass would hide typos in the test file from CI
        orphan_cases = [
            r for r in test_results
            if r.get('error') == 'no matching rule in ruleset'
        ]
        if orphan_cases:
            left_out = f" ({', '.join(selection_flags)} may have left them out)" if selection_flags else ""
            logger.error(
                f"[red]    [-] {len(orphan_cases)} test case(s) match no rule in "
                f"the ruleset: {', '.join(literal(r.get('title') or r.get('id') or '?') for r in orphan_cases[:5])}"
                f"{' ...' if len(orphan_cases) > 5 else ''}{left_out}[/]"
            )
        tests_failed = bool(orphan_cases) or any(
            r.get('tp_pass') is False or r.get('tn_pass') is False
            for r in test_results
        )
        sys.exit(1 if tests_failed else 0)

    template_sources = {}
    retain_results = False
    row_exports: dict[str, str] = {}
    if ready_for_templating:
        from zircolite.templates import TemplateEngine

        templates = TemplateEngine(TemplateConfig(template=args.template or []), logger=logger)
        retain_results = templates.needs_matches()
        template_sources = templates.sources
        row_exports = templates.row_exports()

    # Section separator before processing
    print_section("Processing")

    # The run timer already includes configuration and rule loading. Between
    # phase boundaries memory is sampled only for a report or a process pool.
    if args.performance_json is not None:
        memory_tracker.start()
    else:
        memory_tracker.sample()

    shared_rule_keys = rule_index(rulesets_manager.rulesets) if (args.package or timeline_choice) else None
    package_spool = (
        _prepare_package(args, rulesets_manager.rulesets, logger, rule_keys=shared_rule_keys)
        if args.package else None
    )
    timeline_spool = (
        _prepare_timeline(
            args, rulesets_manager.rulesets, *timeline_choice, logger, rule_keys=shared_rule_keys
        )
        if timeline_choice else None
    )
    export_spool = None
    if row_exports:
        # Opened last, so an earlier refusal leaves no spool behind.
        outputs = [output for spec, output_spec in zip(args.template or [], args.templateOutput or [], strict=False)
                   if spec[0] in row_exports for output in output_spec]
        export_spool = _prepare_exports(set(row_exports.values()), outputs, args.timefield, logger)

    # Handle event filter configuration
    active_event_filter = None
    if args.package:
        # The filter drops events no rule can match; a package explores them all.
        logger.info("[+] Event filtering disabled: --package keeps every event")
    elif all_timeline:
        logger.info("[+] Event filtering disabled: --timeline-scope all keeps every ingested event")
    elif not getattr(args, 'no_event_filter', False):
        active_event_filter = rulesets_manager.event_filter
    else:
        logger.info("[+] Event filtering disabled (--no-event-filter)")

    # Create processing context
    if events_after is None or events_before is None:
        quit_on_error("[red]    [-] Invalid time range configuration[/]", logger)
    ctx = ProcessingContext(
        config=args.config,
        logger=logger,
        no_output=args.nolog,
        events_after=events_after,
        events_before=events_before,
        limit=args.limit,
        csv_mode=args.csv,
        time_field=args.timefield,
        db_location=":memory:",
        delimiter=args.csv_delimiter,
        rulesets=rulesets_manager.rulesets,
        outfile=args.outfile,
        ready_for_templating=ready_for_templating,
        package=args.package,
        dbfile=args.dbfile,
        keepflat=bool(args.keepflat),
        keepflat_output=args.keepflat if isinstance(args.keepflat, str) else None,
        memory_tracker=memory_tracker,
        event_filter=active_event_filter,
        profile_rules=getattr(args, 'profile_rules', False),
        full_file_list=args.full_file_list,
        archive_password=getattr(args, 'archive_password', None),
        add_index=flatten_groups(getattr(args, 'add_index', None)),
        remove_index=flatten_groups(getattr(args, 'remove_index', None)),
        auto_index_top_n=getattr(args, 'auto_index', 0),
        strict_evtx=getattr(args, 'strict', False),
        retain_results=retain_results,
        template_sources=template_sources,
        working_db=args.working_db,
        working_db_dir=args.working_db_dir,
        sqlite_cache_mib=args.sqlite_cache_mib,
        flatten_backend=args.flatten_backend,
        rule_prefilter=args.rule_prefilter,
        package_spool=package_spool,
        timeline_spool=timeline_spool,
        export_spool=export_spool,
        raw_config=cached_field_mappings,
    )

    log_list: list[Path] | None = None
    all_results: list[Any] = []
    strict_error = None
    templating_ok = True
    timeline_stats: TimelineStats | None = None
    processing_failed = False
    report_failed = False
    requested_executor = args.executor
    setup_seconds = time.perf_counter() - start_time
    finalization_seconds = 0.0

    try:
        zircolite_core, all_results, log_list, _phase_setup_end = _run_processing(
            ctx, args, logger
        )

        try:
            # Written after a first Ctrl+C too, from the rows found, like the detections output
            if timeline_spool is not None:
                with ctx.parent_metrics.stage("output"):
                    timeline_stats = _write_timeline(ctx, args)

            if not is_shutdown_requested() and getattr(args, 'profile_rules', False) and zircolite_core is not None:
                from zircolite.console import print_profiling_report
                print_section("Rule Performance")
                print_profiling_report(zircolite_core.get_profiling_report())
        finally:
            # Templates and the package read results and spools. Release the unified
            # database before DuckDB sizes its buffers against the available memory.
            if zircolite_core is not None:
                with ctx.parent_metrics.stage("finalization"):
                    try:
                        zircolite_core.close()
                    except Exception as e:
                        logger.debug(f"Core close: {e}")
                zircolite_core = None

        if not is_shutdown_requested():
            # Handle templating and package generation
            with ctx.parent_metrics.stage("output"):
                templating_ok = handle_templating(ctx, all_results, args)
    except OutputPathConflict as exc:
        processing_failed = True
        print_error_panel("Invalid Output Path", literal(exc), "Write the output to a separate file.")
        sys.exit(2)
    except StrictParseError as e:
        strict_error = str(e)
    except KeyboardInterrupt:
        request_shutdown()
    except BaseException:
        processing_failed = True
        raise
    finally:
        finalization_start = time.perf_counter()
        if package_spool is not None:
            shutil.rmtree(package_spool.directory, ignore_errors=True)
        if timeline_spool is not None:
            shutil.rmtree(timeline_spool.directory, ignore_errors=True)
        if export_spool is not None:
            shutil.rmtree(export_spool.directory, ignore_errors=True)
        finalization_seconds += time.perf_counter() - finalization_start
        memory_tracker.stop()
        timeline_failed = timeline_spool is not None and timeline_stats is None
        if is_shutdown_requested():
            status = "interrupted"
        elif strict_error is not None or processing_failed or not templating_ok or timeline_failed or ctx.detections_failed:
            status = "failed"
        elif rulesets_manager.ruleset_load_failed or any(record["status"] != "complete" for record in ctx.performance_files):
            status = "partial"
        else:
            status = "complete"
        stages = aggregate_stages([*ctx.performance_files, ctx.parent_metrics.data])
        stages["setup"] += setup_seconds
        stages["finalization"] += finalization_seconds
        peak, average = memory_tracker.get_stats()
        performance = {
            "schema_version": 1, "status": status,
            "wall_seconds": time.perf_counter() - start_time,
            "stage_time_scope": "sum of exclusive stages across workers plus parent stages; workers may overlap",
            "stage_seconds": stages, "files": ctx.performance_files,
            "settings": {"executor_requested": requested_executor,
                         "executor_selected": args.executor if ctx.workers_used > 1 else "sequential",
                         "workers": ctx.workers_used, "flatten_backend": args.flatten_backend,
                         "rule_prefilter": args.rule_prefilter, "working_db": args.working_db,
                         "slice_size_mib": ctx.slice_chunks // CHUNKS_PER_MIB if ctx.sliced_files else None},
            "events": ctx.total_events, "filtered_events": ctx.total_filtered_events,
            "time_filtered_events": ctx.total_time_filtered_events,
            "memory": {"sampled_peak_rss_mib": peak, "average_rss_mib": average,
                       "scope": "process-tree", "complete_scope": memory_tracker.complete_scope,
                       "sample_interval_seconds": 0.1},
        }
        if args.performance_json:
            try:
                write_performance_report(args.performance_json, performance)
                ctx.written_reports.append(("Performance", args.performance_json))
            except (OSError, ValueError, TypeError) as exc:
                logger.error(f"Could not write performance report: {literal(exc)}")
                report_failed = True
                if status != "interrupted":
                    performance["status"] = "failed"

    if strict_error is not None:
        quit_on_error(
            f"[red]    [-] {literal(strict_error)}[/]\n"
            "[yellow]   [!] Aborted because [cyan]--strict[/] is set; "
            "omit it to skip malformed chunks and keep the events read so far.[/]",
            logger,
        )

    interrupted = is_shutdown_requested()
    if interrupted:
        logger.info("[yellow][!] Shutdown complete.[/]")

    # Print final stats with summary dashboard (always shown, even in quiet mode)
    files_processed = len(log_list or [])
    print_stats(
        memory_tracker,
        start_time,
        all_results=all_results,
        files_processed=files_processed,
        total_events=ctx.total_events,
        workers_used=ctx.workers_used,
        filtered_events=ctx.total_filtered_events,
        time_filtered_events=ctx.total_time_filtered_events,
        event_filter_active=ctx.event_filter is not None and ctx.event_filter.is_enabled,
        total_rules=len(ctx.rulesets) if ctx.rulesets else 0,
        outfile=ctx.outfile if ctx.detections_written and not ctx.detections_failed else None,
        performance=performance, reports=ctx.written_reports, ruleset_load_failed=rulesets_manager.ruleset_load_failed,
        timeline=(args.timeline, timeline_stats, args.keep_duplicates) if timeline_stats is not None else None,
        timeline_scope=args.timeline_scope,
        timeline_timezone=args.timezone,
        timeline_incomplete_sources=(
            _timeline_incomplete_sources(ctx.performance_files, log_list or [], interrupted)
            if all_timeline and timeline_stats is not None and status in ("partial", "interrupted") else None
        ),
    )

    if interrupted:
        sys.exit(130)

    # A template that did not write is a failed run: whatever consumes that file
    # would otherwise read a stale one, or nothing, and call it success
    if not templating_ok or report_failed or timeline_failed or ctx.detections_failed:
        sys.exit(1)
