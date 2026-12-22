"""
YAML configuration file loader for Zircolite.

This module provides:
- YAML configuration file parsing
- Configuration validation
- Merging of file config with CLI arguments
- Default value handling
"""

import difflib
import logging
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .assets import resolve_shipped_ruleset, resolve_shipped_template
from .config import RULE_LEVELS
from .correlations import TIMESTAMP_FORMATS
from .formats import YAML_INPUT_FORMATS, is_valid_yaml_format
from .rule_selection import STATUSES, tag_problem
from .utils import safe_load

# Defaults shared by the dataclasses below and by the CLI. argparse declares
# these options with `default=None` so that "the user passed the default
# explicitly" stays distinguishable from "the user passed nothing"; the value
# is filled in here instead, at the end of the resolution chain.
DEFAULT_OUTFILE = "detected_events.json"
DEFAULT_CSV_DELIMITER = ";"
DEFAULT_LOG_FILE = "zircolite.log"
DEFAULT_LIMIT = -1
DEFAULT_TIME_FIELD = "SystemTime"
DEFAULT_AFTER = "1970-01-01T00:00:00"
DEFAULT_BEFORE = "9999-12-12T23:59:59"
DEFAULT_MEMORY_LIMIT_PERCENT = 85.0
DEFAULT_PACKAGE_DIR = ""
TIMELINE_SCOPES = ("detections", "all")
DEFAULT_TIMELINE_SCOPE = "all"
DEFAULT_TIMELINE_PROFILE = "standard"
DEFAULT_TIMELINE_CONFIG = "config/timeline.yaml"
DEFAULT_TIMEZONE = "UTC"


@dataclass
class InputConfig:
    """Configuration for input files and formats."""
    path: str | None = None
    format: str = "evtx"  # see zircolite.formats.YAML_INPUT_FORMATS
    recursive: bool = True
    file_pattern: str | None = None
    file_extension: str | None = None
    select: list[str] | None = None  # Include only files matching these strings
    avoid: list[str] | None = None  # Exclude files matching these strings
    encoding: str | None = None


@dataclass
class RulesConfig:
    """Configuration for rules and rulesets."""
    # Empty on purpose: an absent `rules:` section must stay distinguishable
    # from an explicit choice, so that the CLI can still fall back to the
    # ruleset bundled with the install rather than a bare relative path.
    rulesets: list[str] = field(default_factory=list)
    pipelines: list[str] | None = None
    filters: list[str] | None = None  # Rule title filters to exclude
    save_ruleset: bool = False
    timestamp_format: str | None = None
    min_level: str | None = None
    status: list[str] | None = None
    include_tags: list[str] | None = None
    exclude_tags: list[str] | None = None


def _listed(value: Any) -> list:
    """A YAML key that takes a list, read as one: a scalar is one item."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@dataclass
class OutputConfig:
    """Configuration for output files and formats."""
    file: str = DEFAULT_OUTFILE
    format: str = "json"  # json, csv
    csv_delimiter: str = DEFAULT_CSV_DELIMITER
    templates: list[dict[str, str]] | None = None  # List of {template, output} pairs
    template_append: bool = False
    package: bool = False
    package_dir: str = DEFAULT_PACKAGE_DIR
    keep_flat: bool | str | None = False
    db_file: str | None = None
    log_file: str = DEFAULT_LOG_FILE
    no_output: bool = False
    performance_json: str | None = None
    timeline: str | None = None
    timeline_scope: str = DEFAULT_TIMELINE_SCOPE
    timeline_profile: str = DEFAULT_TIMELINE_PROFILE
    timeline_config: str = DEFAULT_TIMELINE_CONFIG
    keep_duplicates: bool = False
    timezone: str = DEFAULT_TIMEZONE
    package_explore_index: bool = False
    full_file_list: bool = False


@dataclass
class YamlProcessingConfig:
    """Configuration for processing options."""
    unified_db: bool = False
    auto_mode: bool = True
    limit: int = DEFAULT_LIMIT
    time_field: str = DEFAULT_TIME_FIELD
    event_filter_enabled: bool = True  # Enable event filtering based on channel/eventID
    debug: bool = False
    all_transforms: bool = False
    transform_categories: list | None = None
    add_index: list[str] | None = None
    remove_index: list[str] | None = None
    auto_index: int = 0
    strict_evtx: bool = False
    working_db: str = "memory"
    working_db_dir: str | None = None
    sqlite_cache_mib: int = 64
    flatten_backend: str = "auto"
    rule_prefilter: str = "auto"


@dataclass
class TimeFilterConfig:
    """Configuration for time-based event filtering."""
    after: str = DEFAULT_AFTER
    before: str = DEFAULT_BEFORE


@dataclass
class ParallelProcessingConfig:
    """Configuration for parallel processing."""
    enabled: bool = True  # parallel auto-mode is on unless explicitly disabled
    max_workers: int | None = None  # None = auto-detect
    min_workers: int = 1
    memory_limit_percent: float = DEFAULT_MEMORY_LIMIT_PERCENT
    adaptive: bool = True
    executor: str = "auto"
    slice_size: int | str = "auto"  # MiB of an EVTX file per slice


@dataclass
class ZircoliteConfig:
    """Complete Zircolite configuration."""
    input: InputConfig = field(default_factory=InputConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    processing: YamlProcessingConfig = field(default_factory=YamlProcessingConfig)
    time_filter: TimeFilterConfig = field(default_factory=TimeFilterConfig)
    parallel: ParallelProcessingConfig = field(default_factory=ParallelProcessingConfig)
    # Dotted keys found in the YAML file that no section recognises. Reported
    # by validate_config so a typo does not silently do nothing.
    unknown_keys: list[str] = field(default_factory=list)
    # Structural errors detected while parsing (e.g. non-mapping root/sections).
    structure_errors: list[str] = field(default_factory=list)


# Section name -> dataclass. Every accepted YAML key is a field of one of these,
# which is what makes unknown-key detection drift-proof: adding a field to a
# dataclass is the only way to add a key, so the two cannot disagree.
SECTIONS: dict[str, Any] = {
    'input': InputConfig,
    'rules': RulesConfig,
    'output': OutputConfig,
    'processing': YamlProcessingConfig,
    'time_filter': TimeFilterConfig,
    'parallel': ParallelProcessingConfig,
}


_CLI_KEY_ALIASES: dict[str, str] = {
    "evtx": "input.path",
    "events": "input.path",
    "fileext": "input.file_extension",
    "no_recursion": "input.recursive",
    "logs_encoding": "input.encoding",
    "ruleset": "rules.rulesets",
    "pipeline": "rules.pipelines",
    "rulefilter": "rules.filters",
    "rule_status": "rules.status",
    "include_tag": "rules.include_tags",
    "exclude_tag": "rules.exclude_tags",
    "outfile": "output.file",
    "csv": "output.format",
    "keepflat": "output.keep_flat",
    "dbfile": "output.db_file",
    "logfile": "output.log_file",
    "nolog": "output.no_output",
    "no_log": "output.no_output",
    "timefield": "processing.time_field",
    "no_event_filter": "processing.event_filter_enabled",
    "strict": "processing.strict_evtx",
    "transform_category": "processing.transform_categories",
    "no_auto_mode": "processing.auto_mode",
    "parallel_workers": "parallel.max_workers",
    "parallel_memory_limit": "parallel.memory_limit_percent",
    "no_parallel": "parallel.enabled",
}


def _unknown_key_hint(key: str) -> str:
    """Suggest the intended YAML key for a typo or CLI flag name."""
    all_valid = [f"{sec}.{f.name}" for sec, cls in SECTIONS.items() for f in fields(cls)]
    if "." in key:
        sec, sub = key.split(".", 1)
        if sub in _CLI_KEY_ALIASES:
            return f" (did you mean '{_CLI_KEY_ALIASES[sub]}'?)"
        if sec in SECTIONS:
            known = [f.name for f in fields(SECTIONS[sec])]
            if close := difflib.get_close_matches(sub, known, n=1, cutoff=0.6):
                return f" (did you mean '{sec}.{close[0]}'?)"
        if close := difflib.get_close_matches(key, all_valid, n=1, cutoff=0.6):
            return f" (did you mean '{close[0]}'?)"
        return ""
    if key in _CLI_KEY_ALIASES:
        return f" (did you mean '{_CLI_KEY_ALIASES[key]}'?)"
    if close := difflib.get_close_matches(key, [*SECTIONS, *all_valid], n=1, cutoff=0.6):
        return f" (did you mean '{close[0]}'?)"
    return ""


def unknown_yaml_keys(config_dict: dict[str, Any]) -> list[str]:
    """Dotted keys in *config_dict* that no configuration section defines.

    Many YAML names deliberately differ from their CLI flag (``--keepflat`` is
    ``keep_flat``, ``--nolog`` is ``no_output``), so a typo is easy to make and
    would otherwise do nothing at all.
    """
    if not isinstance(config_dict, dict):
        return []
    unknown: list[str] = []
    for name, value in config_dict.items():
        if name not in SECTIONS:
            unknown.append(str(name))
            continue
        if value is None or not isinstance(value, dict):
            continue
        known = {f.name for f in fields(SECTIONS[name])}
        for key in value:
            if key not in known:
                unknown.append(f"{name}.{key}")
    return unknown


class ConfigLoader:
    """
    Load and validate Zircolite configuration from YAML files.

    Supports:
    - Full YAML configuration files
    - Merging with CLI arguments (CLI takes precedence)
    - Default value handling
    - Configuration validation
    """

    def __init__(self, *, logger: logging.Logger | None = None):
        """
        Initialize ConfigLoader.

        Args:
            logger: Logger instance
        """
        self.logger = logger or logging.getLogger(__name__)

    def load_yaml(self, config_path: str) -> dict[str, Any]:
        """
        Load YAML configuration file.

        Args:
            config_path: Path to YAML configuration file

        Returns:
            Dictionary with configuration values

        Raises:
            FileNotFoundError: If config file doesn't exist
            yaml.YAMLError: If YAML is invalid
        """
        config_file = Path(config_path)
        if not config_file.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")

        with open(config_file, encoding='utf-8') as f:
            config_dict = safe_load(f)

        if config_dict is None:
            config_dict = {}

        from .console import literal

        self.logger.debug(f"[cyan][+] Loaded configuration from: {literal(config_path)}[/]")
        return config_dict

    def parse_config(self, config_dict: dict[str, Any]) -> ZircoliteConfig:
        """
        Parse configuration dictionary into ZircoliteConfig dataclass.

        Args:
            config_dict: Raw configuration dictionary

        Returns:
            ZircoliteConfig instance
        """
        config = ZircoliteConfig()
        if not isinstance(config_dict, dict):
            config.structure_errors.append(
                f"Configuration root must be a mapping, got {type(config_dict).__name__}"
            )
            return config

        config.unknown_keys = unknown_yaml_keys(config_dict)

        def _section(name: str) -> dict[str, Any] | None:
            if name not in config_dict:
                return None
            raw = config_dict[name]
            if raw is None:
                return {}
            if not isinstance(raw, dict):
                config.structure_errors.append(
                    f"Section '{name}' must be a mapping, got {type(raw).__name__}"
                )
                return None
            return raw

        # Parse input section
        if (inp := _section('input')) is not None:
            config.input = InputConfig(
                path=inp.get('path'),
                format=inp.get('format', 'evtx'),
                recursive=inp.get('recursive', True),
                file_pattern=inp.get('file_pattern'),
                file_extension=inp.get('file_extension'),
                select=inp.get('select'),
                avoid=inp.get('avoid'),
                encoding=inp.get('encoding')
            )

        # Parse rules section
        if (rules := _section('rules')) is not None:
            # dict.get returns None when the key is present-but-null (rulesets:)
            rulesets = rules.get('rulesets')
            if rulesets is None:
                rulesets = []
            elif isinstance(rulesets, str):
                rulesets = [rulesets]
            elif not isinstance(rulesets, list):
                config.structure_errors.append(
                    f"rules.rulesets must be a string or list of strings, got {type(rulesets).__name__}"
                )
                rulesets = []
            config.rules = RulesConfig(
                rulesets=rulesets,
                pipelines=rules.get('pipelines'),
                filters=rules.get('filters'),
                save_ruleset=rules.get('save_ruleset', False),
                timestamp_format=rules.get('timestamp_format'),
                min_level=rules.get('min_level'),
                status=rules.get('status'),
                include_tags=rules.get('include_tags'),
                exclude_tags=rules.get('exclude_tags'),
            )

        # Parse output section
        if (out := _section('output')) is not None:
            templates = out.get('templates')
            if templates is not None and not isinstance(templates, list):
                config.structure_errors.append(
                    f"output.templates must be a list of mappings, got {type(templates).__name__}"
                )
                templates = None
            config.output = OutputConfig(
                file=out.get('file', DEFAULT_OUTFILE),
                format=out.get('format', 'json'),
                csv_delimiter=out.get('csv_delimiter', DEFAULT_CSV_DELIMITER),
                templates=templates,
                template_append=out.get('template_append', False),
                package=out.get('package', False),
                package_dir=out.get('package_dir', ''),
                package_explore_index=out.get('package_explore_index', False),
                keep_flat=out.get('keep_flat', False),
                db_file=out.get('db_file'),
                log_file=out.get('log_file', DEFAULT_LOG_FILE),
                no_output=out.get('no_output', False),
                performance_json=out.get('performance_json'),
                timeline=out.get('timeline'),
                timeline_scope=out.get('timeline_scope', DEFAULT_TIMELINE_SCOPE),
                timeline_profile=out.get('timeline_profile', DEFAULT_TIMELINE_PROFILE),
                timeline_config=out.get('timeline_config', DEFAULT_TIMELINE_CONFIG),
                keep_duplicates=out.get('keep_duplicates', False),
                timezone=out.get('timezone', DEFAULT_TIMEZONE),
                full_file_list=out.get('full_file_list', False),
            )

        # Parse processing section
        if (proc := _section('processing')) is not None:
            raw_auto_index = proc.get('auto_index', 0)
            if raw_auto_index is None:
                auto_index = 0
            elif isinstance(raw_auto_index, bool) or not isinstance(raw_auto_index, int):
                config.structure_errors.append("processing.auto_index must be a non-negative integer")
                auto_index = 0
            else:
                auto_index = raw_auto_index
            config.processing = YamlProcessingConfig(
                unified_db=proc.get('unified_db', False),
                auto_mode=proc.get('auto_mode', True),
                limit=proc.get('limit', DEFAULT_LIMIT),
                time_field=proc.get('time_field', DEFAULT_TIME_FIELD),
                event_filter_enabled=proc.get('event_filter_enabled', True),
                debug=proc.get('debug', False),
                all_transforms=proc.get('all_transforms', False),
                transform_categories=proc.get('transform_categories'),
                add_index=proc.get('add_index'),
                remove_index=proc.get('remove_index'),
                auto_index=auto_index,
                strict_evtx=proc.get('strict_evtx', False),
                working_db=proc.get("working_db", "memory"),
                working_db_dir=proc.get("working_db_dir", None),
                sqlite_cache_mib=proc.get("sqlite_cache_mib", 64),
                flatten_backend=proc.get("flatten_backend", "auto"),
                rule_prefilter=proc.get("rule_prefilter", "auto"),
            )

        # Parse time_filter section
        if (tf := _section('time_filter')) is not None:
            config.time_filter = TimeFilterConfig(
                after=tf.get('after', DEFAULT_AFTER),
                before=tf.get('before', DEFAULT_BEFORE)
            )

        # Parse parallel section
        if (par := _section('parallel')) is not None:
            config.parallel = ParallelProcessingConfig(
                enabled=par.get('enabled', True),
                max_workers=par.get('max_workers'),
                min_workers=par.get('min_workers', 1),
                memory_limit_percent=par.get(
                    'memory_limit_percent', DEFAULT_MEMORY_LIMIT_PERCENT
                ),
                adaptive=par.get('adaptive', True),
                executor=par.get('executor', 'auto'),
                slice_size="auto" if par.get('slice_size') is None else par['slice_size'],
            )

        return config

    def validate_config(
        self,
        config: ZircoliteConfig,
        *,
        cli_overrides: frozenset[str] = frozenset(),
        rules_only: bool = False,
    ) -> list[str]:
        """
        Validate configuration and return list of issues.

        Args:
            config: Configuration to validate
            cli_overrides: Dotted YAML keys supplied on the CLI so stale
                file values for those keys do not block the run.
            rules_only: Skip scan-time filesystem/output checks (input path,
                working_db_dir, template files, CSV multi-ruleset limit) while
                keeping structure, unknown keys and rules validation.

        Returns:
            List of validation error messages (empty if valid)
        """
        issues = list(config.structure_errors)

        for key in config.unknown_keys:
            issues.append(f"Unknown configuration key: {key}{_unknown_key_hint(key)}")

        # Validate input
        if "input.path" not in cli_overrides:
            if isinstance(config.input.path, list):
                issues.append("input.path must be a single path string, not a list")
            elif not rules_only and config.input.path and not Path(config.input.path).exists():
                issues.append(f"Input path does not exist: {config.input.path}")

        if not isinstance(config.input.format, str) or not is_valid_yaml_format(config.input.format):
            issues.append(
                f"Invalid input format: {config.input.format}. "
                f"Must be one of: {sorted(YAML_INPUT_FORMATS)}"
            )

        # Validate rules. A configuration file is written once and run from
        # anywhere, so a relative rules/ or templates/ entry has to be tested
        # where the run will actually look for it, not only in the CWD.
        if "rules.rulesets" not in cli_overrides:
            for ruleset in config.rules.rulesets:
                if not isinstance(ruleset, str) or not Path(resolve_shipped_ruleset(ruleset)).exists():
                    issues.append(f"Ruleset not found: {ruleset}")
        if config.rules.timestamp_format not in (None, *TIMESTAMP_FORMATS):
            issues.append(f"timestamp_format must be one of: {', '.join(TIMESTAMP_FORMATS)}")
        if config.rules.min_level not in (None, *RULE_LEVELS):
            issues.append(f"min_level must be one of: {', '.join(RULE_LEVELS)}")
        for status in _listed(config.rules.status):
            if not isinstance(status, str) or status.lower() not in STATUSES:
                issues.append(f"rules.status must name one of: {', '.join(STATUSES)} (got {status!r})")
        for key in ("include_tags", "exclude_tags"):
            for tag in _listed(getattr(config.rules, key)):
                if problem := tag_problem(tag):
                    issues.append(f"rules.{key}: {problem}")

        # Validate output
        if config.output.format not in ['json', 'csv']:
            issues.append(f"Invalid output format: {config.output.format}. Must be 'json' or 'csv'")

        if (
            not rules_only
            and config.output.format == 'csv'
            and "rules.rulesets" not in cli_overrides
            and len(config.rules.rulesets) > 1
        ):
            issues.append("CSV output is not supported with multiple rulesets")
        # Only when CSV is actually being written, matching cli.py: an unused
        # delimiter in a JSON run must not abort it.
        if (
            config.output.format == 'csv'
            and "output.csv_delimiter" not in cli_overrides
            and (not isinstance(config.output.csv_delimiter, str) or len(config.output.csv_delimiter) != 1)
        ):
            issues.append(
                f"output.csv_delimiter must be a single character (got {config.output.csv_delimiter!r})"
            )
        if config.output.timeline_scope not in (None, *TIMELINE_SCOPES):
            issues.append(f"output.timeline_scope must be one of {', '.join(TIMELINE_SCOPES)}")
        keep_flat = config.output.keep_flat
        if keep_flat is not None and not isinstance(keep_flat, bool) and not (isinstance(keep_flat, str) and keep_flat):
            issues.append("output.keep_flat must be true, false or a file name")
        for key in ("timeline", "timeline_profile", "timeline_config", "timezone"):
            value = getattr(config.output, key)
            if key == "timezone" and isinstance(value, int) and not isinstance(value, bool):
                # YAML 1.1 reads an unquoted +10:00 as a base-60 number
                issues.append(f'output.timezone reads as the number {value}: quote the offset, as in "+10:00"')
            elif value is not None and (not isinstance(value, str) or not value):
                issues.append(f"output.{key} must be a non-empty string")

        # Validate templates
        if config.output.templates:
            for tmpl in config.output.templates:
                if not isinstance(tmpl, dict):
                    issues.append("Template entries must be mappings with 'template' and 'output' keys")
                elif 'template' not in tmpl or 'output' not in tmpl:
                    issues.append("Template entries must have 'template' and 'output' keys")
                elif (
                    not rules_only
                    and (not isinstance(tmpl['template'], str) or not Path(resolve_shipped_template(tmpl['template'])).exists())
                ):
                    issues.append(f"Template file not found: {tmpl['template']}")

        # Validate time filters
        import time
        parsed_after = None
        parsed_before = None
        if "time_filter.after" not in cli_overrides:
            try:
                parsed_after = time.strptime(config.time_filter.after, '%Y-%m-%dT%H:%M:%S')
            except (ValueError, TypeError):
                issues.append(f"Invalid 'after' timestamp format: {config.time_filter.after}")

        if "time_filter.before" not in cli_overrides:
            try:
                parsed_before = time.strptime(config.time_filter.before, '%Y-%m-%dT%H:%M:%S')
            except (ValueError, TypeError):
                issues.append(f"Invalid 'before' timestamp format: {config.time_filter.before}")

        if parsed_after is not None and parsed_before is not None and parsed_after >= parsed_before:
            issues.append(
                f"time_filter.after ({config.time_filter.after}) must be earlier than "
                f"time_filter.before ({config.time_filter.before})"
            )

        # Validate processing config
        if "processing.limit" not in cli_overrides:
            limit = config.processing.limit
            if isinstance(limit, bool) or not isinstance(limit, int) or limit == 0 or limit < -1:
                issues.append("processing.limit must be a positive integer (or -1 to disable)")
        if "processing.auto_index" not in cli_overrides:
            auto_index = config.processing.auto_index
            if isinstance(auto_index, bool) or not isinstance(auto_index, int) or auto_index < 0:
                issues.append("processing.auto_index must be a non-negative integer")
        if config.processing.all_transforms and config.processing.transform_categories:
            issues.append("processing.all_transforms and processing.transform_categories cannot be combined")

        # Validate parallel config
        for name, choices in (
            ("working_db", ("memory", "disk")),
            ("flatten_backend", ("auto", "python", "cython")),
            ("rule_prefilter", ("auto", "off", "literal")),
        ):
            if getattr(config.processing, name) not in choices:
                issues.append(f"{name} must be one of: {', '.join(choices)}")
        cache = config.processing.sqlite_cache_mib
        if isinstance(cache, bool) or not isinstance(cache, int) or cache < 1:
            issues.append("sqlite_cache_mib must be a positive integer")
        directory = config.processing.working_db_dir
        if not rules_only and directory is not None and (not isinstance(directory, str) or not Path(directory).is_dir()):
            issues.append("working_db_dir must name an existing directory")
        if config.parallel.executor not in ("auto", "thread", "process"):
            issues.append("executor must be auto, thread or process")
        size = config.parallel.slice_size
        if size != "auto" and (isinstance(size, bool) or not isinstance(size, int) or size < 1):
            issues.append("slice_size must be auto or a whole number of MiB, 1 or more")
        if config.parallel.enabled:
            min_w = config.parallel.min_workers
            max_w = config.parallel.max_workers
            min_ok = not isinstance(min_w, bool) and isinstance(min_w, int) and min_w >= 1
            max_ok = max_w is None or (not isinstance(max_w, bool) and isinstance(max_w, int) and max_w >= 1)
            if not min_ok:
                issues.append("min_workers must be at least 1")
            if "parallel.max_workers" not in cli_overrides and not max_ok:
                issues.append("max_workers must be at least 1")
            if (
                "parallel.max_workers" not in cli_overrides
                and min_ok
                and max_ok
                and max_w is not None
                and min_w > max_w
            ):
                issues.append(f"parallel.min_workers ({min_w}) cannot exceed parallel.max_workers ({max_w})")
            mem_pct = config.parallel.memory_limit_percent
            if isinstance(mem_pct, bool) or not isinstance(mem_pct, (int, float)) or not (0 < mem_pct <= 100):
                issues.append("memory_limit_percent must be between 0 and 100")

        return issues


# One line of prose per format for the generated config file. A format with no
# entry is still listed, so a new one cannot silently go undescribed.
_FORMAT_NOTES: dict[str, str] = {
    "evtx": "Windows Event Log files (default; auto-detects other formats)",
    "json": "JSON Lines (JSONL/NDJSON), one event per line",
    "json_array": "a single JSON array of events",
    "xml": "EVTX exported to XML",
    "csv": "CSV, with the delimiter sniffed from the first lines",
    "sysmon_linux": "Sysmon for Linux (syslog header plus XML)",
    "auditd": "Linux auditd logs",
    "evtxtract": "EVTXtract recovery output",
    "sqlite": "a database saved by a previous run (same as --db-input)",
}


def _format_comment_block() -> str:
    """Comment lines describing every registered input format."""
    width = max(len(name) for name in YAML_INPUT_FORMATS)
    return "\n".join(
        f"  #   {name.ljust(width)}  {_FORMAT_NOTES.get(name, '')}".rstrip()
        for name in YAML_INPUT_FORMATS
    )


def create_default_config_file(output_path: str = "zircolite_config.yaml") -> None:
    """
    Create a default configuration file with all options documented.

    Args:
        output_path: Path to write the configuration file
    """
    default_config = f"""# Zircolite Configuration File
# =============================
# Every supported key appears below at its default value.
#
#   python3 zircolite.py --generate-config my_config.yaml
#   python3 zircolite.py --yaml-config my_config.yaml --events logs/
#
# CLI arguments override this file, with two exceptions. transform_categories,
# add_index and remove_index are *added* to whatever this file lists (and
# --timesketch / --navigator-output add to output.templates). And an on/off
# setting can only be switched on: no flag undoes `package: true`,
# `recursive: false` or `output.format: csv` written here.
#
# This is a *run* configuration: which logs to read, which rules to apply and
# where to write. It is unrelated to -c/--config, which points at the field
# mappings and transforms configuration (config/config.yaml).

# Input configuration
input:
  # Set a log file or directory here or supply it with -e/--events.
  path: null

  # Input format:
{_format_comment_block()}
  format: evtx

  # Search recursively in directories
  recursive: true

  # File glob pattern, applied instead of the format's default extension
  file_pattern: null  # Example: "Security*.evtx"

  # File extension filter, an alternative to file_pattern
  file_extension: null  # Example: evtx

  # Include only files whose *filename* contains one of these strings.
  # Matching is on the filename alone, not the directory path.
  select: null  # Example: ["Security", "Sysmon"]

  # Exclude files whose filename contains one of these strings, applied
  # after `select`.
  avoid: null  # Example: ["backup", "old"]

  # Encoding for the formats read as text (Sysmon for Linux, Auditd,
  # EVTXtract, CSV). null uses the per-format default. XML always uses the
  # encoding declared in the document, and JSON is always read as UTF-8.
  encoding: null  # Example: ISO-8859-1

# Rules and rulesets configuration
rules:
  # Ruleset files or directories. Accepts both the Zircolite JSON format and
  # directories of native Sigma YAML rules.
  rulesets:
    - rules/rules_windows_merged.json
    # - rules/rules_windows_sysmon.json
    # - /path/to/sigma/rules/windows/process_creation/

  # pySigma pipelines applied when converting native Sigma rules.
  # Run `--pipeline-list` to see what is installed.
  pipelines: null  # Example: ["sysmon", "windows-logsources"]

  # Drop rules whose title contains one of these strings (case sensitive)
  filters: null  # Example: ["Noisy Rule", "Test"]

  # Write the converted Sigma -> Zircolite ruleset to disk
  save_ruleset: false

  # Load only the rules at this level or above: informational, low, medium,
  # high or critical. A rule without a level counts as informational.
  min_level: null  # Example: medium

  # Load only the rules with one of these statuses: stable, test, experimental,
  # deprecated or unsupported. A rule without a status counts as experimental.
  status: null  # Example: [stable, test]

  # Load only the rules carrying one of these tags or a tag below one, ignoring
  # case: attack.t1059 also selects attack.t1059.001.
  include_tags: null  # Example: [attack.execution, attack.persistence]

  # Leave out the rules carrying one of these tags or a tag below one, ignoring
  # case; wins over include_tags.
  exclude_tags: null  # Example: [detection.threat-hunting]

  # How the time field is written, for correlation rules converted from native
  # Sigma rules: iso, unix, unix_ms or unix_us. Compiled JSON rulesets keep the
  # format they were converted with.
  # timestamp_format: iso

# Output configuration
output:
  # Output file path. Left unset it is detected_events.json, or
  # detected_events.csv with format: csv. Naming a file here fixes it for both,
  # which is why it ships commented out.
  # file: detected_events.json

  # Output format: json, csv
  # In single-database and unified runs, CSV takes its header from every column
  # of the events table; across several files it takes the union of columns in
  # matched events. CSV accepts one ruleset only and cannot be combined with
  # templates.
  format: json

  # Delimiter used when format is csv
  csv_delimiter: ";"

  # Jinja2 templates, as template/output pairs
  templates: null
  # Example:
  # templates:
  #   - template: templates/exportForSplunk.tmpl
  #     output: splunk_events.json
  #   - template: templates/exportForELK.tmpl
  #     output: elk_events.json

  # Append to template output files instead of overwriting them on each run.
  # Useful for accumulating results across multiple runs (e.g. cumulative
  # NDJSON exports). Not all templates produce append-safe output: single-
  # document JSON exports (such as the ATT&CK Navigator layer) become
  # invalid when concatenated.
  template_append: false

  # Create a package for the offline viewer (every event plus the detections)
  package: false
  package_dir: ""  # Where to write it; empty means the working directory
  package_explore_index: false  # Build a package with a chronological Explore index (implies package: true)

  # A chronological .csv, .jsonl or .ndjson
  # file, or "-" for JSONL on stdout. Off when null.
  timeline: null  # Example: timeline.csv
  timeline_scope: {DEFAULT_TIMELINE_SCOPE}  # all for every ingested record plus correlation alerts, or detections
  timeline_profile: {DEFAULT_TIMELINE_PROFILE}  # minimal, standard, full, or a profile of timeline_config
  timeline_config: {DEFAULT_TIMELINE_CONFIG}  # Profiles, column fields and Details settings
  # In detections scope, keep repeated rows from another copy of the same log
  keep_duplicates: false
  # Time zone of the timestamps: UTC, local, a quoted offset such as "+02:00",
  # or a name such as Europe/Paris. Rows are ordered by instant whatever it is.
  timezone: {DEFAULT_TIMEZONE}

  # Write flattened events as JSONL. Give a file name or use true for
  # flattened_events_<RAND>.json in the working directory.
  keep_flat: false

  # Save the SQLite database for later use with input.format set to sqlite.
  # Both db_file and keep_flat save only events that passed the filters.
  # To retain events for different rules, set processing.event_filter_enabled
  # to false before ingesting. File selection and time bounds still apply.
  # Zircolite refuses to overwrite an existing database.
  db_file: null  # Example: events.db

  # Write scan status and performance data even with no_output enabled.
  # Check status for partial scans even on exit 0. Keep the report outside
  # the input directory.
  performance_json: null  # Example: performance.json

  # Log file path
  log_file: zircolite.log

  # Suppress the log and detections files. Explicit exports such as a
  # timeline, package or flattened events are still written.
  no_output: false

  # After a multi-file run, list every file in the terminal instead of the
  # 5 with the most detections
  full_file_list: false

# Processing configuration
processing:
  # Combine all log files in one database. Auto mode does this when a
  # correlation rule is loaded. With auto_mode disabled, set unified_db
  # to true for cross-file correlation. Saved databases always run separately.
  unified_db: false

  # Let Zircolite pick the processing mode from file count, file sizes,
  # available RAM and CPU count. Set false for per-file mode unless
  # unified_db is true.
  auto_mode: true

  # Working storage is separate from output.db_file (database export).
  # Disk mode limits the page cache and allows query scratch data on disk.
  working_db: memory  # memory or disk
  working_db_dir: null  # Existing directory; null uses the system temp directory
  sqlite_cache_mib: 64  # Per disk database, not a process memory limit

  # Auto uses compiled flattening when built, otherwise the Python implementation.
  flatten_backend: auto  # auto, python or cython
  # Auto builds literal candidates for at least 1000 events and 32 eligible queries.
  # SQLite always evaluates the original predicates on the candidate rows.
  rule_prefilter: auto  # auto, 'off' or literal (force construction)

  # Discard results from any rule matching more than this many events, which
  # keeps a single noisy rule from dominating the output. -1 disables it.
  limit: -1

  # Timestamp column after field mappings. Leave commented for automatic
  # detection with SystemTime as the fallback.
  # time_field: SystemTime

  # Skip events whose Channel/EventID cannot match any loaded rule, before
  # the expensive flattening step. Applies to Windows-shaped inputs only.
  event_filter_enabled: true

  # Enable debug logging
  debug: false

  # Run every transform defined in config/config.yaml, ignoring both
  # enabled_transforms and source_condition (cannot be combined with
  # transform_categories)
  all_transforms: false

  # Enable transforms by category. Categories are defined in the
  # transform_categories section of config/config.yaml; `--transform-list`
  # prints them. Added to any passed with --transform-category.
  transform_categories: []  # Example: ["commandline", "process"]

  # Strict EVTX parsing: abort the run on a corrupted or malformed chunk.
  # When false (lenient), keeps as many events as can be recovered from a
  # damaged file and warns.
  strict_evtx: false

  # Database indexes. Zircolite indexes `eventid` when that column is present,
  # and `Channel` together with it (or alone, without one). Like
  # transform_categories, these are added to their CLI equivalents rather than
  # replaced by them.
  add_index: []       # Extra columns to index, e.g. ["SystemTime", "Computer"]
  remove_index: []    # SQLite index names to drop after creation
  auto_index: 0       # >0 = also index the top-N columns that the most rules
                      # filter on (5 is a reasonable value). Ranked by rule
                      # count, not by how often a column appears.
                      # Never recreates an index listed in remove_index.

# Time-based event filtering
# Bounds apply during ingestion only. If an event lacks the chosen column,
# the filter can try another. Events with no readable timestamp are kept.
time_filter:
  # Drop events dated before this time (UTC).
  # Format: YYYY-MM-DDTHH:MM:SS
  after: "1970-01-01T00:00:00"

  # Drop events dated after this time (UTC).
  before: "9999-12-12T23:59:59"

# Parallel processing configuration
# Files are processed concurrently when that is likely to help. Zircolite
# enables it automatically unless:
#   - there is only one file, too small to be cut into slices
#   - less than 1 GB of RAM is available
#   - the estimated worker count comes out at 1
#   - the largest file, or the largest slice once EVTX files are cut into
#     slices, would need more than 60% of usable RAM
parallel:
  # Set false to disable automatic parallel processing entirely
  enabled: true
  # auto selects processes when auto_mode is enabled, the inputs hold 32 MiB or
  # more in total and CPU/RAM permit at least two workers; otherwise it selects
  # threads (auto_mode: false always picks threads under auto). Explicit
  # thread/process values override selection.
  executor: auto

  # How much of a large EVTX file one slice spans, in MiB; each slice is a
  # working database of its own. auto starts from 128 and halves it, down to
  # 16, while the input holds less than one slice per CPU core, so that a few
  # hundred MiB still give every core a share, and while a worker per core
  # would not fit in half the machine's memory (under about 1 GB per core).
  # A number sets the size whatever the machine: 128 is what auto gives a
  # large input where memory is not short.
  slice_size: auto

  # Maximum number of workers. null = auto-detect, which takes the smallest of:
  #   - memory:    (available RAM x 0.85) / estimated memory per file
  #   - CPU:       2x CPU cores
  #   - file count: at most 3x CPU cores, and never more than the number of
  #                 files and EVTX slices
  # then applies a floor of half the CPU cores when memory is not the
  # constraint, and a hard ceiling of 32 to avoid context-switching overhead.
  # Process workers also stop at the CPU count and at
  # (available RAM x 0.85) / (128 MB + estimated memory per file).
  max_workers: null

  # Floor for process workers when max_workers is unset; the file, CPU and
  # memory caps above still apply
  min_workers: 1

  # System memory usage above which new file submissions are deferred
  memory_limit_percent: {DEFAULT_MEMORY_LIMIT_PERCENT}

  # Recalibrate the memory-per-file estimate from what the first completed
  # file actually used, instead of trusting the size-based heuristic alone.
  adaptive: true

# Memory per file is estimated from the average input size, since smaller
# files carry proportionally more per-event overhead:
#   < 10 MB  -> 5.0x    < 50 MB -> 4.0x    >= 50 MB -> 3.5x
# Uncompressed EVTX averaging 100 MB or more counts at 2.5x, and 2.0x from
# 512 MB, since its records are bulkier than the rows they become.
# These multipliers are informational; they are not configurable.
"""

    # Exclusive creation (O_CREAT|O_EXCL) makes the existence check and the
    # open one atomic step, and on POSIX it fails on a symlink -- dangling or
    # not -- instead of following it. A separate exists() check followed by
    # open('w') would let someone who can write to the directory plant a
    # symlink in between and redirect the write to a file of their choosing.
    # Windows' CREATE_NEW still follows a dangling symlink and creates its
    # target, so a link already at the path is refused first; planting one
    # there takes a privilege or Developer Mode on Windows.
    try:
        if os.path.lexists(output_path):
            raise FileExistsError(output_path)
        f = open(output_path, 'x', encoding='utf-8')  # noqa: SIM115
    except FileExistsError:
        raise FileExistsError(
            f"Refusing to overwrite existing file: {output_path}"
        ) from None

    with f:
        f.write(default_config)

    from .console import console, literal
    console.print(f"[green]\\[✓][/] Created default configuration file: [cyan]{literal(output_path)}[/]")
