"""
Ruleset handling and updating for Zircolite.

This module contains:
- EventFilter (re-exported from event_filter): filter events by channel and eventID
- RulesetHandler: Parse and convert Sigma rules to Zircolite format
- RulesUpdater: Download and update rulesets from repository
- UnknownPipelineError: A requested pySigma pipeline is not installed
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Sequence
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

# Rich progress for downloads and conversion
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from . import analysis_cache
from ._json import JSONDecodeError, dumps_indented, loads
from .assets import bundled_dir
from .config import RulesetConfig

# Rich console for styled output
from .console import console, is_quiet, literal, make_file_link
from .correlations import is_correlation_plan_rule, plan_problem
from .event_filter import EventFilter
from .fulltext import FIELD as FULLTEXT_FIELD
from .rule_selection import RuleSelection, select_rules
from .utils import random_suffix, safe_load_all

if TYPE_CHECKING:
    from sigma.collection import SigmaCollection
    from sigma.correlations import SigmaCorrelationRule

# Version 2 adds required_fields, result_type and correlation plans; version 3
# marks rules that need captured source-value text. Unversioned rules are v1.
RULESET_SCHEMA_VERSION = 3

# pySigma deletes control characters from these fields, so "one\ntwo" would
# become "onetwo". Folding the breaks to spaces first keeps the words apart, and
# matches the published rulesets, which Zircolite-Rules-v2 folds the same way.
_METADATA_FIELDS = ("title", "name", "taxonomy", "description", "license", "references", "author",
                    "fields", "falsepositives", "scope")
_BREAKS = "\t\n\x0b\x0c\r\x85\u2028\u2029"
_EDGE_BREAKS = re.compile(rf"^\s*[{_BREAKS}]\s*|\s*[{_BREAKS}]\s*$")
_INNER_BREAKS = re.compile(rf"\s*[{_BREAKS}]\s*")


def fold_breaks(value: Any) -> Any:
    """``value`` with each run of line breaks, and the spaces around it, as one space."""
    if isinstance(value, str):
        return _INNER_BREAKS.sub(" ", _EDGE_BREAKS.sub("", value))
    if isinstance(value, list):
        return [fold_breaks(item) for item in value]
    return value


def _fold_metadata(doc: Any) -> Any:
    """A copy of a Sigma document whose metadata line breaks are single spaces."""
    if not isinstance(doc, dict):
        return doc
    return {key: fold_breaks(value) if key in _METADATA_FIELDS else value for key, value in doc.items()}


def _is_sigma_document(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    return (all(f in doc for f in ("title", "logsource", "detection"))
            or ("title" in doc and "correlation" in doc)
            or all(f in doc for f in ("title", "logsource", "filter")))


def _referenced_names(rule: SigmaCorrelationRule) -> list[str]:
    """The rule names or ids a correlation refers to, as written."""
    from sigma.correlations import SigmaExtendedCorrelationCondition

    if rule.rules is not None:
        return [reference.reference for reference in rule.rules]
    if isinstance(rule.condition, SigmaExtendedCorrelationCondition):
        return list(rule.condition.get_referenced_rules())
    return []


def _rule_path(rule: Any) -> str | None:
    """The file a Sigma rule was loaded from, if pySigma recorded it."""
    source = getattr(rule, "source", None)
    path = getattr(source, "path", None)
    return str(path) if path is not None else None


def ruleset_format_problem(rules: list[dict[str, Any]]) -> str | None:
    """Why this JSON ruleset cannot be run as written, or None if it can."""
    for rule in rules:
        title = rule.get("title", "untitled rule")
        version = rule.get("schema_version", 1)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            return f"rule {title!r} has an invalid schema_version {version!r}"
        if version > RULESET_SCHEMA_VERSION:
            return (
                f"rule {title!r} uses ruleset schema version {version}, and this "
                f"Zircolite reads up to version {RULESET_SCHEMA_VERSION}: update Zircolite"
            )
        fulltext = rule.get("fulltext")
        if version == 3 and (not isinstance(fulltext, list) or not fulltext):
            return f"rule {title!r} lacks fulltext requirements for schema version 3"
        if version < 3 and fulltext:
            return f"rule {title!r} has fulltext requirements but uses schema version {version}"
        is_correlation = rule.get("correlation") or rule.get("result_type") == "correlation"
        if version == 3 and is_correlation and is_correlation_plan_rule(rule):
            plan = rule["correlation_plan"]
            if not isinstance(plan, dict) or plan.get("version") != 3 or plan.get("fulltext") != fulltext:
                return f"correlation rule {title!r} has inconsistent fulltext requirements"
        if version >= 2 and is_correlation and not is_correlation_plan_rule(rule):
            # Run as plain SQL, its alert rows would be reported as events.
            return f"correlation rule {title!r} has no correlation_plan"
    return None


class RulesUpdateError(Exception):
    """The downloaded rules release cannot be installed as it stands."""


def _sigma_files_in_dir(directory: Path) -> list[Path]:
    yml_files: list[Path] = []
    yaml_files: list[Path] = []
    for root, _dirs, names in os.walk(directory):
        root_path = Path(root)
        for name in names:
            norm = os.path.normcase(name)
            if norm.endswith(".yml"):
                yml_files.append(root_path / name)
            elif norm.endswith(".yaml"):
                yaml_files.append(root_path / name)
    yml_files.sort()
    yaml_files.sort()
    return yml_files + yaml_files


class RulesUpdater:
    """Install the rulesets published by the Zircolite-Rules-v2 repository.

    The repository publishes a release manifest naming every artifact with its
    SHA-256. The rulesets -- ``rules_*.json`` and ``experimental/*.json`` --
    the licence texts of their sources and the manifest itself are installed;
    reports, provenance and the repository's own tests are not. The manifest
    stays beside the rulesets because it names each one's source and licence,
    which a release built from ``rules/`` needs to credit them. Every file is
    checked against the manifest before any is installed, and one that fails
    leaves ``rules/`` as it was. The manifest arrives in the same archive, so
    this proves the download complete and consistent, not who published it.
    """

    url = "https://github.com/wagga40/Zircolite-Rules-v2/archive/refs/heads/main.zip"
    manifest_name = "release-manifest.json"
    manifest_version = 1

    def __init__(
        self,
        *,
        logger: logging.Logger | None = None,
        rules_dir: Path | None = None,
    ):
        """
        Initialize RulesUpdater.

        Args:
            logger: Logger instance (creates default if None)
            rules_dir: Where to install rulesets (resolved from the install if None)
        """
        self.logger = logger or logging.getLogger(__name__)
        self.rules_dir = rules_dir if rules_dir is not None else self._install_rules_dir()
        self._staging_dir: Path | None = None
        self._default_temp_file = f'tmp-rules-{random_suffix(4)}.zip'
        self._default_tmp_dir = f'tmp-rules-{random_suffix(4)}'
        self.tempFile = self._default_temp_file
        self.tmpDir = self._default_tmp_dir
        self.updated_rulesets: list[str] = []

    def _ensure_staging(self) -> None:
        if self.tempFile != self._default_temp_file and self.tmpDir != self._default_tmp_dir:
            return
        if self._staging_dir is None:
            parent = Path(self.rules_dir).resolve().parent
            if parent.is_dir() and os.access(parent, os.W_OK):
                with suppress(OSError):
                    self._staging_dir = Path(tempfile.mkdtemp(prefix="tmp-zircolite-rules-", dir=parent))
            if self._staging_dir is None:
                self._staging_dir = Path(tempfile.mkdtemp(prefix="tmp-zircolite-rules-"))
        if self.tempFile == self._default_temp_file:
            self.tempFile = str(self._staging_dir / "rules.zip")
        if self.tmpDir == self._default_tmp_dir:
            self.tmpDir = str(self._staging_dir / "extracted")

    def _install_rules_dir(self) -> Path:
        """The ``rules/`` directory a run would read, not the one the shell is in.

        A run resolves a relative ``rules/...`` against the install when the
        working directory has none, so rulesets written to the working directory
        would be invisible to the next run started from anywhere else.
        """
        destination = bundled_dir("rules")
        probe = destination if destination.is_dir() else destination.parent
        if probe.is_dir() and os.access(probe, os.W_OK):
            return destination
        self.logger.warning(
            f"[yellow]    [!] Cannot write to {destination}, "
            "installing rulesets into ./rules instead[/]"
        )
        return Path('rules')

    def download(self) -> None:
        import requests  # type: ignore[import-untyped]

        resp = requests.get(self.url, stream=True, timeout=30)
        resp.raise_for_status()
        total = int(resp.headers.get('content-length', 0))

        progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=40),
            DownloadColumn(),
            TransferSpeedColumn(),
            TimeRemainingColumn(),
            console=console,
            transient=True,
            disable=is_quiet(),
        )

        self._ensure_staging()
        with progress:
            task_id = progress.add_task(f"Downloading {Path(self.tempFile).name}", total=total)
            with open(self.tempFile, 'wb') as file:
                for data in resp.iter_content(chunk_size=65536):
                    size = file.write(data)
                    progress.update(task_id, advance=size)

    def unzip(self) -> None:
        self._ensure_staging()
        shutil.unpack_archive(self.tempFile, self.tmpDir, "zip")

    def _release_root(self) -> Path:
        """The repository's top directory inside the unpacked archive.

        GitHub wraps a branch archive in one folder (``Zircolite-Rules-v2-main/``).
        """
        root = Path(self.tmpDir)
        entries = list(root.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            return entries[0]
        return root

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _read_manifest(self, root: Path) -> dict[str, Any] | None:
        path = root / self.manifest_name
        if not path.is_file():
            return None
        try:
            manifest = loads(path.read_bytes())
        except JSONDecodeError as e:
            raise RulesUpdateError(f"{self.manifest_name} is not valid JSON: {e}") from e
        version = manifest.get("schema_version") if isinstance(manifest, dict) else None
        if version != self.manifest_version:
            raise RulesUpdateError(
                f"{self.manifest_name} uses schema version {version!r}, which this "
                "Zircolite does not read: update Zircolite"
            )
        if not isinstance(manifest.get("sources"), dict):
            raise RulesUpdateError(f"{self.manifest_name} lists no sources")
        return manifest

    @staticmethod
    def _build_error(source: dict[str, Any]) -> str:
        """Why the rules build could not refresh *source*, without the URL.

        requests ends its HTTP errors with the URL fetched, which differs for
        every source and hides that they all failed for one reason.
        """
        return re.sub(r"\s+for url: \S+$", "", str(source.get("error") or "")).strip()

    @staticmethod
    def _built(timestamp: object, now: datetime | None = None) -> str:
        """When a ruleset was built: its age first, since that is what matters."""
        try:
            built = datetime.fromisoformat(str(timestamp))
        except ValueError:
            return literal(timestamp) if timestamp else "at an unknown date"
        if built.tzinfo is None:
            built = built.replace(tzinfo=UTC)
        built = built.astimezone(UTC)
        seconds = max(0, int(((now or datetime.now(UTC)) - built).total_seconds()))
        age = "less than a minute ago"
        for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
            if seconds >= size:
                count = seconds // size
                age = f"{count} {unit}{'s' if count != 1 else ''} ago"
                break
        return f"{age} ({built:%Y-%m-%d %H:%M} UTC)"

    def _report_sources(self, manifest: dict[str, Any]) -> None:
        """Explain sources whose rulesets are older than their upstream.

        The rules repository rebuilds each source on its own and keeps the last
        good rulesets of one it cannot rebuild, so a stale source says nothing
        about this update: what it installed is exactly what is published.
        """
        sources = {name: s for name, s in sorted(manifest["sources"].items()) if isinstance(s, dict)}
        stale = {name: s for name, s in sources.items() if s.get("status") == "stale"}
        if stale:
            errors = {self._build_error(s) for s in stale.values()}
            shared = errors.pop() if len(errors) == 1 else ""
            if len(sources) == 1:
                scope = "its only source"
            elif len(stale) == len(sources):
                scope = f"any of its {len(sources)} sources"
            else:
                scope = f"{len(stale)} of its {len(sources)} sources"
            reason = f" ({literal(shared)})" if shared else ""
            lines = [
                f"[yellow]    [!] Upstream, the latest rules build could not refresh {scope}{reason}[/]",
                "        Their previous rulesets are still published and work as before; "
                "a later -U fetches newer ones once a build succeeds:",
            ]
            width = max(len(name) for name in stale)
            for name, source in stale.items():
                revision = str(source.get("revision") or "unknown")[:12]
                line = (f"          {literal(name.ljust(width))}  {literal(revision.ljust(12))}  "
                        f"built {self._built(source.get('last_success'))}")
                if not shared and (error := self._build_error(source)):
                    line += f"  [dim]{literal(error)}[/]"
                lines.append(line)
            self.logger.warning("\n".join(lines))
        for name, source in sources.items():
            if source.get("status") == "unavailable":
                error = self._build_error(source)
                reason = f" ({literal(error)})" if error else ""
                self.logger.warning(
                    f"[yellow]    [!] Upstream, no {literal(name)} rulesets have been published yet{reason}[/]"
                )

    def _selection(self, root: Path, manifest: dict[str, Any] | None) -> list[tuple[str, str | None]]:
        """(relative path, expected SHA-256) of every file to install.

        Raises RulesUpdateError when the archive and its manifest disagree.
        """
        rulesets = [p.relative_to(root).as_posix() for p in sorted(root.glob("rules_*.json"))]
        if manifest is None:
            # A release made before the manifest existed: its rulesets only, unverified.
            return [(name, None) for name in rulesets]
        rulesets += [p.relative_to(root).as_posix() for p in sorted(root.glob("experimental/*.json"))]
        # Sources publish their own rulesets; aggregates combine several of
        # them (rules_windows_all.json).
        published: dict[str, str] = {}
        for entries in (manifest["sources"], manifest.get("aggregates") or {}):
            for entry in entries.values() if isinstance(entries, dict) else ():
                if isinstance(entry, dict) and isinstance(entry.get("artifacts"), dict):
                    published.update(entry["artifacts"])

        unlisted = [name for name in rulesets if name not in published]
        if unlisted:
            raise RulesUpdateError(f"rulesets missing from {self.manifest_name}: {', '.join(unlisted)}")
        wanted = [
            name for name in published
            if (name.startswith("rules_") and "/" not in name)
            or name.startswith(("experimental/", "licenses/"))
        ]
        absent = [name for name in wanted if not (root / name).is_file()]
        if absent:
            raise RulesUpdateError(f"files listed in {self.manifest_name} are missing: {', '.join(absent)}")
        mismatched = [name for name in wanted if self._sha256(root / name) != published[name]]
        if mismatched:
            raise RulesUpdateError(f"files do not match {self.manifest_name}: {', '.join(mismatched)}")
        return [(name, published[name]) for name in sorted(wanted)]

    def install(self) -> None:
        """Check the unpacked release, then install the files that changed."""
        root = self._release_root()
        manifest = self._read_manifest(root)
        if manifest is None:
            self.logger.warning(
                f"[yellow]    [!] The rules repository publishes no {self.manifest_name}: "
                "installing its top-level rulesets unverified[/]"
            )
        selection = self._selection(root, manifest)
        if not any(name.endswith(".json") for name, _ in selection):
            raise RulesUpdateError("the downloaded archive holds no rulesets")
        if manifest is not None:
            # Last, so an interrupted install never leaves a manifest that
            # describes files it did not get to.
            selection.append((self.manifest_name, None))

        rules_dir = Path(self.rules_dir)
        rules_dir.mkdir(parents=True, exist_ok=True)
        rulesets = 0
        for name, digest in selection:
            source = root / name
            destination = rules_dir.joinpath(*name.split("/"))
            if destination.is_file() and self._sha256(destination) == (digest or self._sha256(source)):
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(source, destination)
            self.updated_rulesets.append(str(destination))
            if name.endswith(".json") and name != self.manifest_name:
                rulesets += 1
                self.logger.info(f"    [>] Updated : {make_file_link(str(destination))}")
            else:
                self.logger.debug(f"    [>] Updated : {destination}")

        if rulesets:
            self.logger.info(f"[green]    [>] {rulesets} ruleset{'s' if rulesets != 1 else ''} updated[/]")
        else:
            self.logger.info("[green]    [>] No newer rulesets: yours already match the latest release[/]")
        if manifest is not None:
            self._report_sources(manifest)

    def clean(self) -> None:
        if Path(self.tempFile).exists():
            os.remove(self.tempFile)
        if Path(self.tmpDir).exists():
            shutil.rmtree(self.tmpDir)
        if self._staging_dir is not None and self._staging_dir.exists():
            shutil.rmtree(self._staging_dir, ignore_errors=True)
            self._staging_dir = None

    def run(self) -> bool:
        """Download, check and install; False when nothing could be installed."""
        import requests  # type: ignore[import-untyped]

        try:
            self.download()
            self.unzip()
            self.install()
            return True
        except requests.exceptions.ConnectionError as e:
            self.logger.error(f"    [-] Network connection failed: {literal(e)}")
        except requests.exceptions.Timeout:
            self.logger.error(f"    [-] Download timed out after 30s: {self.url}")
        except requests.exceptions.HTTPError as e:
            self.logger.error(f"    [-] Server returned an error: {literal(e)}")
        except RulesUpdateError as e:
            self.logger.error(f"    [-] Rulesets not updated: {literal(e)}")
        except Exception as e:
            self.logger.error(f"    [-] {literal(e)}")
        finally:
            self.clean()
        return False


def pipeline_install_hint() -> str:
    """How to get a pipeline that is not installed, for this kind of install."""
    # A binary bundles the pipelines it was built with; a package manager
    # cannot add one to it.
    if getattr(sys, "frozen", False):
        return ("This build bundles only the pipelines listed; "
                "any other needs a source install of Zircolite")
    return ("You can install pipelines with your Python package manager, "
            "e.g. pdm add pysigma-pipeline-sysmon")


class UnknownPipelineError(ValueError):
    """One or more requested pySigma pipelines are not installed.

    Raised rather than logged: a Sigma rule converts without its pipeline all
    the same, only without the conditions the pipeline adds (``EventID=1`` for
    sysmon process creation, for instance), so carrying on turns every rule
    into a broader one that matches events it should not.
    """

    def __init__(self, unknown: list[str], installed: list[str]):
        self.unknown = unknown
        self.installed = installed
        self.hint = pipeline_install_hint()
        super().__init__(
            f"Unknown pipeline(s): {', '.join(unknown)}. "
            f"Installed pipelines: {', '.join(installed) or 'none'}"
        )


class RulesetHandler:
    """Handle ruleset parsing and Sigma rule conversion."""

    def __init__(
        self,
        ruleset_config: RulesetConfig | None = None,
        *,
        logger: logging.Logger | None = None,
        list_pipelines_only: bool = False,
        allow_empty_selection: bool = False,
        prepare_execution: bool = True,
    ):
        """
        Initialize RulesetHandler.

        Args:
            ruleset_config: Ruleset configuration (uses defaults if None)
            logger: Logger instance (creates default if None)
            list_pipelines_only: If True, only list available pipelines and return
            allow_empty_selection: Permit explicit selection to exclude all loaded rules
            prepare_execution: Warm the analysis cache and build the EventFilter
        """
        cfg = ruleset_config or RulesetConfig()

        self.logger = logger or logging.getLogger(__name__)
        self.saveRuleset = cfg.save_ruleset
        self.rulesetPathList = cfg.ruleset
        self.time_field = cfg.time_field
        self.timestamp_format = cfg.timestamp_format
        self.selection = RuleSelection.build(cfg.rule_filters, cfg.statuses, cfg.include_tags,
                                             cfg.exclude_tags, cfg.min_level)
        # Rules read before the selection, so an empty one can say why
        self.loaded_rule_count = 0
        self.ruleset_load_failed = False
        self.empty_selection_allowed = False
        # The native Sigma paths converted in this run, if any
        self.yaml_paths: list[Path] = []
        self.pipelines = []
        self.event_filter: EventFilter | None = None  # Will be populated after loading

        if list_pipelines_only or cfg.pipeline:
            from sigma.plugins import InstalledSigmaPlugins

            # Validators are unused and would load pySigma's pickle-backed cache.
            plugins = InstalledSigmaPlugins.autodiscover(include_validators=False)
            pipeline_list = list(plugins.get_pipeline_resolver().pipelines)
            if list_pipelines_only:
                self.logger.info("[+] Installed pipelines : " + ", ".join(pipeline_list)
                                 + f"\n    {pipeline_install_hint()}")
                self.rulesets = []
                return
            requested = [item for pipeline in cfg.pipeline or () for item in pipeline]
            unknown = [name for name in dict.fromkeys(requested) if name not in pipeline_list]
            if unknown:
                raise UnknownPipelineError(unknown, pipeline_list)
            self.pipelines = [plugins.pipelines[name]() for name in requested]

        raw_rulesets = self.ruleset_parsing()
        # Flatten list of rulesets into a single list of rules
        loaded_rules = [
            item for sub_ruleset in raw_rulesets if sub_ruleset for item in sub_ruleset
        ]
        self.loaded_rule_count = len(loaded_rules)
        # Before duplicate removal, so a rule left out cannot take with it
        # another rule that shares its SQL.
        self.rulesets = select_rules(loaded_rules, self.selection, self.logger)
        self.empty_selection_allowed = (
            allow_empty_selection and not self.rulesets and bool(loaded_rules)
            and not self.ruleset_load_failed and bool(self.selection.flags())
            and all(rule.get("rule") for rule in loaded_rules)
        )

        # Sort by level FIRST so that, among duplicates sharing the same SQL,
        # the surviving rule is the highest-severity one (stable sort keeps
        # file order within a level).
        level_order = {
            "critical": 1,
            "high": 2,
            "medium": 3,
            "low": 4,
            "informational": 5
        }
        self.rulesets = sorted(self.rulesets, key=lambda d: level_order.get(d.get('level', 'informational'), float('inf')))

        # Remove duplicates based on SQL query
        unique_rules = []
        seen_keys = set()
        for rule in self.rulesets:
            # Use the SQL query as the unique key
            rule_queries = rule.get('rule')
            rule_key = tuple(rule_queries) if rule_queries else None
            if rule_key and rule_key not in seen_keys:
                seen_keys.add(rule_key)
                unique_rules.append(rule)

        self.rulesets = unique_rules

        if not self.rulesets:
            if self.empty_selection_allowed:
                self.logger.info("[+] No rules were evaluated. Rule selection excluded every loaded rule.")
            else:
                self.logger.error("[red]    [-] No rules to execute ![/]")
        else:
            count = len(self.rulesets)
            self.logger.info(f"[+] {count} {'rule' if count == 1 else 'rules'} loaded")
            self._report_unrunnable_plans()

            if not prepare_execution:
                return

            analysis_cache.warm(self.rulesets)
            self.event_filter = EventFilter(self.rulesets, logger=self.logger)
            if any(is_correlation_plan_rule(rule) for rule in self.rulesets):
                self.logger.info(
                    "[+] Event filter disabled: correlation rules read every event "
                    "(the last one sets the end of the observation window)"
                )
            elif self.event_filter.is_enabled:
                stats = self.event_filter.get_stats()
                if stats['mode'] == 'per-channel':
                    summary = f"[cyan]{stats['channels_count']}[/] channels"
                    if stats['bounded_channels_count']:
                        summary += (
                            f", [cyan]{stats['bounded_channels_count']}[/] EventID-bounded "
                            f"([cyan]{stats['channel_eventid_pairs']}[/] channel/eventID pairs)"
                        )
                    self.logger.info(f"[+] Event filter enabled: {summary}")
                    if stats['any_eventid_channels']:
                        unbounded = ", ".join(stats['any_eventid_channels'])
                        self.logger.info(f"[+]   any EventID allowed on: [cyan]{unbounded}[/]")
                else:
                    self.logger.info(
                        f"[+] Event filter enabled: [cyan]{stats['eventids_count']}[/] eventIDs"
                    )

    def _report_unrunnable_plans(self) -> None:
        """Say once, at load time, which correlation plans cannot run here.

        They stay in the ruleset, so every run also records them as rules in
        error and reports a partial status rather than a clean one.
        """
        problems: dict[str, int] = {}
        for rule in self.rulesets:
            if is_correlation_plan_rule(rule):
                problem = plan_problem(rule["correlation_plan"])
                if problem is not None:
                    problems[problem] = problems.get(problem, 0) + 1
        for problem, count in problems.items():
            self.logger.error(f"[red]    [-] {count} correlation rule(s) cannot run: {literal(problem)}[/]")

    def is_yaml(self, filepath: Path) -> bool | None:
        """Test if the file is a YAML file (including multi-document streams)."""
        if filepath.suffix in (".yml", ".yaml"):
            with open(filepath, encoding="utf-8") as file:
                content = file.read()
                try:
                    for _ in safe_load_all(content):
                        pass
                    return True
                except yaml.YAMLError:
                    return False
        return None

    def is_json(self, filepath: Path) -> bool | None:
        """Test if the file is a JSON file."""
        if filepath.suffix == ".json":
            with open(filepath, encoding="utf-8") as file:
                content = file.read()
                try:
                    loads(content)
                    return True
                except JSONDecodeError:
                    return False
        return None

    def is_valid_sigma_rule(self, filepath: Path) -> bool:
        """Check if a YAML file contains at least one Sigma rule, correlation or filter."""
        try:
            with open(filepath, encoding="utf-8") as file:
                for doc in safe_load_all(file):
                    if _is_sigma_document(doc):
                        return True
        except Exception:
            pass
        return False

    def rand_ruleset_name(self, sigma_rules: str) -> str:
        """Generate a random ruleset filename."""
        # Clean the ruleset name
        cleaned_name = ''.join(char if char.isalnum() else '-' for char in sigma_rules).strip('-')
        cleaned_name = re.sub(r'-+', '-', cleaned_name)
        return f"ruleset-{cleaned_name}-{random_suffix(8)}.json"

    @staticmethod
    def _merge_converted_queries(converted: list[dict[str, Any]]) -> dict[str, Any]:
        """Fold every query the backend produced into one Zircolite rule.

        A Sigma ``condition:`` may be a YAML list, and pySigma then returns one
        finalized rule per branch. Keeping only the first silently drops the
        others: nothing counts them, because the conversion tally is per rule,
        not per query. A Zircolite rule already carries a list of SELECTs that
        ``execute_rule`` ORs together, so the branches belong in one rule.
        """
        merged = converted[0]
        if len(converted) > 1:
            merged["rule"] = [
                query for entry in converted for query in entry.get("rule", [])
            ]
            fulltext = {(item["table"], item["field"], item["representation"])
                        for entry in converted for item in entry.get("fulltext", [])}
            if fulltext:
                merged["fulltext"] = [dict(table=table, field=name, representation=representation)
                                      for table, name, representation in sorted(fulltext)]
                merged["schema_version"] = 3
            if any("required_fields" in entry for entry in converted):
                merged["required_fields"] = sorted({
                    field for entry in converted for field in entry.get("required_fields", [])
                })
            # The branches are ORed: the rule needs one of their channels, and a
            # branch that names none leaves the rule free of any.
            for key in ("channel", "eventid"):
                if key in merged:
                    branches = [entry.get(key) or [] for entry in converted]
                    merged[key] = (list(dict.fromkeys(value for branch in branches for value in branch))
                                   if all(branches) else [])
        return merged

    def convert_sigma_rules(self, backend: Any, rule: Any) -> dict[str, Any] | None:
        """Convert a single Sigma rule using the provided backend."""
        try:
            converted = backend.convert_rule(rule, "zircolite")
            if not converted:
                return None
            return self._merge_converted_queries(converted)
        except Exception as e:
            self.logger.debug(f"[red]    [-] Cannot convert rule '{rule!s}' : {e}[/]")
            return None

    def convert_correlation_rule(
        self, backend: Any, rule: SigmaCorrelationRule
    ) -> dict[str, Any] | None:
        """Convert a Sigma correlation rule using the provided backend."""
        try:
            converted = backend.convert_correlation_rule(rule, "zircolite")
            if not converted:
                return None
            result = self._merge_converted_queries(converted)
            result["correlation"] = True
            return result
        except Exception as e:
            title = getattr(rule, "title", str(rule))
            self.logger.debug(f"[red]    [-] Cannot convert correlation rule '{title}' : {e}[/]")
            return None

    def _sigma_backend(self, pipelines: list[Any]) -> Any:
        """The SQLite backend, with the pipelines applied by priority, then in the order given."""
        from sigma.backends.sqlite import sqlite
        from sigma.processing.resolver import ProcessingPipelineResolver

        pipeline_resolver = ProcessingPipelineResolver()
        # pySigma's resolve() sorts by (priority, name). The priority is the
        # pipeline's own claim to run first: sysmon (5) must turn generic log
        # sources into Sysmon ones before windows-logsources (10) adds their
        # Channel, whichever comes first on the command line. Equal priorities
        # would fall back to the display name, and "Add Channel condition..."
        # would then run before "Map generic log sources..." (windows-audit) and
        # leave Security rules without a Channel, so ties keep the user's order.
        original_priorities = [p.priority for p in pipelines]
        order = sorted(range(len(pipelines)), key=lambda i: (original_priorities[i], i))
        try:
            for rank, index in enumerate(order):
                pipelines[index].priority = rank
            for pipeline in pipelines:
                pipeline_resolver.add_pipeline_class(pipeline)
            combined_pipeline = pipeline_resolver.resolve([pipelines[i].name for i in order])
        finally:
            for pipeline, orig in zip(pipelines, original_priorities, strict=True):
                pipeline.priority = orig
        # row_id is the logs table's integer primary key: correlation evidence
        # names events by it.
        backend = sqlite.sqliteBackend(
            combined_pipeline, timestamp_field=self.time_field, event_id_field="row_id",
            timestamp_format=self.timestamp_format, fulltext_field=FULLTEXT_FIELD,
        )
        backend.init_processing_pipeline("zircolite")
        return backend

    def _resolve_references(self, merged: SigmaCollection) -> SigmaCollection:
        """Resolve correlation references, dropping only the correlations that cannot be.

        pySigma resolves a whole collection at once, and one correlation naming
        a rule nobody loaded fails it -- every rule of every path with it. A
        correlation that depends on a dropped one is dropped in turn.
        """
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
        from sigma.exceptions import SigmaRuleNotFoundError

        rules: list[Any] = list(merged.rules)
        while True:
            # Filters were applied when the paths were merged; none are passed again.
            collection = SigmaCollection(init_rules=rules, resolve_references=False)
            broken: dict[int, tuple[Any, str]] = {}
            for rule in collection.rules:
                if not isinstance(rule, SigmaCorrelationRule):
                    continue
                for name in _referenced_names(rule):
                    try:
                        collection[name]
                    except SigmaRuleNotFoundError:
                        broken[id(rule)] = (rule, name)
                        break
            if not broken:
                break
            for rule, name in broken.values():
                self.logger.error(
                    f"[red]    [-] Correlation '{literal(rule.title)}' ({literal(_rule_path(rule) or 'unknown file')}) "
                    f"references '{literal(name)}', which no loaded rule defines: skipped[/]"
                )
            rules = [rule for rule in rules if id(rule) not in broken]
        collection.resolve_rule_references()
        return collection

    def sigma_rules_to_ruleset(
        self, sigma_rules_list: Sequence[Path | str], pipelines: list[Any],
        *, parsed_yaml: dict[Path, list[Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Convert Sigma rules to Zircolite ruleset format.

        Every path goes into one collection, so a correlation can name a rule
        defined in another file or directory, and a Sigma filter applies to the
        rules of every path. Each path still gets its own conversion summary
        and, with --save-ruleset, its own saved ruleset.
        """
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
        from sigma.exceptions import SigmaRuleLocation

        paths = [Path(p) for p in sigma_rules_list]
        documents: list[SigmaCollection] = []
        # Resolved file -> index of the path it was loaded from
        origin: dict[Path, int] = {}
        origin_by_str: dict[str, int] = {}
        invalid = [0] * len(paths)
        unloadable = [0] * len(paths)
        parsed_yaml = parsed_yaml or {}
        for index, path in enumerate(paths):
            files = _sigma_files_in_dir(path) if path.is_dir() else [path]
            loaded_path = False
            for file in files:
                resolved = file.resolve()
                if resolved in origin:
                    loaded_path = True
                    continue
                docs: list[Any] = []
                try:
                    if resolved in parsed_yaml:
                        docs = parsed_yaml.pop(resolved)
                    else:
                        with open(file, encoding="utf-8") as handle:
                            docs.extend(safe_load_all(handle))
                except Exception as e:
                    # A later malformed document used to fail conversion after
                    # validation had accepted the first rule in the stream.
                    if any(_is_sigma_document(doc) for doc in docs):
                        self.logger.error(f"[red]    [-] Cannot load {literal(file)}: {literal(e)}[/]")
                        unloadable[index] += 1
                    else:
                        invalid[index] += 1
                    continue
                if not any(_is_sigma_document(doc) for doc in docs):
                    invalid[index] += 1
                    continue
                try:
                    # As SigmaCollection.load_ruleset does: filters are collected per
                    # file and applied once, over every rule, when the files merge.
                    # from_yaml uses PyYAML's Python loader; reuse the documents
                    # already checked above, parsed with our safe C-loader fallback.
                    documents.append(SigmaCollection.from_dicts(
                        [_fold_metadata(doc) for doc in docs], source=SigmaRuleLocation(file),
                        collect_filters=True, resolve_references=False,
                    ))
                except Exception as e:
                    self.logger.error(f"[red]    [-] Cannot load {literal(file)}: {literal(e)}[/]")
                    unloadable[index] += 1
                    continue
                origin[resolved] = index
                origin_by_str[str(file)] = index
                origin_by_str[str(resolved)] = index
                loaded_path = True
            if invalid[index]:
                self.logger.debug(f"[yellow]    [!] Skipped {invalid[index]} invalid Sigma rule(s)[/]")
            if not loaded_path:
                self.logger.warning(f"[yellow]    [!] No usable Sigma documents found in {literal(path)}[/]")
                self.ruleset_load_failed = True

        if not documents:
            return []

        sqlite_backend = self._sigma_backend(pipelines)
        rule_collection = self._resolve_references(
            SigmaCollection.merge(documents, resolve_references=False)
        )
        rulesets: list[list[dict[str, Any]]] = [[] for _ in paths]
        referenced_only = [0] * len(paths)
        failed = [0] * len(paths)
        failed_titles: list[list[str]] = [[] for _ in paths]

        # Process rules with Rich progress bar
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=40),
            TextColumn("[cyan]{task.completed}/{task.total}[/]"),
            console=console,
            transient=True,
            disable=is_quiet(),
        )

        with progress:
            task_id = progress.add_task("Converting rules", total=len(rule_collection))
            for rule in rule_collection:
                rule_path = _rule_path(rule)
                if rule_path:
                    cached_index = origin_by_str.get(rule_path)
                    if cached_index is None:
                        cached_index = origin.get(Path(rule_path).resolve(), 0)
                        origin_by_str[rule_path] = cached_index
                    index = cached_index
                else:
                    index = 0
                # A rule referenced by a correlation, and not generated on its own,
                # returns no standalone query; converting it still stores the
                # predicates the correlation is compiled from. References come
                # first in the collection, so they are ready when it is.
                if not rule._output:
                    try:
                        if isinstance(rule, SigmaCorrelationRule):
                            sqlite_backend.convert_correlation_rule(rule, "zircolite")
                        else:
                            sqlite_backend.convert_rule(rule, "zircolite")
                    except Exception as e:
                        self.logger.debug(
                            f"[red]    [-] Cannot convert rule '{rule!s}' : {e}[/]"
                        )
                    referenced_only[index] += 1
                    progress.update(task_id, advance=1)
                    continue
                if isinstance(rule, SigmaCorrelationRule):
                    converted_rule = self.convert_correlation_rule(
                        sqlite_backend, rule
                    )
                else:
                    converted_rule = self.convert_sigma_rules(sqlite_backend, rule)
                if converted_rule is None:
                    failed[index] += 1
                    failed_titles[index].append(str(getattr(rule, "title", None) or rule_path or "untitled rule"))
                else:
                    rulesets[index].append(converted_rule)
                progress.update(task_id, advance=1)

        combined_ruleset: list[dict[str, Any]] = []
        for index, path in enumerate(paths):
            ruleset = sorted(rulesets[index], key=lambda d: d.get('level', 'informational'))
            if failed[index] and (path.is_file() or not ruleset):
                self.ruleset_load_failed = True
            summary_parts = [f"Converted [cyan]{len(ruleset)}[/] rules"]
            if len(paths) > 1:
                summary_parts.append(f" from {literal(path)}")
            detail_parts = []
            if invalid[index]:
                detail_parts.append(f"{invalid[index]} invalid skipped")
            if unloadable[index] or failed[index]:
                detail_parts.append(f"{unloadable[index] + failed[index]} failed")
            if detail_parts:
                summary_parts.append(f" [dim]({', '.join(detail_parts)})[/]")
            self.logger.info("".join(summary_parts))
            if failed_titles[index]:
                # A warning, so that --quiet does not hide rules that will not run.
                names = failed_titles[index]
                shown = ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")
                self.logger.warning(
                    f"[yellow]   [!] {len(names)} rule(s) could not be converted and will not run: "
                    f"{literal(shown)} (use --debug for the error)[/]"
                )

            if self.saveRuleset:
                temp_ruleset_name = self.rand_ruleset_name(str(path))
                with open(temp_ruleset_name, "w", encoding="utf-8") as outfile:
                    outfile.write(
                        dumps_indented(ruleset).decode("utf-8")
                    )
                self.logger.info(f"[+] Saved ruleset as : {make_file_link(temp_ruleset_name)}")

            combined_ruleset.extend(ruleset)

        return combined_ruleset

    def ruleset_parsing(self) -> list[list[dict[str, Any]]]:
        """Parse and convert rulesets from files or directories."""
        ruleset_list = []
        yaml_paths: list[Path] = []
        parsed_yaml: dict[Path, list[Any]] = {}
        for ruleset in self.rulesetPathList:
            ruleset_path = Path(ruleset)
            if not ruleset_path.exists():
                self.ruleset_load_failed = True
                self.logger.warning(f"[yellow]    [!] Ruleset path does not exist: {literal(ruleset_path)}[/]")
                continue
            if ruleset_path.is_file():
                if ruleset_path.suffix == ".json":
                    try:
                        with open(ruleset_path, "rb") as f:
                            parsed = loads(f.read().removeprefix(b"\xef\xbb\xbf"))
                        # A Zircolite ruleset is an array of rule objects. Well-formed
                        # JSON of any other shape reached the rule loop and died on a
                        # bare AttributeError naming neither the file nor the problem.
                        if not isinstance(parsed, list) or not all(
                            isinstance(rule, dict) for rule in parsed
                        ):
                            self.ruleset_load_failed = True
                            self.logger.error(
                                f"[red]    [-] {literal(ruleset_path)} is not a Zircolite "
                                "ruleset: expected a JSON array of rule objects[/]"
                            )
                            continue
                        problem = ruleset_format_problem(parsed)
                        if problem is not None:
                            self.ruleset_load_failed = True
                            self.logger.error(f"[red]    [-] Cannot load {literal(ruleset_path)}: {literal(problem)}[/]")
                            continue
                        ruleset_list.append(parsed)
                        self.logger.info(f"    [>] Loaded compiled ruleset {make_file_link(str(ruleset_path))}")
                    except JSONDecodeError:
                        self._unrecognized_ruleset(ruleset_path)
                    except Exception as e:
                        self.ruleset_load_failed = True
                        self.logger.error(f"[red]    [-] Cannot load {literal(ruleset_path)} {literal(e)}[/]")
                elif ruleset_path.suffix in (".yml", ".yaml"):
                    try:
                        with open(ruleset_path, encoding="utf-8") as handle:
                            parsed_yaml[ruleset_path.resolve()] = list(safe_load_all(handle))
                    except yaml.YAMLError:
                        self._unrecognized_ruleset(ruleset_path)
                        continue
                    except (OSError, UnicodeError) as e:
                        self.ruleset_load_failed = True
                        self.logger.error(f"[red]    [-] Cannot load {literal(ruleset_path)}: {literal(e)}[/]")
                        continue
                    self.logger.info(f"    [>] Converting Sigma rules from {make_file_link(str(ruleset_path))}")
                    yaml_paths.append(ruleset_path)
                else:
                    self._unrecognized_ruleset(ruleset_path)
            elif ruleset_path.is_dir():  # Directory
                self.logger.info(f"    [>] Converting Sigma rules from {make_file_link(str(ruleset_path))}")
                yaml_paths.append(ruleset_path)
        self.yaml_paths = yaml_paths
        if yaml_paths:
            # One collection for every path, so correlations resolve across them
            try:
                ruleset_list.append(self.sigma_rules_to_ruleset(yaml_paths, self.pipelines, parsed_yaml=parsed_yaml))
            except Exception as e:
                self.ruleset_load_failed = True
                names = ", ".join(str(path) for path in yaml_paths)
                self.logger.error(f"[red]    [-] Cannot convert {literal(names)} {literal(e)}[/]")
        return ruleset_list

    def _unrecognized_ruleset(self, path: Path) -> None:
        self.ruleset_load_failed = True
        self.logger.warning(
            f"[yellow]    [!] Skipping unrecognized ruleset file "
            f"(not a valid JSON ruleset or Sigma YAML file): {literal(path)}[/]"
        )
