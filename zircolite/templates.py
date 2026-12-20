"""
Template engine for Zircolite.

This module contains:
- TemplateEngine: Jinja2 template rendering for output generation
"""

import hashlib
import io
import logging
import os
import secrets
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jinja2 import Environment

from .attack import extract_attack_tactics, extract_attack_techniques
from .config import TemplateConfig
from .console import literal
from .exports import (
    COPY_BYTES,
    ROW_EXPORTS,
    SPOOLED_EXPORTS,
    export_rows,
    export_sarif,
    flat_json,
    timesketch_event_fields,
    write_export,
)
from .progress import Steps

_LEVEL_ORDER = {'unknown': -1, 'informational': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
_LEVEL_COLOR = {
    'critical': '#ff0000',
    'high': '#ff6600',
    'medium': '#ffcc00',
    'low': '#66ff66',
    'informational': '#aaffaa',
}

# Content, not filenames: a customized or shadowed template must still run
# through Jinja with full matches. A changed shipped template safely falls back
# until its exporter (zircolite/exports.py) and this fingerprint are updated together.
_BUILTIN_TEMPLATES = {
    "e5573b8994c4e0a5194b6a88dd8d2841737ce2fd09fa409a570d25ebb2e40212": "ndjson",
    "42695f66f3ae4b6c9bf5f50d142858640e8249972fe6794bea7ff6f808829879": "splunk",
    "cc54c06961c0ab4843a07c8ea954374c9fd1f0d8984e9e5f9fc1878ef8a5ae3a": "splunk-id",
    "7c599de902ae202905f0b5a47d73ca02ed5cc4d0219f88984736ea236d65ede2": "elk",
    "1b8116b58b49905be68271bc3cc4bd7e24a14ce720c044ed3713b8376c1e6837": "zinc",
    "bf6095d3fe35877354f0a6333ee87dea170e4a21147ad1bafa6d365b083bcadf": "timesketch",
    "d5711e794b09c9d7ffd7fcedb486fbb53a834ba5c2457f70e14c449521233679": "navigator",
    "e0d63184d3f4f14502382aa1a219534366e0f18bbe69dee9e9c39e8c27556811": "summary",
    "5a0447663a39af4cfbf383e593c646fc0dbd1a221aae96349ed06802ed5ef460": "sarif",
}


def _builtin_template(source: str) -> str | None:
    return _BUILTIN_TEMPLATES.get(hashlib.sha256(source.encode("utf-8")).hexdigest())


def builtin_template_kind(path: Path) -> str | None:
    """Return the built-in exporter name matching ``path``'s contents, or None."""
    return _builtin_template(path.read_text(encoding="utf-8"))


def _count_label(count: int, singular: str) -> str:
    return singular if count == 1 else f"{singular}s"


def _format_rule_summary(rule: dict) -> str:
    title = rule.get('title') or 'Unknown Rule'
    rule_id = rule.get('id')
    return f"{title} ({rule_id})" if rule_id else title


def _rule_sort_key(rule: dict) -> tuple:
    return (-_LEVEL_ORDER.get(rule.get('level', 'unknown'), -1), _format_rule_summary(rule))


def _collect_navigator_techniques(data: list) -> list:
    """Build a deduplicated ATT&CK Navigator technique list from detection results.

    For each unique technique/tactic pair found across all detections, the
    entry carries the total event count and the highest severity level seen.
    """
    merged: dict = {}
    for elem in data:
        tags = elem.get('tags', [])
        tactics = extract_attack_tactics(tags) or [None]
        techniques = extract_attack_techniques(tags)
        level = str(elem.get('rule_level') or 'unknown').lower()
        count = int(elem.get('count') or 0)
        rule = {
            'title': elem.get('title', ''),
            'id': elem.get('id', ''),
            'level': level,
        }

        for tid in techniques:
            for tactic in tactics:
                key = (tid, tactic)
                if key not in merged:
                    merged[key] = {
                        'techniqueID': tid,
                        'tactic': tactic,
                        'score': 0,
                        'level': level,
                        'rules': {},
                    }

                entry = merged[key]
                entry['score'] += count
                if _LEVEL_ORDER.get(level, -1) > _LEVEL_ORDER.get(entry['level'], -1):
                    entry['level'] = level
                entry['rules'][(_format_rule_summary(rule), level)] = rule

    entries = []
    for info in merged.values():
        rules = sorted(info['rules'].values(), key=_rule_sort_key)
        rule_count = len(rules)
        score = info['score']
        level = info['level']
        entry = {
            'techniqueID': info['techniqueID'],
            'tactic': info['tactic'],
            'score': score,
            'color': _LEVEL_COLOR.get(level, '#aaaaaa'),
            'comment': (
                f"{score} {_count_label(score, 'hit')} across "
                f"{rule_count} {_count_label(rule_count, 'rule')}; max severity: {level}"
            ),
            'metadata': [
                {'name': 'Event Count', 'value': str(score)},
                {'name': 'Max Severity', 'value': level},
                {'name': 'Rule Count', 'value': str(rule_count)},
                {'name': 'Rules', 'value': '; '.join(_format_rule_summary(rule) for rule in rules[:5])},
            ],
        }
        entries.append(entry)
    return entries


def csv_field(value: Any) -> str:
    """Quote *value* for a CSV field, RFC 4180 style.

    ``tojson`` is the wrong tool here even though the surrounding template is
    text: it escapes for JSON, so an apostrophe in a rule title arrives as
    ``\\u0027`` and an embedded double quote as ``\\"`` rather than the doubled
    ``""`` a CSV reader expects. Newlines are folded to spaces so one rule stays
    on one row.
    """
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return '"' + text.replace('"', '""') + '"'


def _make_jinja2_env() -> Environment:
    """Create a Jinja2 Environment with Zircolite-specific filters.

    Autoescaping stays off deliberately. Every template renders a machine
    format -- JSON for Splunk, Elastic and Zinc, NDJSON for
    Timesketch, JSON for SARIF and ATT&CK Navigator, CSV for the summary --
    and HTML-escaping a command line inside a JSON string would corrupt it.
    Values are escaped for their real target instead: ``tojson`` for the JSON
    formats, ``csv_field`` for the CSV one.

    A template that emits HTML would need `autoescape=True`; none ships.
    """
    env = Environment(autoescape=False)  # noqa: S701 - see docstring
    env.filters['csv_field'] = csv_field
    env.filters['flat_json'] = flat_json
    env.filters['timesketch_event_fields'] = timesketch_event_fields
    env.filters['extract_attack_techniques'] = extract_attack_techniques
    env.filters['extract_attack_tactics'] = extract_attack_tactics
    env.globals['collect_navigator_techniques'] = _collect_navigator_techniques
    return env


def _write_jinja_stream(
    template: Any,
    output_filename: str,
    data: list[dict[str, Any]],
    time_field: str,
    append: bool,
) -> None:
    """Stream Jinja output before replacing/updating the destination."""
    target = Path(output_filename)
    stream = template.stream(data=data, timeField=time_field)
    if append or target.exists():
        with tempfile.TemporaryFile(mode="w+b", buffering=COPY_BYTES) as staged:
            text_out = io.TextIOWrapper(staged, encoding="utf-8")
            try:
                stream.dump(text_out)
                text_out.flush()
            finally:
                text_out.detach()
            staged.seek(0)
            with target.open("ab" if append else "wb", buffering=COPY_BYTES) as output:
                shutil.copyfileobj(staged, output, COPY_BYTES)
        return
    resolved = target.resolve()
    temporary = resolved.parent / f".zircolite-{secrets.token_hex(8)}.tmp"
    try:
        with temporary.open("x", encoding="utf-8", buffering=COPY_BYTES) as handle:
            stream.dump(handle)
        os.replace(temporary, resolved)
    finally:
        temporary.unlink(missing_ok=True)


class TemplateEngine:
    """Engine for generating output from Jinja2 templates."""

    def __init__(
        self,
        template_config: TemplateConfig | None = None,
        *,
        logger: logging.Logger | None = None,
        sources: dict[str, str] | None = None,
    ):
        """
        Initialize TemplateEngine.

        Args:
            template_config: Template configuration (uses defaults if None)
            logger: Logger instance (creates default if None)
        """
        cfg = template_config or TemplateConfig()

        self.logger = logger or logging.getLogger(__name__)
        self.template = cfg.template
        self.template_output = cfg.template_output
        self.time_field = cfg.time_field
        self.append = cfg.append
        self.written_outputs: list[str] = []
        self.sources = dict(sources or {})
        self._jinja_env: Environment | None = None

    def _env(self) -> Environment:
        if self._jinja_env is None:
            self._jinja_env = _make_jinja2_env()
        return self._jinja_env

    def _source(self, filename: str) -> str:
        if filename in self.sources:
            return self.sources[filename]
        with open(filename, encoding="utf-8") as handle:
            return handle.read()

    def needs_matches(self) -> bool:
        """Capture the shipped templates before deciding whether the CLI can drop matches.

        Summary templates need rule summaries only, and the CLI renders row
        exports as the rules run (``row_exports``); only a custom template
        needs every match kept. Rendering uses these same contents, so a file
        edited during ingestion cannot ask for discarded matches.
        """
        needs_matches = False
        for spec in self.template:
            try:
                source = self._source(spec[0])
            except (OSError, UnicodeError):
                # Preserve the normal rendering error/reporting path.
                needs_matches = True
                continue
            if _builtin_template(source) is None:
                needs_matches = True
            else:
                self.sources[spec[0]] = source
        return needs_matches

    def row_exports(self) -> dict[str, str]:
        """The captured shipped spooled exports, template file to kind."""
        kinds = {name: _builtin_template(source) for name, source in self.sources.items()}
        return {name: kind for name, kind in kinds.items() if kind in SPOOLED_EXPORTS}

    def generate_from_template(
        self,
        template_file: str,
        output_filename: str,
        data: list[dict[str, Any]],
        append: bool | None = None,
        *,
        spooled: Callable[[str, str, bool], None] | None = None,
    ) -> bool:
        """Use Jinja2 to output data in a specific format. True when written.

        If ``append`` is ``None``, the engine-wide ``self.append`` setting is
        used. Pass ``True``/``False`` explicitly to override per-call.
        ``spooled(kind, output, append)`` writes a shipped export that
        was rendered as the rules ran, instead of rendering ``data``.
        """
        try:
            source = self._source(template_file)
            kind = _builtin_template(source)
            should_append = self.append if append is None else append
            if kind in SPOOLED_EXPORTS and spooled is not None:
                spooled(kind, output_filename, should_append)
                return True
            with Steps() as steps:
                steps("Writing", item=os.path.basename(output_filename))
                if kind == "sarif":
                    write_export(output_filename, export_sarif(data), should_append)
                    return True
                if kind in ROW_EXPORTS:
                    write_export(output_filename, export_rows(kind, data, self.time_field), should_append)
                    return True
                template = self._env().from_string(source)
                _write_jinja_stream(template, output_filename, data, self.time_field, should_append)
            return True
        except Exception as e:
            # The message has to name the cause: a pipeline that consumes the
            # template output cannot re-run the whole analysis with --debug
            self.logger.error(
                f"[red]    [-] Template error writing '{literal(output_filename)}': {literal(e)}[/]"
            )
            return False

    def run(self, data: list[dict[str, Any]], *,
            spooled: Callable[[str, str, bool], None] | None = None) -> bool:
        """Run template generation for all configured templates. True if all wrote."""
        self.written_outputs.clear()
        succeeded = True
        for template_spec, output_spec in zip(
            self.template, self.template_output, strict=True
        ):
            mode_label = "appending" if self.append else "writing"
            self.logger.info(
                f'[+] Applying template "{literal(template_spec[0])}", {mode_label} to : {literal(output_spec[0])}'
            )
            if self.generate_from_template(
                template_spec[0], output_spec[0], data, spooled=spooled
            ):
                self.written_outputs.append(output_spec[0])
            else:
                succeeded = False
        return succeeded
