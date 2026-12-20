"""
Log line and XML conversion helpers for Zircolite.

This module contains the EvtxExtractor class, which turns individual raw log
lines or XML elements into event dictionaries. It is used by the streaming
processor for the formats that need conversion before flattening:
- Auditd log lines
- Sysmon for Linux log lines (syslog header + XML)
- XML events (EVTX exports, EVTXtract output)
"""

import logging
import re
import time
from typing import Any

from .config import ExtractorConfig

_etree: Any = None


def _get_etree() -> Any:
    """Import lxml.etree on first XML parse so non-XML runs skip loading it."""
    global _etree
    if _etree is None:
        from lxml import etree  # type: ignore[attr-defined]

        _etree = etree
    return _etree

# auditd key=value pairs: values may be double/single-quoted (with spaces) or bare.
# A key can only start where a run of key characters starts: from anywhere
# inside the run the key would end at the same place, so it would fail the
# same way. The lookbehind says so up front; without it a long run with no
# '=' after it (tampered or forged logs) is rescanned from every character,
# which is quadratic in the line length.
_AUDITD_ATTR_RE = re.compile(r"(?<![\w\[\].])([\w\[\].]+)=(\"[^\"]*\"|'[^']*'|\S*)")

# ENRICHED logs (auditd's default log_format) append interpreted fields after a
# 0x1D separator, each named as the upper-case spelling of the raw field it
# interprets: syscall=59 ... \x1dSYSCALL=execve EUID="www-data". SQLite folds
# column names, so the two spellings cannot both keep their name. For these
# fields the interpreted value takes the name: a syscall number only means
# something alongside the architecture, and Sigma rules name the call
# (SYSCALL: execve). The raw value moves to "<name>Raw" (no separator: column
# names lose every non-alphanumeric character when events are flattened).
_AUDITD_ENRICHED_WINS = frozenset({"arch", "syscall"})
# For every other collision (AUID, UID, EUID, OUID, SADDR, ...) the raw value
# keeps the name, because the interpretation is a lookup in the logging host's
# own tables and rules match the number (euid: 33). The interpreted value is
# kept as "<NAME>Enriched".


def _strip_quotes(value: str) -> str:
    """Remove one pair of matching surrounding quotes, and only those."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


_INT_START_CHARS = "0123456789+- \t\r\n"


def _clean_tag(tag: str) -> str:
    """Remove any namespace from an XML tag, not only the Event one.

    UserData payloads declare their own, e.g. <LogFileCleared
    xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">,
    and the EVTX parser drops it from field names too.
    """
    return tag.split("}", 1)[1] if tag.startswith("{") else tag


def _element_text(elem: Any) -> str | None:
    """Include field text following comments and processing instructions."""
    if not len(elem):
        return elem.text
    parts = [elem.text] if elem.text is not None else []
    parts.extend(
        sub.tail for sub in elem
        if not isinstance(sub.tag, str) and sub.tail
    )
    return "".join(parts) if parts else None


class EvtxExtractor:
    """Convert raw log lines and XML events to event dictionaries."""

    def __init__(
        self,
        extractor_config: ExtractorConfig | None = None,
        *,
        logger: logging.Logger | None = None
    ):
        """
        Initialize EvtxExtractor.

        Args:
            extractor_config: Extractor configuration (uses defaults if None)
            logger: Logger instance (creates default if None)
        """
        cfg = extractor_config or ExtractorConfig()

        self.logger = logger or logging.getLogger(__name__)

        self.encoding = cfg.encoding

    def get_time(self, line: str) -> str:
        """Extract timestamp from auditd log line.

        auditd timestamps are epoch seconds (UTC); render them in UTC so results
        do not depend on the analysis machine's local timezone.
        """
        try:
            parts = line.replace("msg=audit(", "").replace("):", "").split(":")
            return time.strftime(
                "%Y-%m-%d %H:%M:%S", time.gmtime(float(parts[0]))
            )
        except (ValueError, IndexError, OSError):
            return ""

    def auditd_line_to_json(self, auditd_line: str) -> dict[str, Any]:
        """Convert auditd logs to JSON. Code from https://github.com/csark/audit2json."""
        event = {}
        # According to auditd specs https://github.com/linux-audit/audit-documentation/wiki/SPEC-Audit-Event-Enrichment
        # a GS ASCII character, 0x1D, separates the original fields from the
        # translated ones. They are parsed separately: a translated field has
        # the upper-case name of the original it translates.
        line, _, enriched = auditd_line.partition('\x1d')
        # Regex parsing preserves quoted values containing spaces and
        # embedded quotes
        for match in _AUDITD_ATTR_RE.finditer(line):
            key, value = match.group(1), match.group(2)
            # Test the key, not the whole pair: an EXECVE argument can contain
            # the literal text "msg=audit(" (a grep pattern, for instance) and
            # must not be mistaken for the record header.
            if key == "msg" and value.startswith("audit("):
                event['timestamp'] = self.get_time(match.group(0))
                continue
            # Strip only the surrounding quotes, not quotes inside the value
            value = _strip_quotes(value)
            if key == "msg" and "=" in value:
                # USER_* records carry an enriched key=value payload in
                # msg='...'; flatten it so fields like acct/exe/res stay
                # queryable by rules
                for sub in _AUDITD_ATTR_RE.finditer(value):
                    sub_key, sub_value = sub.group(1), _strip_quotes(sub.group(2))
                    if sub_key:
                        event[sub_key] = sub_value.rstrip()
                continue
            if key:
                event[key] = value.rstrip()
        if enriched:
            self._add_auditd_enriched_fields(event, enriched)
        if "host" not in event:
            event['host'] = 'offline'
        return event

    @staticmethod
    def _add_auditd_enriched_fields(event: dict[str, Any], enriched: str) -> None:
        """Merge the fields after 0x1D without two keys differing only in case."""
        existing = {key.lower(): key for key in event}
        for match in _AUDITD_ATTR_RE.finditer(enriched):
            key, value = match.group(1), _strip_quotes(match.group(2)).rstrip()
            # SADDR={ saddr_fam=inet laddr=... lport=... }: the brace opens a
            # group whose members parse as fields of their own
            if not key or value == "{":
                continue
            raw_key = existing.get(key.lower())
            if raw_key is None:
                event[key] = value
            elif key.lower() in _AUDITD_ENRICHED_WINS:
                event[f"{raw_key}Raw"] = event.pop(raw_key)
                event[key] = value
            else:
                event[f"{key}Enriched"] = value

    def sysmon_xml_line_to_json(self, xml_line: str) -> dict[str, Any] | None:
        """Remove syslog header and convert XML data to JSON. Code from ZikyHD (https://github.com/ZikyHD)."""
        if "<Event>" not in xml_line:
            return None
        etree = _get_etree()
        try:  # isolate individual line parsing errors
            xml_line = "<Event>" + xml_line.split("<Event>", 1)[1]
            root = etree.fromstring(xml_line)
            return self.xml_to_dict(root)
        except Exception as ex:
            self.logger.debug(f"Unable to parse line \"{xml_line}\": {ex}")
            return None

    def xml_to_dict(
        self,
        event_root: Any,
        ns: str = "http://schemas.microsoft.com/win/2004/08/events/event",
    ) -> dict[str, Any]:
        """Convert XML event to dictionary structure."""
        clean_tag = _clean_tag
        element_text = _element_text
        int_start_chars = _INT_START_CHARS

        child: dict[str, Any] = {"#attributes": {"xmlns": ns}}
        for appt in event_root:
            # lxml includes comments and processing instructions in child
            # iteration; their tags are callables rather than field names.
            if not isinstance(appt.tag, str):
                continue
            node_name = clean_tag(appt.tag)
            node_value: dict[str, Any] = {}
            for elem in appt:
                if not isinstance(elem.tag, str):
                    continue
                cleaned_tag = clean_tag(elem.tag)
                raw_text = element_text(elem)
                text: Any = raw_text or ""
                if (
                    node_name == "System"
                    and raw_text
                    and raw_text[0] in int_start_chars
                    and not raw_text.startswith(("0x", "0X"))
                ):
                    # Numeric conversion is limited to System fields: EventData
                    # values stay strings, consistent with the EVTX/JSON paths.
                    try:  # noqa: SIM105 -- avoid per-element context manager overhead
                        text = int(raw_text)
                    except ValueError:
                        pass
                if cleaned_tag == "Data":
                    child_node = elem.get("Name")
                    if child_node is None:
                        # Unnamed <Data> is common (Service Control Manager
                        # 7036 and friends). Collect them into a list under
                        # "Data" so several in one event cannot overwrite each
                        # other, matching what the EVTX parser produces.
                        node_value.setdefault("Data", []).append(text)
                        continue
                elif cleaned_tag == "Qualifiers":
                    child_node = cleaned_tag
                    text = raw_text
                elif len(elem) and any(isinstance(sub.tag, str) for sub in elem):
                    # Container element (e.g. UserData payloads): flatten one
                    # level of grandchildren. Annotations alone do not make a
                    # value element a container.
                    for sub in elem:
                        if not isinstance(sub.tag, str):
                            continue
                        sub_tag = clean_tag(sub.tag)
                        node_value[sub_tag] = element_text(sub) or ""
                    continue
                else:
                    child_node = cleaned_tag
                    if raw_text is None and not elem.attrib:
                        # The EVTX parser renders such an element, <Correlation/>
                        # for one, as null; an empty <Data> stays "" in both.
                        text = None
                    elif elem.attrib:
                        # Classic providers write both, e.g.
                        # <EventID Qualifiers="16384">7045</EventID>. Keeping only
                        # the attributes would throw the EventID away.
                        node: dict[str, Any] = {"#attributes": dict(elem.attrib)}
                        if raw_text and raw_text.strip():
                            node["#text"] = text
                        text = node
                node_value[str(child_node)] = text
            child[str(node_name)] = node_value
        event = {"Event": child}
        return event
