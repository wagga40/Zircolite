"""Private source-value search text and its SQLite provenance."""

import sqlite3
from typing import Any

from .flatten_kernel import source_values

FIELD = "_sigma_fulltext"
PROVENANCE = "_zircolite_fulltext"
REPRESENTATION = "source-values-v1"

__all__ = ["FIELD", "PROVENANCE", "REPRESENTATION", "needs_fulltext", "reserved_name_users", "source_values"]


def _provenance_exists(connection: sqlite3.Connection) -> bool:
    existing = connection.execute(
        "SELECT type FROM sqlite_master WHERE lower(name)=lower(?)", (PROVENANCE,)
    ).fetchone()
    if existing is None:
        return False
    columns = connection.execute(f'PRAGMA table_info("{PROVENANCE}")').fetchall()
    shape = [(row[1], row[2].upper(), row[3], row[4], row[5]) for row in columns]
    if existing[0] != "table" or shape != [
        ("source_table", "TEXT", 0, None, 1),
        ("field", "TEXT", 1, None, 0),
        ("representation", "TEXT", 1, None, 0),
    ]:
        raise ValueError("Keyword search provenance table is unrelated; re-ingest events")
    rows = connection.execute(
        'SELECT source_table, field, representation FROM "_zircolite_fulltext"'
    ).fetchall()
    if rows != [("logs", FIELD, REPRESENTATION)]:
        raise ValueError("Keyword search provenance table is unrelated; re-ingest events")
    return True


def ensure_provenance(connection: sqlite3.Connection) -> None:
    """Record the representation without adopting an unrelated private table."""
    if not _provenance_exists(connection):
        if connection.execute("SELECT 1 FROM logs LIMIT 1").fetchone() is not None:
            raise ValueError("Existing logs lack keyword search provenance; re-ingest events")
        connection.execute(
            f'CREATE TABLE "{PROVENANCE}" ('
            'source_table TEXT PRIMARY KEY, field TEXT NOT NULL, representation TEXT NOT NULL)'
        )
        connection.execute(
            'INSERT INTO "_zircolite_fulltext" VALUES (?, ?, ?)',
            ("logs", FIELD, REPRESENTATION),
        )


def reset_provenance(connection: sqlite3.Connection) -> None:
    """Drop only Zircolite's own provenance when resetting captured logs."""
    if _provenance_exists(connection):
        connection.execute('DROP TABLE "_zircolite_fulltext"')


def require_provenance(connection: sqlite3.Connection, requirements: list[dict]) -> None:
    """Reject old or foreign databases before a keyword rule runs."""
    for item in requirements:
        if item.get("table", "").strip('"').lower() != "logs" or item.get("field", "").lower() != FIELD:
            raise ValueError("Keyword search source is unavailable; re-ingest events with Zircolite")
    if not _provenance_exists(connection):
        raise ValueError("Keyword search provenance is unavailable; re-ingest events with Zircolite")


def needs_fulltext(rulesets: list) -> bool:
    """Whether any loaded rule or correlation plan searches the original event values."""
    return any(rule.get("fulltext") or
               (isinstance(rule.get("correlation_plan"), dict) and rule["correlation_plan"].get("fulltext"))
               for rule in rulesets)


def reserved_name_users(field_config: dict) -> list[str]:
    """The mappings, aliases and transforms of a field configuration that claim the reserved name.

    A transform is listed whether it is enabled or not: the name is refused
    wherever it is configured, so that enabling a transform later cannot turn
    a working configuration into a failing one.
    """
    def reserved(name: Any) -> bool:
        return isinstance(name, str) and name.lower() == FIELD

    users = [f"mappings: {source}" for source, target in (field_config.get("mappings") or {}).items() if reserved(target)]
    users += [f"alias: {source}" for source, target in (field_config.get("alias") or {}).items() if reserved(target)]
    users += [f"transforms: {field}" for field, specs in (field_config.get("transforms") or {}).items()
              if any(isinstance(spec, dict) and reserved(spec.get("alias_name")) for spec in specs or ())]
    return users


def clean(value: Any) -> Any:
    """Remove private search text from ordinary rows and nested evidence."""
    if isinstance(value, dict):
        return {key: clean(item) for key, item in value.items()
                if not (isinstance(key, str) and key.lower() == FIELD)}
    if isinstance(value, list):
        return [clean(item) for item in value]
    return value
