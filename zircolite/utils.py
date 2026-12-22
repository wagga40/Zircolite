"""
Utility functions and helper classes for Zircolite.

This module contains:
- Logging initialization
- File selection/filtering utilities
- Memory tracking
- Processing mode heuristics
- Field mappings configuration loader (JSON/YAML support)
"""

import csv
import gzip
import logging
import math
import multiprocessing
import os
import random
import re
import string
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import (
    Any,
    NoReturn,
    cast,
)

import psutil
import yaml

from ._json import JSONDecodeError, dumps, loads
from .console import console, get_rich_logger

SafeLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_EXCLUDED_SENTINEL = object()

# Characters a flattened column name may keep. Field names come from log
# content, and every export template writes them out as JSON keys.
_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]")


def _configure_csv_field_limit() -> None:
    """Set once per interpreter, shared by detection and all ingestion workers."""
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


_configure_csv_field_limit()


def safe_load(stream):
    return yaml.load(stream, Loader=SafeLoader)  # noqa: S506 -- only safe loaders


def safe_load_all(stream):
    return yaml.load_all(stream, Loader=SafeLoader)


def _normalize_scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not -(1 << 63) <= value < (1 << 63):
        return float(value)
    if isinstance(value, list):
        return str(value)
    return value


def is_oversized_integer(value) -> bool:
    """Whether *value* is a Python int SQLite cannot store as an INTEGER."""
    return isinstance(value, int) and not isinstance(value, bool) and not -(1 << 63) <= value < (1 << 63)


def rounded_integer_warning(fields) -> str:
    """The one warning a run prints for integers stored as REAL."""
    names = ", ".join(sorted(fields)[:5]) + (", ..." if len(fields) > 5 else "")
    return (
        f"[yellow]   [!] Integers outside the 64-bit range were stored as floating-point "
        f"numbers and may be rounded (fields: {names})[/]"
    )


# Above this, an epoch number is milliseconds rather than seconds (1973-03-03).
_EPOCH_MS_THRESHOLD = 100_000_000_000
_DIGITS = re.compile(r"\d*")


def parse_timestamp(value: Any) -> datetime | None:
    """Parse a log timestamp into an aware UTC datetime, or None if it is not one.

    Log producers do not agree on a spelling, and comparing the spellings instead
    of the instants silently mis-filters: an epoch number sorts below every ISO
    string, and a space separator sorts below a ``T``. So this accepts what they
    actually emit -- epoch seconds or milliseconds, a trailing ``Z``, an explicit
    offset, a space instead of ``T``, fractional seconds, a bare date -- and
    returns one comparable type. Naive values are read as UTC, which is what
    Windows and auditd both write.
    """
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        seconds = value / 1000 if abs(value) >= _EPOCH_MS_THRESHOLD else value
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            return None

    if type(value) is str and len(value) >= 10 and value[4] == "-":
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=UTC)
            return parsed if parsed.tzinfo is UTC else parsed.astimezone(UTC)

    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None

    # Only the two standard epoch widths: "20240615" is a date, not an instant
    digits = text[1:] if text[0] == "-" else text
    if digits.isdigit():
        return parse_timestamp(int(text)) if len(digits) in (10, 13) else None

    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    if len(text) > 10 and text[10] == " ":
        text = text[:10] + "T" + text[11:]
    # Six fractional digits: Windows writes seven, and fromisoformat rejects a
    # dot with no digits after it
    dot = text.find(".")
    if dot != -1:
        match = _DIGITS.match(text, dot + 1)
        end = match.end() if match else dot + 1
        text = f"{text[:dot]}.{text[dot + 1:end][:6].ljust(6, '0')}{text[end:]}"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def load_field_mappings(
    config_file: str, *, logger: logging.Logger | None = None
) -> dict[str, Any]:
    """
    Load field mappings configuration from JSON or YAML file.

    Supports both JSON (.json) and YAML (.yaml, .yml) formats.
    The file format is auto-detected based on file extension.

    Args:
        config_file: Path to the field mappings configuration file
        logger: Optional logger instance for error messages

    Returns:
        Dictionary containing field mappings configuration with keys:
        - exclusions: List of field name patterns to exclude
        - useless: Values that make a field absent (default: null)
        - mappings: Dict mapping raw field names to simplified names
        - alias: Dict mapping field names to alias names
        - split: Dict defining field splitting rules
        - transforms: Dict defining field value transformations
        - transforms_enabled: Boolean flag for enabling transforms

    Raises:
        FileNotFoundError: If configuration file doesn't exist
        ValueError: If file format is unsupported or parsing fails
    """
    logger = logger or logging.getLogger(__name__)
    config_path = Path(config_file)

    # A kept copy still parses, so without this it would load quietly and
    # simply match less than config/config.yaml does.
    path_lower = config_path.name.lower()
    if path_lower in ("fieldmappings.yaml", "fieldmappings.yml"):
        logger.warning(
            "config/fieldMappings.yaml was removed in Zircolite 4.0; a copy of it lacks "
            "every mapping and transform added since 3.2.0. Use config/config.yaml instead."
        )

    if not config_path.exists():
        raise FileNotFoundError(
            f"Field mappings configuration file not found: {config_file}"
        )

    # Determine format from file extension
    suffix = config_path.suffix.lower()

    if suffix == ".json":
        # JSON format - use msgspec for speed (tolerate a UTF-8 BOM)
        with open(config_path, "rb") as f:
            try:
                config = loads(f.read().lstrip(b"\xef\xbb\xbf"))
            except JSONDecodeError as e:
                raise ValueError(f"Invalid JSON in field mappings file: {e}") from e
    elif suffix in (".yaml", ".yml"):
        # YAML format
        with open(config_path, encoding="utf-8") as f:
            try:
                config = safe_load(f)
            except yaml.YAMLError as e:
                raise ValueError(f"Invalid YAML in field mappings file: {e}") from e
    else:
        # Try to auto-detect based on content
        with open(config_path, "rb") as f:
            content = f.read()

        # Try JSON first (most common; tolerate a UTF-8 BOM)
        try:
            config = loads(content.lstrip(b"\xef\xbb\xbf"))
        except JSONDecodeError:
            # Try YAML as fallback
            try:
                config = safe_load(content.decode("utf-8-sig"))
            except (yaml.YAMLError, UnicodeDecodeError) as e:
                raise ValueError(
                    f"Unable to parse field mappings file: {config_file}. "
                    f"Supported formats: .json, .yaml, .yml"
                ) from e

    if config is None:
        config = {}

    # Ensure config is a dictionary
    if not isinstance(config, dict):
        raise ValueError(
            f"Invalid field mappings file format: {config_file}. "
            f"Expected a dictionary/object at root level."
        )

    # Validate required keys and provide defaults
    required_keys = [
        "exclusions",
        "useless",
        "mappings",
        "alias",
        "split",
        "transforms",
        "transforms_enabled",
    ]
    defaults = {
        "exclusions": [],
        "useless": [None],
        "mappings": {},
        "alias": {},
        "split": {},
        "transforms": {},
        "transforms_enabled": False,
    }

    for key in required_keys:
        if key not in config:
            logger.debug(f"Field mappings config missing '{key}', using default")
            config[key] = defaults[key]

    # Add event_filter section with minimal fallback defaults
    # (Full defaults are in config/config.yaml)
    if "event_filter" not in config:
        config["event_filter"] = {
            "enabled": True,
            "channel_fields": ["Event.System.Channel", "Channel"],
            "eventid_fields": ["Event.System.EventID", "EventID"],
        }

    # Add timestamp_detection section with minimal fallback defaults
    # (Full defaults are in config/config.yaml)
    if "timestamp_detection" not in config:
        config["timestamp_detection"] = {
            "default_field": "SystemTime",
            "auto_detect": True,
            "detection_fields": ["SystemTime", "UtcTime", "@timestamp", "timestamp"],
        }

    return config


# ---------------------------------------------------------------------------
# Compressed and archive handling
# ---------------------------------------------------------------------------

# Suffixes that indicate a compressed/archived file (inner format detected separately).
COMPRESSED_SUFFIXES = frozenset((".gz", ".bz2", ".zip", ".7z"))

# Shown when decompression fails due to wrong or missing archive password.
ARCHIVE_PASSWORD_ERROR_MESSAGE = (
    "Wrong or missing archive password. "  # noqa: S105 - a message, not a credential
    "Use --archive-password with the correct password."
)


def open_maybe_compressed(
    path: Path | str,
    mode: str = "rb",
    encoding: str | None = None,
    password: str | bytes | None = None,
    errors: str = "replace",
) -> Any:
    """Open a file, transparently decompressing gz/bz2 or extracting from a zip/7z archive.

    Args:
        path: Path-like object or string pointing to the file.
        mode: Open mode.  ``'rb'`` for binary reads; ``'rt'`` for text reads.
        encoding: Character encoding for text-mode opens (defaults to ``'utf-8'``).
        password: Archive password for encrypted ZIP or 7-Zip archives.
                  May be a ``str`` or ``bytes``.  Ignored for non-archive formats.
        errors: Decoding error policy for text-mode opens.  Defaults to
                ``'replace'`` so a single undecodable byte cannot abort a whole
                log file.

    Returns:
        A file-like object. ZIP members stream directly; 7-Zip members spool
        to an automatically removed temporary file. Closing the returned
        handle releases all owned resources.

    Raises:
        ValueError: If an archive contains zero or more than one member, or if
            decompression fails (e.g. wrong password).
        ImportError: If ``py7zr`` is not installed and a ``.7z`` file is opened.
    """
    import io

    p = Path(path)
    suffix = p.suffix.lower()
    text_mode = "t" in mode

    if suffix == ".gz":
        if text_mode:
            return gzip.open(p, mode, encoding=encoding or "utf-8", errors=errors)
        return gzip.open(p, "rb")

    if suffix == ".bz2":
        import bz2

        if text_mode:
            return bz2.open(p, mode, encoding=encoding or "utf-8", errors=errors)
        return bz2.open(p, "rb")

    if suffix == ".zip":
        import zipfile

        pwd = password.encode() if isinstance(password, str) else password
        try:
            with zipfile.ZipFile(p, "r") as zf:
                # Ignore directory entries and macOS resource-fork metadata so a
                # single real file in a macOS-created zip is still accepted
                members = [
                    m for m in zf.namelist()
                    if not m.endswith("/") and not m.startswith("__MACOSX/")
                ]
                if not members:
                    raise ValueError(f"ZIP archive '{p}' contains no files")
                if len(members) > 1:
                    raise ValueError(
                        f"ZIP archive '{p}' contains {len(members)} files; "
                        "only single-file archives are supported"
                    )
                data = zf.open(members[0], pwd=pwd)
        except NotImplementedError as e:
            # WinZip AES-encrypted members are unsupported by zipfile; this
            # clause must precede RuntimeError, its parent class
            raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from e
        except RuntimeError as e:
            # ZIP raises RuntimeError for wrong/missing password
            if "password" in str(e).lower() or "decrypt" in str(e).lower():
                raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from e
            raise
        if text_mode:
            return io.TextIOWrapper(data, encoding=encoding or "utf-8", errors=errors)
        return data

    if suffix == ".7z":
        try:
            import lzma

            import py7zr
            from py7zr.exceptions import (
                Bad7zFile,
                CrcError,
                DecompressionError,
                PasswordRequired,
            )
        except ImportError as e:
            raise ImportError(
                "The 'py7zr' package is required to read .7z files. "
                "It is a declared dependency: rerun pdm install, uv sync or poetry install"
            ) from e
        pwd_7z: str | None = (
            password.decode() if isinstance(password, bytes) else password
        )

        import tempfile

        spool = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115 -- ownership transfers to caller
        complete = False

        class _FileWriter:
            def __getattr__(self, name):
                return getattr(spool, name)

            def close(self):
                # py7zr closes its writer; the caller owns the actual handle.
                spool.flush()

            def size(self):
                return os.fstat(spool.fileno()).st_size

        class _FileFactory:
            def create(self, fname):
                return _FileWriter()

        try:
            with py7zr.SevenZipFile(p, "r", password=pwd_7z) as szf:
                names = sevenzip_members(szf)
                if not names:
                    raise ValueError(f"7-Zip archive '{p}' contains no files")
                if len(names) > 1:
                    raise ValueError(
                        f"7-Zip archive '{p}' contains {len(names)} files; "
                        "only single-file archives are supported"
                    )
                factory = _FileFactory()
                szf.extract(path=None, targets=names, factory=factory)  # type: ignore[arg-type]
                spool.seek(0)
                complete = True
        except PasswordRequired:
            raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from None
        except Bad7zFile as e:
            # Wrong password often yields "invalid block data" at CRC check
            if "invalid" in str(e).lower():
                raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from e
            raise
        except (CrcError, DecompressionError, lzma.LZMAError) as e:
            # Wrong 7z password often yields LZMAError/CrcError during decompression
            raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from e
        except EOFError as e:
            # Which of these a wrong key produces is not stable: decrypting with
            # it yields garbage, and whether that garbage trips the CRC or simply
            # runs out before the declared size varies per archive and per py7zr
            # backend. Without a password the same exception means the archive
            # really is short, and calling that a password problem would send the
            # user looking for the wrong thing.
            if pwd_7z is not None:
                raise ValueError(ARCHIVE_PASSWORD_ERROR_MESSAGE) from e
            raise ValueError(
                f"7-Zip archive '{p}' is truncated or corrupt"
            ) from e
        finally:
            if not complete:
                spool.close()
        if text_mode:
            return io.TextIOWrapper(spool, encoding=encoding or "utf-8", errors=errors)
        return spool

    # Plain file fallback
    if text_mode:
        return open(p, mode, encoding=encoding or "utf-8", errors=errors)
    return open(p, mode)


def sevenzip_members(archive) -> list[str]:
    """File members of an open 7-Zip archive, without directories or macOS metadata."""
    return [
        info.filename for info in archive.list()
        if not info.is_directory and not info.filename.startswith("__MACOSX/")
    ]


_INPUT_SIZE_CACHE_MAX = 1024
_INPUT_SIZE_CACHE: OrderedDict[tuple[str, int, int], int] = OrderedDict()
_INPUT_SIZE_CACHE_LOCK = threading.Lock()


def estimate_input_size(path: Path | str) -> int:
    """Estimate expanded bytes for scheduling without decompressing the input.

    gzip's trailer is modulo 2**32 and bzip2 has no expanded-size header, so
    their estimates remain heuristic. Runtime memory throttling still applies.
    A slice of an EVTX file (``evtx_slices.EvtxSlice``) counts its own chunks.
    """
    sliced = getattr(path, "input_size", None)
    if sliced is not None:
        return sliced
    p = Path(path)
    suffix = p.suffix.lower()
    try:
        if suffix in (".zip", ".7z", ".gz"):
            st = os.stat(path)
            size = st.st_size
            cache_key = (str(p), st.st_mtime_ns, size)
            with _INPUT_SIZE_CACHE_LOCK:
                cached = _INPUT_SIZE_CACHE.get(cache_key)
                if cached is not None:
                    _INPUT_SIZE_CACHE.move_to_end(cache_key)
                    return cached
            if suffix == ".zip":
                import zipfile
                with zipfile.ZipFile(p) as archive:
                    estimated = max(size, sum(info.file_size for info in archive.infolist() if not info.is_dir()))
            elif suffix == ".7z":
                import py7zr
                with py7zr.SevenZipFile(p) as archive:
                    estimated = max(size, sum(info.uncompressed or 0 for info in archive.list()))
            else:
                with p.open("rb") as source:
                    source.seek(-4, os.SEEK_END)
                    estimated = max(size * 4, int.from_bytes(source.read(4), "little"))
            with _INPUT_SIZE_CACHE_LOCK:
                _INPUT_SIZE_CACHE[cache_key] = estimated
                _INPUT_SIZE_CACHE.move_to_end(cache_key)
                if len(_INPUT_SIZE_CACHE) > _INPUT_SIZE_CACHE_MAX:
                    _INPUT_SIZE_CACHE.popitem(last=False)
            return estimated
        size = os.path.getsize(path)
        if suffix == ".bz2":
            return size * 8
        return size
    except Exception:
        try:
            return p.stat().st_size * (8 if suffix in COMPRESSED_SUFFIXES else 1)
        except OSError:
            return 0


# ---------------------------------------------------------------------------
# CSV and string helpers
# ---------------------------------------------------------------------------


CSV_DELIMITER_CANDIDATES = ",;\t|"


def sniff_csv_delimiter(sample: str, *, default: str = ",") -> str:
    """Pick the delimiter of a CSV sample, restricted to plausible candidates.

    ``csv.Sniffer`` can latch onto a recurring data letter (e.g. the 'y' in
    "Security"), so candidates are limited to ``CSV_DELIMITER_CANDIDATES`` and
    the result is only accepted when it actually splits the header line.
    Otherwise the first candidate that appears consistently across the first two
    lines wins, and *default* is the last resort.
    """
    lines = [line for line in sample.splitlines() if line.strip()]
    if not lines:
        return default

    try:
        sniffed = csv.Sniffer().sniff(sample, delimiters=CSV_DELIMITER_CANDIDATES)
        if lines[0].count(sniffed.delimiter) >= 1:
            return sniffed.delimiter
    except csv.Error:
        pass

    header = lines[0]
    for candidate in CSV_DELIMITER_CANDIDATES:
        count = header.count(candidate)
        if count < 1:
            continue
        if len(lines) < 2 or abs(count - lines[1].count(candidate)) <= 2:
            return candidate

    return default


# Spreadsheets treat a value starting with one of these as a formula, so an
# attacker-controlled command line or filename becomes code in the report.
_CSV_FORMULA_PREFIXES = frozenset(("=", "+", "-", "@", "\t", "\r"))


def sanitize_value_for_csv(value: Any) -> str:
    """Normalize a value for CSV output (None -> empty string).

    Newlines become spaces rather than disappearing: deleting them glued the
    adjacent lines of a multi-line PowerShell block or command line into tokens
    that never existed in the log, breaking IOC searches over the report.
    """
    if value is None:
        return ""
    if value.__class__ is str:
        text = value
    elif isinstance(value, (dict, list)):
        # A correlation alert's group keys and evidence: JSON keeps them readable
        # by a program, where str() would write Python's repr.
        text = dumps(value).decode()
    else:
        text = str(value)
    # Once "\r\n" is one space, a "\r" or "\n" left stands alone, so each kind
    # is replaced only when present: long script blocks mostly carry one.
    if "\r" in text:
        text = text.replace("\r\n", " ").replace("\r", " ")
    if "\n" in text:
        text = text.replace("\n", " ")
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        text = "'" + text
    return text


def sanitize_row_for_csv(row: dict[str, Any]) -> dict[str, str]:
    """Return a new dict with all values sanitized for CSV output."""
    return {k: sanitize_value_for_csv(v) for k, v in row.items()}


def write_csv_header(writer: csv.DictWriter) -> None:
    """Write *writer*'s header row with each column name sanitized for CSV.

    Use this instead of ``writeheader()``. Column names come from the logs as
    well: split fields (``Hashes``) turn value text into keys, and a ``-D``
    database brings its own schema. A name such as ``+HYPERLINK(...)`` is a
    formula in the header row just as it would be in a data cell. The
    fieldnames themselves stay raw because rows are matched to them by key.
    """
    writer.writerow({name: sanitize_value_for_csv(name) for name in writer.fieldnames})


def random_suffix(length: int = 4) -> str:
    """Return a random alphanumeric string (uppercase + digits) of given length."""
    return "".join(
        random.SystemRandom().choice(string.ascii_uppercase + string.digits)
        for _ in range(length)
    )


def quit_on_error(message: str, logger: logging.Logger | None = None) -> NoReturn:
    """Log error message and exit with error code.

    Declared NoReturn so callers do not have to convince a type checker that
    the value they validated is still set on the line after the check.
    """
    logger = logger or logging.getLogger(__name__)
    logger.error(message)
    sys.exit(1)


def check_if_exists(
    path: Path | str,
    error_message: str,
    logger: logging.Logger | None = None,
) -> None:
    """Check if the provided path is a file."""
    if not Path(path).is_file():
        quit_on_error(error_message, logger)


def init_logger(
    debug_mode: bool,
    log_file: str | None = None,
    name: str = "zircolite",
) -> logging.Logger:
    """Initialize logger with appropriate configuration.

    Args:
        debug_mode: Enable debug-level logging with verbose format
        log_file: Optional path to log file for persistent logging
        name: Logger name (default: 'zircolite')

    Returns:
        Configured logger instance
    """
    return get_rich_logger(name=name, debug=debug_mode, log_file=log_file)


def create_silent_logger(name: str = "zircolite_worker") -> logging.Logger:
    """Create a logger that suppresses all output (for parallel workers).

    Args:
        name: Logger name (should be unique per worker)

    Returns:
        Logger instance that discards all messages
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.CRITICAL + 1)  # Above all levels - nothing gets logged
    logger.handlers.clear()
    logger.propagate = False
    # Add a null handler to prevent "no handler" warnings
    logger.addHandler(logging.NullHandler())
    return logger


def select_files(
    path_list: Sequence[Path | str],
    select_files_list: list[list[str]] | None,
) -> list[Path | str]:
    """Select files from path list based on filter criteria."""
    if select_files_list is None:
        return list(path_list)

    paths = list(path_list)
    filters = [term.lower() for group in select_files_list for term in group if group]
    selected: list[str] = []
    for element in paths:
        path_str = str(element)
        name_lower = Path(path_str).name.lower()
        if any(file_filter in name_lower for file_filter in filters):
            selected.append(path_str)
    return cast(list[Path | str], selected)


def avoid_files(
    path_list: Sequence[Path | str],
    avoid_files_list: list[list[str]] | None,
) -> list[Path | str]:
    """Filter out files from path list based on exclusion criteria."""
    if avoid_files_list is None:
        return list(path_list)

    paths = list(path_list)
    filters = [term.lower() for group in avoid_files_list for term in group if group]
    filtered: list[str] = []
    for element in paths:
        path_str = str(element)
        name_lower = Path(path_str).name.lower()
        if all(file_filter not in name_lower for file_filter in filters):
            filtered.append(path_str)
    return cast(list[Path | str], filtered)


# Seconds a walk of the process table stands for this process's descendants
_DESCENDANTS_TTL = 2.0


class MemoryTracker:
    """Track memory usage during execution."""

    def __init__(self, *, logger: logging.Logger | None = None):
        """
        Initialize MemoryTracker.

        Args:
            logger: Logger instance (creates default if None)
        """
        self.logger = logger or logging.getLogger(__name__)
        # A bounded compatibility window; averages use all samples.
        self.memory_samples: deque[float] = deque(maxlen=128)
        self._sample_count = 0
        self._sample_sum = 0.0
        self._sample_lock = threading.Lock()
        self._stop_sampling = threading.Event()
        self._sampling_thread: threading.Thread | None = None
        self.complete_scope = True
        self.peak_memory: float = 0.0
        self.process = psutil.Process(os.getpid())
        # (worker PIDs, when, descendants) of the last walk of the process table
        self._descendants: tuple[frozenset[int], float, list] | None = None

    def get_memory_usage(self) -> float:
        """Get current memory usage in MB."""
        try:
            # Get RSS (Resident Set Size) in bytes, convert to MB
            rss = self.process.memory_info().rss
            # Finding children walks every PID on the system (about 9 ms on
            # macOS); only worker processes can add to this process's memory.
            active = multiprocessing.active_children()
            if not active:
                return rss / (1024 * 1024)
            try:
                for child in self._known_descendants(active):
                    try:
                        rss += child.memory_info().rss
                    except psutil.NoSuchProcess:
                        self._descendants = None
                        continue
                    except (psutil.Error, OSError):
                        self.complete_scope = False
            except (psutil.Error, OSError):
                self.complete_scope = False
                # Sandboxes may deny system-wide PID enumeration while allowing
                # reads of our known workers. Include those without claiming a
                # complete tree (unregistered descendants may still be hidden).
                for child in multiprocessing.active_children():
                    try:
                        rss += psutil.Process(child.pid).memory_info().rss
                    except (psutil.Error, OSError):
                        continue
            return rss / (1024 * 1024)
        except Exception:
            self.complete_scope = False
            return 0

    def _known_descendants(self, active: list) -> list:
        """This process's descendants, walking the process table only when they may have changed.

        Sampled ten times a second, the walk took a tenth of a core during
        every process pool. It is repeated when the pool's workers change, a
        known process is gone, or two seconds have passed, which is how soon
        a process the pool does not know about is counted.
        """
        workers = frozenset(child.pid for child in active)
        known = self._descendants
        now = time.monotonic()
        if known is not None and known[0] == workers and now - known[1] < _DESCENDANTS_TTL:
            return known[2]
        descendants = self.process.children(recursive=True)
        self._descendants = (workers, now, descendants)
        return descendants

    def sample(self):
        """Take a memory usage sample."""
        memory_mb = self.get_memory_usage()
        if memory_mb > 0:
            with self._sample_lock:
                self.memory_samples.append(memory_mb)
                self._sample_count += 1
                self._sample_sum += memory_mb
                self.peak_memory = max(self.peak_memory, memory_mb)

    def start(self):
        """Sample during active workers, not just before and after the pool."""
        if self._sampling_thread is not None:
            return
        self.sample()
        self._stop_sampling.clear()

        def monitor():
            while not self._stop_sampling.wait(0.1):
                self.sample()

        self._sampling_thread = threading.Thread(target=monitor, name="zircolite-rss", daemon=True)
        self._sampling_thread.start()

    @contextmanager
    def sampling(self):
        """Sample continuously inside the block, leaving an outer sampler running."""
        if self._sampling_thread is not None:
            yield
            return
        self.start()
        try:
            yield
        finally:
            self.stop()

    def stop(self):
        self._stop_sampling.set()
        if self._sampling_thread is not None:
            self._sampling_thread.join()
            self._sampling_thread = None
        self.sample()

    def get_stats(self) -> tuple[float, float]:
        """Get peak and average memory usage."""
        with self._sample_lock:
            return self.peak_memory, self._sample_sum / self._sample_count if self._sample_count else 0.0

    def format_memory(self, memory_mb: float) -> str:
        """Format memory value for display."""
        if memory_mb >= 1024:
            return f"{memory_mb / 1024:.2f} GB"
        else:
            return f"{memory_mb:.2f} MB"


################################################################
# MEMORY VISIBLE TO THE RUN
################################################################
CGROUP_ROOT = Path("/sys/fs/cgroup")
CGROUP_MEMBERSHIP = Path("/proc/self/cgroup")
CGROUP_MOUNTINFO = Path("/proc/self/mountinfo")
CGROUP_CPU_MAX = Path("/sys/fs/cgroup/cpu.max")


def _cgroup_cpus() -> int | None:
    """The whole CPUs a cgroup v2 quota allows (``docker run --cpus``), or None without one."""
    try:
        quota, period = CGROUP_CPU_MAX.read_text().split()
        return max(1, math.ceil(int(quota) / int(period)))
    except (OSError, ValueError, ZeroDivisionError):
        return None


def usable_cpus() -> int:
    """Usable CPU count, bounded by ``os.cpu_count()`` and any cgroup v2 CPU quota."""
    host = os.cpu_count() or 1
    quota = _cgroup_cpus()
    return max(1, min(host, quota)) if quota is not None else max(1, host)


def _cgroup_counters(directory: Path) -> tuple[int, int] | None:
    """One cgroup's memory limit and the headroom left under it."""
    try:
        limit = int((directory / "memory.max").read_bytes())
        current = int((directory / "memory.current").read_bytes())
    except (OSError, ValueError):  # includes an unlimited ("max") cgroup
        return None
    if limit < 0 or current < 0:
        return None
    try:
        stats = dict(line.split(b" ", 1) for line in (directory / "memory.stat").read_bytes().splitlines())
        reclaimable = int(stats.get(b"inactive_file", 0)) + int(stats.get(b"active_file", 0))
    except (OSError, ValueError):
        reclaimable = 0
    # The kernel reclaims page cache from both file lists before it OOM-kills;
    # a file read twice moves to the active one. Counters are sampled separately.
    working_set = current - min(current, max(0, reclaimable))
    return limit, max(0, limit - working_set)


def _mount_path(field: bytes) -> Path:
    # mountinfo escapes these four characters. Decode the escaped backslash last.
    for encoded, char in ((br"\040", b" "), (br"\011", b"\t"), (br"\012", b"\n"), (br"\134", b"\\")):
        field = field.replace(encoded, char)
    return Path(os.fsdecode(field))


@lru_cache(maxsize=16)
def _cached_cgroup_mount_root_for(root: Path, mountinfo: Path, pid: int) -> Path:
    try:
        lines = mountinfo.read_bytes().splitlines()
    except OSError:
        return Path("/")
    for line in lines:
        before, separator, _ = line.partition(b" - cgroup2 ")
        fields = before.split()
        if separator and len(fields) >= 5 and _mount_path(fields[4]) == root:
            return _mount_path(fields[3])
    return Path("/")


def _cgroup_mount_root() -> Path:
    """The hierarchy path mounted at CGROUP_ROOT, which can be a delegated subtree."""
    return _cached_cgroup_mount_root_for(CGROUP_ROOT, CGROUP_MOUNTINFO, os.getpid())


@lru_cache(maxsize=16)
def _cgroup_directories(root: Path, membership_path: Path, mountinfo_path: Path, pid: int) -> tuple[Path, ...] | None:
    try:
        membership = membership_path.read_bytes().splitlines()
    except OSError:
        return None
    member = next((Path(os.fsdecode(line[3:])) for line in membership if line.startswith(b"0::/")), None)
    if member is None:
        return None
    # A private mount can expose its root limit while namespace-relative
    # membership points above it. Never walk outside the visible hierarchy.
    if ".." in member.parts:
        return (root,)
    mount_root = _cached_cgroup_mount_root_for(root, mountinfo_path, pid)
    relative = member.relative_to(mount_root) if member.is_relative_to(mount_root) else member.relative_to("/")
    group = root / relative
    chain: list[Path] = []
    # A child can be unlimited while its siblings consume an ancestor's quota.
    for directory in (group, *group.parents):
        chain.append(directory)
        if directory == root:
            break
    return tuple(chain)


def cgroup_memory() -> tuple[int, int] | None:
    """The tightest visible cgroup v2 limit on the standard Linux mount, and the headroom under it."""
    if sys.platform != "linux":
        return None
    directories = _cgroup_directories(CGROUP_ROOT, CGROUP_MEMBERSHIP, CGROUP_MOUNTINFO, os.getpid())
    if directories is None:
        return None
    found = []
    for directory in directories:
        counters = _cgroup_counters(directory)
        if counters is not None:
            found.append(counters)
    if not found:
        return None
    return min(limit for limit, _ in found), min(headroom for _, headroom in found)


def visible_memory() -> tuple[int, int]:
    """Total and available bytes, bounded by the tightest cgroup limit.

    psutil reports the host's memory, which inside a container can be many
    times what the run may use before the kernel kills it.
    """
    host = psutil.virtual_memory()
    total, available = host.total, host.available
    cgroup = cgroup_memory()
    if cgroup is not None:
        total, available = min(total, cgroup[0]), min(available, cgroup[1])
    return total, available


################################################################
# HEURISTICS FOR OPTIMAL PROCESSING MODE
################################################################
def format_size(size: float) -> str:
    """Format byte size for human-readable display."""
    if size >= 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024 * 1024):.1f} GB"
    elif size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    elif size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} bytes"


def analyze_files_and_recommend_mode(
    file_list: Sequence[Path | str],
    executor: str = "thread",
    *,
    auto_mode: bool = True,
    max_workers: int | None = None,
    work_items: Sequence[Any] | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """
    Analyze files and available RAM to recommend optimal processing settings.

    ``executor``, ``auto_mode`` and ``max_workers`` are the run's requests;
    the executor is resolved here so the worker count fits the pool that runs.
    ``work_items`` are what the workers are handed once EVTX files are cut
    into slices: the workers are counted for them, and the run judged too big
    for workers or not, while the layout stays the files'.

    Returns a tuple: (recommended_mode, reason, stats)
    - recommended_mode: 'unified' or 'per-file'
    - reason: Human-readable explanation
    - stats: Dictionary with analysis statistics including parallel recommendation
      and the resolved ``executor`` / ``executor_reason``

    Heuristics for database mode:
    - Many small files (>10 files, avg <5MB) → unified mode (less overhead, cross-file correlation)
    - Few large files (<5 files, avg >50MB) → per-file mode (memory efficient)
    - Low available RAM (<2GB) → per-file mode (safer for memory)
    - High RAM + many files → per-file mode (enables parallel processing)
    - Very large total size (>available RAM) → per-file mode (avoid OOM)
    - Single file → per-file mode (no benefit from unified)

    Heuristics for parallel processing:
    - Multiple files (>1) + sufficient RAM → enable parallel
    - Per-file mode (not unified) + multiple files → parallel beneficial
    - Estimated memory per file < available_ram / num_workers → parallel safe
    """
    try:
        total_ram, available_ram = visible_memory()
        cpu_count = usable_cpus()
        has_psutil = True
    except Exception:
        available_ram = 4 * 1024 * 1024 * 1024  # Assume 4GB if psutil not available
        total_ram = 8 * 1024 * 1024 * 1024
        cpu_count = 4
        has_psutil = False

    # Calculate file statistics
    file_count = len(file_list)
    file_sizes = []
    for f in file_list:
        try:
            file_sizes.append(estimate_input_size(f))
        except OSError:
            file_sizes.append(0)

    total_size = sum(file_sizes)
    avg_size = total_size / file_count if file_count > 0 else 0
    max_size = max(file_sizes) if file_sizes else 0
    min_size = min(file_sizes) if file_sizes else 0

    # What a worker is handed: the files, or slices of those that are cut.
    unit_sizes = [estimate_input_size(item) for item in work_items] if work_items else file_sizes
    unit_count = len(unit_sizes)
    avg_unit = sum(unit_sizes) / unit_count if unit_count else 0
    max_unit = max(unit_sizes) if unit_sizes else 0

    # Delegate to the consolidated helpers so the heuristics stay in sync
    # with MemoryAwareParallelProcessor.
    from .parallel import (
        all_plain_evtx,
        evtx_records_exceed,
        memory_multiplier_for,
        select_executor,
    )
    from .parallel import (
        calculate_optimal_workers as _calc_workers,
    )

    # Estimate memory usage per file (dynamic multiplier based on file size)
    evtx = all_plain_evtx(file_list)
    memory_multiplier = memory_multiplier_for(avg_unit / (1024 * 1024), evtx=evtx)
    memory_per_file = avg_unit * memory_multiplier

    resolved_executor, executor_reason = select_executor(
        executor, unit_sizes, available_ram / (1024 * 1024), cpu_count,
        auto_mode=auto_mode, max_workers=max_workers, evtx=evtx,
    )
    optimal_workers = _calc_workers(
        file_sizes=unit_sizes,
        available_memory_mb=available_ram / (1024 * 1024),
        cpu_count=cpu_count,
        executor=resolved_executor,
        evtx=evtx,
    )

    # Parallel processing recommendation
    parallel_recommended = False
    parallel_reason = ""
    parallel_workers = 1

    if unit_count <= 1:
        parallel_reason = "Single file - parallel not applicable"
    elif available_ram < 1 * 1024 * 1024 * 1024:  # < 1GB (lowered from 2GB)
        parallel_reason = "Very low RAM - parallel disabled for safety"
    elif optimal_workers <= 1:
        parallel_reason = "Insufficient resources for parallel processing"
    elif (
        max_unit * memory_multiplier > (available_ram * 0.85) * 0.6
    ):  # Largest single file uses >60% of usable RAM
        parallel_reason = "Very large files - sequential processing safer"
    else:
        parallel_recommended = True
        parallel_workers = optimal_workers
        # Estimate speedup (I/O bound tasks typically see 60-80% efficiency)
        efficiency = 0.75 if unit_count >= optimal_workers else 0.65
        speedup = min(optimal_workers * efficiency, unit_count)
        parallel_reason = f"{optimal_workers} workers, ~{speedup:.1f}x speedup"

    stats = {
        "file_count": file_count,
        "total_size": total_size,
        "total_size_fmt": format_size(total_size),
        "avg_size": avg_size,
        "avg_size_fmt": format_size(avg_size),
        "max_size": max_size,
        "max_size_fmt": format_size(max_size),
        "min_size": min_size,
        "min_size_fmt": format_size(min_size),
        "available_ram": available_ram,
        "available_ram_fmt": format_size(available_ram),
        "total_ram": total_ram,
        "total_ram_fmt": format_size(total_ram),
        "has_psutil": has_psutil,
        "cpu_count": cpu_count,
        # Parallel processing recommendations
        "parallel_recommended": parallel_recommended,
        "parallel_reason": parallel_reason,
        "parallel_workers": parallel_workers,
        "executor": resolved_executor,
        "executor_reason": executor_reason,
        "memory_per_file": memory_per_file,
        "memory_per_file_fmt": format_size(int(memory_per_file)),
    }

    # Thresholds (can be tuned)
    MANY_FILES_THRESHOLD = 10
    SMALL_FILE_THRESHOLD = 5 * 1024 * 1024  # 5 MB
    LARGE_FILE_THRESHOLD = 50 * 1024 * 1024  # 50 MB
    LOW_RAM_THRESHOLD = 2 * 1024 * 1024 * 1024  # 2 GB
    HIGH_RAM_THRESHOLD = 8 * 1024 * 1024 * 1024  # 8 GB
    # One database keeps every record on one core; per-file pays a fixed cost
    # per file but spreads the files over workers. On eight EVTX corpora,
    # unified won up to 830 records per file and lost from 1,982 on.
    UNIFIED_MAX_EVTX_RECORDS = 1000

    # Decision logic for database mode

    # Rule 1: Single file - no benefit from unified mode
    if file_count == 1:
        if unit_count > 1 and parallel_recommended and resolved_executor == "process":
            return ("per-file", f"Single file, read as {unit_count} slices", stats)
        return ("per-file", "Single file detected", stats)

    # Rule 2: Very low RAM - always use per-file to be safe
    if available_ram < LOW_RAM_THRESHOLD:
        return ("per-file", f"Low available RAM ({format_size(available_ram)})", stats)

    # Rule 3: Estimated in-memory footprint exceeds safe RAM threshold - use per-file.
    # The in-memory SQLite DB expands file size by up to memory_multiplier, so
    # comparing raw total size against RAM would underestimate the footprint.
    if total_size * memory_multiplier > available_ram * 0.85:
        return (
            "per-file",
            f"Total data size ({format_size(total_size)}) is large compared to available RAM ({format_size(available_ram)})",
            stats,
        )

    # Rule 4: Many small files - unified mode is more efficient, unless they
    # are EVTX logs whose size hides how many records they hold.
    if file_count >= MANY_FILES_THRESHOLD and avg_size <= SMALL_FILE_THRESHOLD:
        if evtx and evtx_records_exceed(file_list, file_count * UNIFIED_MAX_EVTX_RECORDS):
            return (
                "per-file",
                f"Many small files, but over {UNIFIED_MAX_EVTX_RECORDS:,} EVTX records each "
                f"on average ({file_count} files)",
                stats,
            )
        return (
            "unified",
            f"Many small files detected ({file_count} files, avg {format_size(avg_size)})",
            stats,
        )

    # Rule 5: Few very large files - per-file mode is safer
    if file_count < 5 and avg_size >= LARGE_FILE_THRESHOLD:
        return (
            "per-file",
            f"Few large files detected ({file_count} files, avg {format_size(avg_size)})",
            stats,
        )

    # Rule 6: High RAM + moderate number of files - per-file mode (enables parallel processing)
    if available_ram >= HIGH_RAM_THRESHOLD and file_count >= 3:
        if parallel_recommended:
            reason = (
                f"Sufficient RAM available ({format_size(available_ram)}) "
                f"with {file_count} files - parallel processing enabled"
            )
        else:
            reason = (
                f"Sufficient RAM available ({format_size(available_ram)}) "
                f"with {file_count} files"
            )
        return ("per-file", reason, stats)

    # Rule 7: Many files (even if not tiny) - unified mode for correlation benefits
    if file_count >= MANY_FILES_THRESHOLD:
        return ("unified", f"Multiple files detected ({file_count})", stats)

    # Default: per-file mode (safer default)
    return (
        "per-file",
        f"Default mode - {file_count} files, {format_size(total_size)} total",
        stats,
    )


def print_mode_recommendation(
    recommended_mode: str,
    reason: str,
    stats: dict[str, Any],
    show_parallel: bool = True,
    forced_workers: int | None = None,
) -> None:
    """Print the mode recommendation to the user with clean formatting."""
    _print_mode_recommendation_rich(
        recommended_mode, reason, stats, show_parallel, forced_workers
    )


def _print_mode_recommendation_rich(
    recommended_mode: str,
    reason: str,
    stats: dict[str, Any],
    show_parallel: bool = True,
    forced_workers: int | None = None,
) -> None:
    """Print the workload and selected processing mode."""
    from rich.panel import Panel
    from rich.table import Table

    from .console import is_quiet

    if is_quiet() or console is None:
        return

    table = Table.grid(padding=(0, 2), expand=True)
    table.add_column(style="dim", no_wrap=True)
    table.add_column(ratio=1)
    table.add_row("Files", f"{stats['file_count']:,} ({stats['total_size_fmt']} total, avg {stats['avg_size_fmt']})")
    if stats["has_psutil"]:
        table.add_row("System", f"{stats['available_ram_fmt']} RAM available, {stats['cpu_count']} CPUs")

    table.add_row("Database", f"[cyan]{recommended_mode}[/]")
    table.add_row("", f"[dim]{reason}[/]")

    if show_parallel and recommended_mode != "unified":
        if forced_workers is not None and forced_workers > 0:
            auto_workers = stats.get("parallel_workers", "?")
            table.add_row("Parallel", f"{forced_workers} workers (set by --parallel-workers, auto-detected {auto_workers})")
        elif stats.get("parallel_recommended", False):
            table.add_row("Parallel", f"{stats.get('parallel_workers', '?')} workers")
        else:
            table.add_row("Parallel", f"[dim]Disabled · {stats.get('parallel_reason', 'Not recommended')}[/]")

    console.print(Panel(table, title="[bold cyan]Workload[/]", border_style="dim cyan", padding=(0, 1)))
    console.print()
