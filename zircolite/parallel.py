"""
Parallel processing module for Zircolite.

This module provides memory-aware parallel file processing capabilities:
- Dynamic worker count based on available memory
- Memory monitoring during processing
- Graceful degradation when memory is low
- LPT (Longest Processing Time) scheduling for better load balancing
- Adaptive memory estimation with runtime calibration
- Process workers, or threads on request
"""

import logging
import multiprocessing
import os
import signal
import struct
import sys
import time
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil
from rich.cells import cell_len
from rich.console import Group
from rich.live import Live
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Column

from .console import console, is_quiet, literal
from .detector import EVTX_MAGIC
from .evtx_slices import (
    AUTO_MIN_CHUNKS,
    CHUNK_MAGIC,
    CHUNK_SIZE,
    CHUNKS_PER_MIB,
    HEADER_SIZE,
    MAX_CHUNK_RECORDS,
    EvtxSlice,
    auto_chunks,
)
from .progress import WorkerBoard, shorten_filename, show_board, worker_progress
from .shutdown import is_shutdown_requested
from .utils import cgroup_memory, estimate_input_size, usable_cpus, visible_memory

# How often the workers' board is read (matches Live refresh_per_second=10)
_BOARD_POLL_SECONDS = 0.1

PROCESS_MIN_TOTAL_MIB = 32
# No run starts more workers than this: past it they mostly switch contexts.
WORKER_CAP = 32


def _file_size(path: Path) -> int:
    """Size of *path* in bytes, 0 when it cannot be read."""
    try:
        return estimate_input_size(path)
    except OSError:
        return 0


# ============================================================================
# CONSOLIDATED WORKER CALCULATION
# ============================================================================


@contextmanager
def _sigint_held_for_new_workers():
    """Hold SIGINT in this thread while a process worker may be spawned.

    ``Ctrl+C`` in a terminal reaches the whole foreground process group. A
    ``spawn`` worker ignores SIGINT only once its initializer runs, after it has
    imported Zircolite, so a first ``Ctrl+C`` in that window raised
    KeyboardInterrupt in every starting worker and broke the pool. A blocked
    signal mask survives fork and exec: the worker starts with SIGINT pending
    rather than delivered, and its initializer discards it. The parent loses
    nothing either: another thread takes the signal or the restored mask
    delivers it, at worst once the spawn returns. Ignoring SIGINT here instead
    would drop it, and a spawn can take as long as the worker's imports.
    Windows has no signal mask and does not send a console ``Ctrl+C`` as a
    POSIX signal, so there this does nothing.
    """
    if sys.platform == "win32":
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def is_plain_evtx(path: Path | str) -> bool:
    """True for an uncompressed EVTX file, recognised by its signature rather than its name."""
    if isinstance(path, EvtxSlice):
        return True
    try:
        with open(path, "rb", buffering=0) as source:
            return source.read(len(EVTX_MAGIC)) == EVTX_MAGIC
    except OSError:
        return False


def all_plain_evtx(paths: Sequence[Path | str]) -> bool:
    """True when every input is an uncompressed EVTX file."""
    return bool(paths) and all(is_plain_evtx(path) for path in paths)


_EVTX_HEADER_SIZE = HEADER_SIZE
_EVTX_CHUNK_SIZE = CHUNK_SIZE
_EVTX_CHUNK_MAGIC = CHUNK_MAGIC
_MAX_CHUNK_RECORDS = MAX_CHUNK_RECORDS
_UNPACK_RANGE = struct.Struct("<QQ").unpack_from
_pread = getattr(os, "pread", None)


def evtx_record_count(path: Path | str, limit: int | None = None) -> int:
    """Records in an EVTX file, read from its chunk headers without parsing one.

    File sizes say little here: Windows allocates logs ahead of their records.
    The scan reads 24 bytes per 64 KiB chunk and stops once ``limit`` is reached.
    Unbuffered, because a buffered read after each seek fills a 128 KiB buffer,
    which reads the whole file.
    """
    count = chunk = 0
    try:
        with open(path, "rb", buffering=0) as source:
            if source.read(len(EVTX_MAGIC)) != EVTX_MAGIC:
                return 0
            fd = source.fileno()
            while limit is None or count < limit:
                offset = _EVTX_HEADER_SIZE + chunk * _EVTX_CHUNK_SIZE
                if _pread is not None:
                    head = _pread(fd, 24, offset)
                else:
                    source.seek(offset)
                    head = source.read(24)
                if len(head) < 24 or not head.startswith(_EVTX_CHUNK_MAGIC):
                    break
                first, last = _UNPACK_RANGE(head, 8)
                if first <= last < first + _MAX_CHUNK_RECORDS:
                    count += last - first + 1
                chunk += 1
    except OSError:
        pass
    return count


def evtx_records_exceed(paths: Sequence[Path | str], budget: int) -> bool:
    """True when the files hold more than ``budget`` EVTX records between them."""
    total = 0
    for path in paths:
        total += evtx_record_count(path, limit=budget - total + 1)
        if total > budget:
            return True
    return False


def select_executor(requested, file_sizes, available_memory_mb, cpu_count, *,
                    auto_mode=True, max_workers=None, evtx=False):
    """Resolve CLI auto selection without changing explicit/library choices.

    Every SQLite row step releases the GIL and has to take it back, so thread
    workers queue behind each other: past about 32 MiB of input in total they
    ran slower than one file at a time, whatever the file size. Below that,
    the second or two each process spends loading the ruleset is not repaid.
    ``evtx`` says every input is plain EVTX (see ``memory_multiplier_for``).
    """
    if requested != "auto":
        return requested, "explicit selection"
    if not auto_mode:
        return "thread", "automatic mode disabled"
    if len(file_sizes) < 2:
        return "thread", "single file"
    if sum(file_sizes) < PROCESS_MIN_TOTAL_MIB * 1024**2:
        return "thread", f"less than {PROCESS_MIN_TOTAL_MIB} MiB of input in total"
    average_mib = sum(file_sizes) / len(file_sizes) / 1024**2
    workers = min(len(file_sizes), cpu_count,
                  int(available_memory_mb * 0.85 / process_worker_mb(average_mib, evtx=evtx)),
                  max_workers or WORKER_CAP)
    if available_memory_mb < 1024 or workers < 2:
        return "thread", "insufficient resources for two process workers"
    return "process", "CPU and memory available for process workers"


def memory_multiplier_for(avg_file_size_mb: float, *, evtx: bool = False) -> float:
    """Peak RSS expected per MB of input, by average file size.

    Smaller files carry proportionally more per-event overhead; larger ones
    amortise it. Single source of truth for the estimate used by the worker
    count, the per-file estimate and the mode recommendation.

    ``evtx`` means every input is plain EVTX. Its records are bulky next to
    the rows they become: from 100 MB up, measured peaks stayed within
    0.4-1.3 MB per MB of file above the 128 MB idle worker. These figures
    keep at least 1.5 times that peak; the general one would leave large
    EVTX runs with half the workers memory allows.
    """
    if avg_file_size_mb < 10:
        return 5.0
    if avg_file_size_mb < 50:
        return 4.0
    if evtx and avg_file_size_mb >= 100:
        return 2.5 if avg_file_size_mb < 512 else 2.0
    return 3.5


def process_worker_mb(avg_file_size_mb: float, *, evtx: bool = False) -> float:
    """Peak RSS expected of one process worker.

    An idle worker already holds an interpreter, the ruleset and SQLite:
    100-135 MB with the merged Windows ruleset, measured on arm64 macOS.
    """
    return 128 + avg_file_size_mb * memory_multiplier_for(avg_file_size_mb, evtx=evtx)


def slice_chunks_for(total_bytes: int, cpu_count: int, memory_mb: float | None) -> int:
    """Chunks per EVTX slice for a run that sizes its own.

    The standard slice is halved for two reasons, both so that every core has
    work it can hold. One is input holding less than a slice per core
    (``auto_chunks``). The other is a machine where a worker per core, each
    holding one slice, would not fit in half its memory, by the estimate that
    later sizes the pool. Free memory would say more than half the total, but
    it changes from one run to the next and the cut must not.
    """
    cores = max(1, min(cpu_count, WORKER_CAP))
    chunks = auto_chunks(total_bytes, cores)
    if memory_mb is not None:
        usable = memory_mb / 2 * 0.85
        while chunks > AUTO_MIN_CHUNKS and cores * process_worker_mb(chunks / CHUNKS_PER_MIB, evtx=True) > usable:
            chunks //= 2
    return chunks


def calculate_optimal_workers(
    file_sizes: list[int],
    available_memory_mb: float,
    cpu_count: int,
    *,
    min_workers: int = 1,
    max_workers: int | None = None,
    max_cap: int = WORKER_CAP,
    executor: str = "thread",
    evtx: bool = False,
) -> int:
    """
    Calculate optimal number of parallel workers.

    This is the single source of truth for worker-count heuristics, used
    by both :class:`MemoryAwareParallelProcessor` and the mode-recommendation
    logic in ``utils.py``.

    Args:
        file_sizes: List of file sizes in bytes.
        available_memory_mb: Available system RAM in megabytes.
        cpu_count: Number of logical CPUs.
        min_workers: Minimum worker count floor.
        max_workers: If set, returned directly (after clamping to file count).
        max_cap: Hard ceiling to avoid context-switching overhead.
        executor: ``"process"`` also caps the count at the CPU count and at
            one interpreter's memory per worker.
        evtx: Every input is plain EVTX (see ``memory_multiplier_for``).

    Returns:
        Optimal worker count (always >= 1).
    """
    file_count = len(file_sizes)
    if file_count == 0:
        return 1

    if max_workers is not None:
        # Clamped to file count so no idle workers are spawned
        return max(1, min(max_workers, file_count))

    avg_file_size_mb = (sum(file_sizes) / file_count) / (1024 * 1024)
    memory_per_file_mb = avg_file_size_mb * memory_multiplier_for(avg_file_size_mb, evtx=evtx)
    usable_memory_mb = available_memory_mb * 0.85

    memory_based = (
        max(1, int(usable_memory_mb / memory_per_file_mb))
        if memory_per_file_mb > 0
        else cpu_count
    )
    cpu_based = cpu_count * 2  # I/O-bound workloads benefit from >1x CPU count
    file_based = min(file_count, cpu_count * 3)

    optimal = min(memory_based, cpu_based, file_based)

    # Apply a CPU-based floor only when memory is NOT the constraining factor.
    # Without this guard, the floor would override a genuine memory limit and
    # risk OOM when files are large relative to available RAM.
    if memory_based >= cpu_count // 2:
        optimal = max(optimal, min(cpu_count // 2, file_count))

    optimal = max(min_workers, optimal)
    optimal = min(optimal, file_count, max_cap)
    if executor == "process":
        # Python-heavy workers gain nothing from exceeding the CPU count.
        memory_workers = max(1, int(usable_memory_mb / process_worker_mb(avg_file_size_mb, evtx=evtx)))
        optimal = min(optimal, cpu_count, memory_workers)

    return optimal


# ============================================================================
# CONFIGURATION DATACLASSES
# ============================================================================


@dataclass
class ParallelConfig:
    """Configuration for parallel processing."""

    max_workers: int | None = None
    min_workers: int = 1
    memory_limit_percent: float = 85.0
    sort_by_size: bool = True  # LPT scheduling – process largest files first
    adaptive_memory: bool = True  # Calibrate memory estimates after first file
    executor: str = "thread"


@dataclass
class ParallelStats:
    """Statistics from parallel processing."""

    processed_files: int = 0
    total_events: int = 0
    processing_time_seconds: float = 0.0
    shutdown_seconds: float = 0.0
    workers_used: int = 0
    throttle_events: int = 0  # Times a submission was deferred under memory pressure
    failed_files: list[tuple[str, str]] = field(default_factory=list)


# ============================================================================
# PROCESSOR
# ============================================================================


class MemoryAwareParallelProcessor:
    """
    Parallel processor that monitors and adapts to available memory.

    Features:
    - Auto-calculates optimal worker count based on file sizes and available RAM
    - Monitors memory during processing and throttles if needed
    - Real throttling: pauses new task submissions when memory is high
    - LPT scheduling: processes largest files first for better load balancing
    - Adaptive memory estimation: calibrates after first file completion
    - Per-result and per-event callbacks for incremental progress/output

    """

    def __init__(
        self,
        config: ParallelConfig | None = None,
        *,
        logger: logging.Logger | None = None,
    ):
        self.config = config or ParallelConfig()
        self.logger = logger or logging.getLogger(__name__)
        self.stats = ParallelStats()
        self._process = psutil.Process(os.getpid())
        self._calibrated_memory_per_file_mb: float | None = None
        self._calibrated_ratio: float | None = None
        self._first_file_memory_before: float | None = None
        self._cached_visible_memory: tuple[int, int] | None = None
        self._cached_memory_percent: float | None = None
        self._cached_next_file_mb: float | None = None
        self._cached_pending_mb: float | None = None

    # ------------------------------------------------------------------
    # Memory helpers
    # ------------------------------------------------------------------

    def get_available_memory_mb(self) -> float:
        """Get available memory in MB, bounded by a cgroup limit."""
        try:
            memory = self._cached_visible_memory
            if memory is None:
                memory = visible_memory()
            return memory[1] / (1024 * 1024)
        except Exception:
            return 4096

    def get_current_memory_mb(self) -> float:
        """Get current process memory usage in MB."""
        try:
            rss = self._process.memory_info().rss
            if self.config.executor == "process":
                try:
                    for child in self._process.children(recursive=True):
                        try:
                            rss += child.memory_info().rss
                        except (psutil.Error, OSError):
                            continue
                except (psutil.Error, OSError):
                    pass
            return rss / (1024 * 1024)
        except Exception:
            return 0

    def get_memory_percent(self) -> float:
        """Get current memory usage as percentage of total, or of a cgroup limit."""
        if self._cached_memory_percent is not None:
            return self._cached_memory_percent
        try:
            if cgroup_memory() is None:
                return psutil.virtual_memory().percent
            total, available = visible_memory()
            return 100.0 * (total - available) / total if total > 0 else 100.0
        except Exception:
            return 50.0

    def _sample_memory_for_throttle(self) -> tuple[tuple[int, int] | None, float | None]:
        try:
            cg = cgroup_memory()
            vm = psutil.virtual_memory()
            if cg is not None:
                total = min(vm.total, cg[0])
                available = min(vm.available, cg[1])
                percent = 100.0 * (total - available) / total if total > 0 else 100.0
                return (total, available), percent
            return (vm.total, vm.available), vm.percent
        except Exception:
            return None, None

    def should_throttle(self) -> bool:
        """Check if we should reduce workers due to high memory usage."""
        return self.get_memory_percent() > self.config.memory_limit_percent

    def _would_exceed_memory_budget(
        self,
        pending: int = 0,
        next_file_mb: float | None = None,
        *,
        pending_mb: float | None = None,
    ) -> bool:
        """Predictive throttle based on the calibrated per-file estimate.

        Returns True when submitting one more file would likely push the
        process RSS past the configured memory budget. ``pending`` counts
        files submitted so recently that RSS cannot include them yet; when
        ``pending_mb`` is supplied (or tracked during a refill batch), the
        projection sums the exact estimates of already-submitted items plus
        the next queued file instead of multiplying the next file's size by
        ``pending + 1``. Inert until adaptive calibration has produced an
        estimate.
        """
        if self._calibrated_memory_per_file_mb is None:
            return False
        try:
            memory = self._cached_visible_memory
            if memory is None:
                memory = visible_memory()
            total, available = memory
            total_mb = total / (1024 * 1024)
            if total_mb <= 0:
                return False
            used_mb = (total - available) / (1024 * 1024)
            file_mb = next_file_mb if next_file_mb is not None else self._cached_next_file_mb
            estimate_mb = (
                file_mb * self._calibrated_ratio
                if file_mb is not None and self._calibrated_ratio is not None
                else self._calibrated_memory_per_file_mb
            )
            effective_pending_mb = pending_mb if pending_mb is not None else self._cached_pending_mb
            added_mb = (
                effective_pending_mb + estimate_mb
                if effective_pending_mb is not None
                else (pending + 1) * estimate_mb
            )
            projected_percent = (used_mb + added_mb) / total_mb * 100.0
            return projected_percent > self.config.memory_limit_percent
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Estimation & calibration
    # ------------------------------------------------------------------

    def estimate_memory_per_file(self, file_list: list[Path]) -> float:
        """
        Estimate memory required per file in MB.

        Returns a calibrated value if adaptive estimation has run,
        otherwise falls back to a file-size-based heuristic.
        """
        if self._calibrated_memory_per_file_mb is not None:
            return self._calibrated_memory_per_file_mb

        if not file_list:
            return 50

        total_size = 0
        for f in file_list[:10]:
            try:
                total_size += estimate_input_size(f)
            except OSError:
                total_size += 10 * 1024 * 1024

        avg_file_size_mb = (total_size / min(len(file_list), 10)) / (1024 * 1024)
        return avg_file_size_mb * memory_multiplier_for(avg_file_size_mb, evtx=all_plain_evtx(file_list))

    def calibrate_memory(
        self,
        file_path: Path,
        memory_after_mb: float,
        resident_bytes: int | None = None,
        *,
        worker_count: int = 0,
        file_size_bytes: int | None = None,
    ):
        """
        Calibrate memory-per-file estimate using the actual memory delta
        observed after processing the first file.

        The snapshot is taken before any file is submitted, so by the time the
        first one completes the delta covers every worker still in flight.
        *resident_bytes* is the total input size those workers hold, and the
        ratio has to be taken against it -- dividing an aggregate delta by a
        single file's size overestimated by roughly the worker count, which
        left the predictive throttle permanently on and serialised the run.

        The result blends 70 % actual measurement with 30 % heuristic to
        avoid over-correcting on a single sample.
        """
        if self._first_file_memory_before is None:
            return

        memory_delta = memory_after_mb - self._first_file_memory_before
        if self.config.executor == "process" and worker_count > 0:
            memory_delta -= worker_count * 128.0
        if memory_delta <= 0:
            return

        if file_size_bytes is None:
            try:
                file_size_bytes = estimate_input_size(file_path)
            except OSError:
                return
        file_size_mb = file_size_bytes / (1024 * 1024)

        if file_size_mb < 0.01:
            return

        resident_mb = (
            resident_bytes / (1024 * 1024)
            if resident_bytes and resident_bytes > 0
            else file_size_mb
        )
        actual_ratio = memory_delta / max(resident_mb, 0.01)
        heuristic = self.estimate_memory_per_file([file_path])
        heuristic_ratio = heuristic / max(file_size_mb, 0.01)
        blended_ratio = 0.7 * actual_ratio + 0.3 * heuristic_ratio

        self._calibrated_ratio = blended_ratio
        self._calibrated_memory_per_file_mb = file_size_mb * blended_ratio
        self.logger.debug(
            f"Memory calibrated: {actual_ratio:.1f}x actual, "
            f"{blended_ratio:.1f}x blended (file: {file_size_mb:.1f}MB, "
            f"delta: {memory_delta:.1f}MB)"
        )

    # ------------------------------------------------------------------
    # Worker calculation
    # ------------------------------------------------------------------

    def calculate_optimal_workers(
        self,
        file_list: list[Path],
        sizes: dict[Any, int] | None = None,
    ) -> int:
        """Calculate optimal workers, delegating to the module-level function."""
        file_sizes = []
        for f in file_list:
            if sizes is not None and f in sizes:
                file_sizes.append(sizes[f])
                continue
            try:
                file_sizes.append(estimate_input_size(f))
            except OSError:
                file_sizes.append(10 * 1024 * 1024)

        return calculate_optimal_workers(
            file_sizes=file_sizes,
            available_memory_mb=self.get_available_memory_mb(),
            cpu_count=usable_cpus(),
            min_workers=self.config.min_workers,
            max_workers=self.config.max_workers,
            executor=self.config.executor,
            evtx=all_plain_evtx(file_list),
        )

    # ------------------------------------------------------------------
    # LPT scheduling
    # ------------------------------------------------------------------

    @staticmethod
    def sort_files_by_size(
        file_list: list[Path],
        sizes: dict[Any, int] | None = None,
    ) -> list[Path]:
        """Sort files largest-first (Longest Processing Time scheduling).

        Sibling ``EvtxSlice`` items stay grouped right after their largest
        sibling so sliced files finish, merge, and release slice spools early.
        Plain ``Path`` items sort strictly descending by size.
        """
        def _safe_size(f):
            if sizes is not None and f in sizes:
                return sizes[f]
            try:
                return estimate_input_size(f)
            except OSError:
                return 0

        item_sizes = {f: _safe_size(f) for f in file_list}
        max_sibling: dict[str, int] = {}
        for f in file_list:
            if isinstance(f, EvtxSlice):
                size = item_sizes[f]
                if size > max_sibling.get(f.path, -1):
                    max_sibling[f.path] = size
        if not max_sibling:
            return sorted(file_list, key=item_sizes.__getitem__, reverse=True)

        def _group_key(f):
            size = item_sizes[f]
            if isinstance(f, EvtxSlice):
                return (max_sibling[f.path], f.path, size)
            return (size, "", size)

        return sorted(file_list, key=_group_key, reverse=True)

    # ------------------------------------------------------------------
    # Main processing loop
    # ------------------------------------------------------------------

    def process_files_parallel(
        self,
        file_list: list[Path],
        process_func: Callable[[Path], tuple[int, Any]],
        desc: str = "Processing",
        disable_progress: bool = False,
        on_result: Callable[[Any], None] | None = None,
        board: WorkerBoard | None = None,
        initializer=None,
        initargs: tuple = (),
        cancel_event=None,
        workers: int | None = None,
        collect_results: bool = True,
    ) -> tuple[list[Any], ParallelStats]:
        """
        Process files in parallel with memory awareness.

        Args:
            file_list: List of files to process.
            process_func: ``(Path) -> (event_count, result)``
            desc: Progress bar label.
            disable_progress: Suppress Rich progress bar.
            on_result: Called with each non-None result as it arrives
                       (useful for incremental writes to disk).
            board: Where workers report the step each file is in, a slot per
                   worker, naming files by their position in ``file_list``.
                   Each busy worker gets a row under the main bar, and the
                   events they have read count in it before their files finish.
            workers: Pool size the caller already chose; computed here when unset.

        Returns:
            ``(results_list, stats)``
        """
        if not file_list:
            return [], self.stats

        start_time = time.time()
        self.stats = ParallelStats()
        # The board names a file by its place in the list as given, before sorting.
        # A slice of a file (evtx_slices.EvtxSlice) names itself with its position.
        log_milestones = not console.is_terminal and not is_quiet() and not disable_progress
        disable_progress = disable_progress or not console.is_terminal
        name_width = min(36, max(12, console.width - 56))
        shown = [shorten_filename(getattr(path, "name", None) or Path(path).name, name_width) for path in file_list]
        names = [literal(name) for name in shown]
        position = {str(path): index for index, path in enumerate(file_list)}
        finished: set[int] = set()
        # Reset calibration state so a reused processor instance does not
        # inherit estimates from a previous run
        self._calibrated_memory_per_file_mb = None
        self._calibrated_ratio = None
        self._first_file_memory_before = None

        size_by_item = {item: _file_size(item) for item in file_list}

        # LPT scheduling
        if self.config.sort_by_size:
            file_list = self.sort_files_by_size(file_list, sizes=size_by_item)

        num_workers = workers or self.calculate_optimal_workers(file_list, sizes=size_by_item)
        self.stats.workers_used = num_workers

        # Snapshot memory before first file for adaptive calibration
        if self.config.adaptive_memory:
            self._first_file_memory_before = self.get_current_memory_mb()

        results: list[Any] = []
        failed_files: list[tuple[Path, str]] = []
        first_file_calibrated = False
        inflight_bytes = 0

        # Use a deque so throttled files remain available for later submission
        file_queue: deque = deque(file_list)

        # Global progress: files M/N, event count, live throughput, worker count
        main_columns: list[Any] = [
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=None, table_column=Column(ratio=1)),
            MofNCompleteColumn(),
            TextColumn("•"),
            TextColumn("[magenta]{task.fields[events]:,}[/] events{task.fields[rate]}"),
            TextColumn("•"),
            TextColumn("[yellow]{task.fields[workers]}[/] workers"),
            TextColumn("•"),
            TimeElapsedColumn(),
        ]
        if console.width >= 95:
            main_columns.extend([TextColumn("•"), TimeRemainingColumn()])
        progress_main = Progress(
            *main_columns,
            expand=True,
            console=console,
            transient=True,
            disable=disable_progress,
        )

        progress_files = worker_progress(name_width=max(map(cell_len, shown)), disable=disable_progress)

        def _rate_text(event_count: int) -> str:
            if console.width < 95:
                return ""
            elapsed = time.time() - start_time
            if elapsed >= 0.5 and event_count > 0:
                return f" • [green]{event_count / elapsed:,.0f}[/] events/s"
            return ""

        def run_parallel_loop() -> None:
            nonlocal first_file_calibrated, inflight_bytes
            total_files = len(file_list)
            completed_count = 0
            last_milestone_time = time.monotonic()
            last_milestone_bucket = 0
            task_id = progress_main.add_task(
                desc,
                total=total_files,
                events=0,
                rate="",
                workers=num_workers,
            )
            file_tasks: dict[int, Any] = {}

            pool = (ProcessPoolExecutor(max_workers=num_workers,
                        mp_context=multiprocessing.get_context("spawn"),
                        initializer=initializer, initargs=initargs)
                    if self.config.executor == "process"
                    else ThreadPoolExecutor(max_workers=num_workers))
            @contextmanager
            def measured_pool():
                shutdown_started = None
                try:
                    with pool as active_pool:
                        try:
                            yield active_pool
                        except BaseException:
                            if cancel_event is not None:
                                cancel_event.set()
                            raise
                        finally:
                            shutdown_started = time.perf_counter()
                finally:
                    if shutdown_started is not None:
                        self.stats.shutdown_seconds += time.perf_counter() - shutdown_started

            with measured_pool() as executor:
                active_futures: dict = {}

                def submit(path: Path) -> None:
                    nonlocal inflight_bytes
                    inflight_bytes += size_by_item.get(path, _file_size(path))
                    # A process pool spawns its workers here, on submit.
                    with (_sigint_held_for_new_workers()
                          if self.config.executor == "process" else nullcontext()):
                        future = executor.submit(process_func, path)
                    active_futures[future] = path

                initial_workers = min(num_workers, len(file_queue))
                for _ in range(initial_workers):
                    submit(file_queue.popleft())

                def _refill(count_throttle: bool) -> None:
                    refilled = 0
                    pending_mb = 0.0
                    memory_snapshot, percent_snapshot = self._sample_memory_for_throttle()
                    self._cached_visible_memory = memory_snapshot
                    self._cached_memory_percent = percent_snapshot
                    try:
                        while (
                            file_queue
                            and len(active_futures) < num_workers
                            and not is_shutdown_requested()
                        ):
                            next_mb = size_by_item.get(file_queue[0], 0) / (1024 * 1024)
                            self._cached_next_file_mb = next_mb
                            self._cached_pending_mb = pending_mb
                            if (self.should_throttle()
                                    or self._would_exceed_memory_budget(pending=refilled)):
                                if count_throttle:
                                    self.stats.throttle_events += 1
                                break
                            submit(file_queue.popleft())
                            refilled += 1
                            if self._calibrated_ratio is not None:
                                pending_mb += next_mb * self._calibrated_ratio
                            elif self._calibrated_memory_per_file_mb is not None:
                                pending_mb += self._calibrated_memory_per_file_mb
                    finally:
                        self._cached_visible_memory = None
                        self._cached_memory_percent = None
                        self._cached_next_file_mb = None
                        self._cached_pending_mb = None

                last_refill_attempt = time.monotonic()

                while active_futures:
                    if is_shutdown_requested():
                        file_queue.clear()
                        if cancel_event is not None:
                            cancel_event.set()
                    if board is not None:
                        live = show_board(progress_files, file_tasks, board, names, finished)
                        shown_events = self.stats.total_events + live
                        progress_main.update(
                            task_id,
                            events=shown_events,
                            rate=_rate_text(shown_events),
                        )
                    done, _ = wait(
                        active_futures,
                        return_when=FIRST_COMPLETED,
                        timeout=_BOARD_POLL_SECONDS,
                    )

                    for future in done:
                        file_path = active_futures.pop(future)
                        finished.add(position.get(str(file_path), -1))
                        completed_count += 1

                        try:
                            event_count, result = future.result()
                            self.stats.total_events += event_count
                            # A file split into slices counts once, by its last one.
                            if getattr(file_path, "index", 0) == getattr(file_path, "count", 1) - 1:
                                self.stats.processed_files += 1
                            if collect_results and result is not None:
                                results.append(result)

                            progress_main.update(
                                task_id,
                                advance=1,
                                events=self.stats.total_events,
                                rate=_rate_text(self.stats.total_events),
                            )

                        except Exception as e:
                            failed_files.append((file_path, str(e)))
                            self.stats.failed_files.append((str(file_path), str(e)))
                            progress_main.update(task_id, advance=1)
                        else:
                            # An output failure must abort the run before cleanup.
                            if result is not None and on_result is not None:
                                on_result(result)

                        # Calibrate on the first file to COMPLETE (not the LPT-first
                        # file, which typically finishes last): the estimate is only
                        # useful if it exists early enough to gate submissions.
                        if not first_file_calibrated and self.config.adaptive_memory:
                            first_file_calibrated = True
                            self.calibrate_memory(
                                file_path,
                                self.get_current_memory_mb(),
                                resident_bytes=inflight_bytes,
                                worker_count=initial_workers,
                                file_size_bytes=size_by_item.get(file_path),
                            )

                        inflight_bytes -= size_by_item.get(file_path, _file_size(file_path))

                    # Top the pool back up to num_workers rather than replacing
                    # only the files that just finished: otherwise every slot
                    # left empty under memory pressure stays empty once the
                    # pressure is gone, and the run ends up one file at a time.
                    # Pressure is checked before each submission; a deferral
                    # counts once per batch of completions, not once per slot.
                    now = time.monotonic()
                    if log_milestones and completed_count < total_files:
                        bucket = (completed_count * 4) // total_files if total_files >= 4 else 0
                        quarter_reached = total_files >= 4 and bucket > last_milestone_bucket
                        time_reached = now - last_milestone_time >= 30.0
                        if quarter_reached or time_reached:
                            last_milestone_time = now
                            last_milestone_bucket = bucket
                            elapsed = time.time() - start_time
                            parts = [
                                f"[cyan]{completed_count}[/]/[cyan]{total_files}[/] files ({completed_count / total_files:.0%})",
                                f"[magenta]{self.stats.total_events:,}[/] events",
                                f"[yellow]{elapsed:.1f}s[/]",
                            ]
                            if elapsed >= 0.5 and self.stats.total_events > 0:
                                parts.append(f"[green]{self.stats.total_events / elapsed:,.0f}[/] events/s")
                            self.logger.info(f"[+] Progress: {' │ '.join(parts)}")
                    if done:
                        last_refill_attempt = now
                        _refill(count_throttle=True)
                    elif (
                        file_queue
                        and len(active_futures) < num_workers
                        and not is_shutdown_requested()
                        and now - last_refill_attempt >= 1.0
                    ):
                        last_refill_attempt = now
                        _refill(count_throttle=False)

                    if not active_futures and file_queue and not is_shutdown_requested():
                        submit(file_queue.popleft())

        if board is not None and not disable_progress:
            with Live(
                Group(progress_main, progress_files),
                console=console,
                refresh_per_second=10,
                transient=True,
            ):
                run_parallel_loop()
        else:
            with progress_main:
                run_parallel_loop()

        # Final statistics
        self.stats.processing_time_seconds = time.time() - start_time

        self._log_summary(failed_files)

        return results, self.stats

    def _log_summary(self, failed_files: list[tuple[Path, str]]):
        """Log processing summary with clean formatting using Rich markup."""
        files_str = f"[cyan]{self.stats.processed_files}[/] files"
        events_str = f"[magenta]{self.stats.total_events:,}[/] events"
        time_str = f"[yellow]{self.stats.processing_time_seconds:.1f}s[/]"
        summary_parts = [files_str, events_str, time_str]

        if self.stats.processing_time_seconds > 1:
            events_per_sec = (
                self.stats.total_events / self.stats.processing_time_seconds
            )
            throughput_str = f"[green]{events_per_sec:,.0f}[/] events/s"
            summary_parts.append(throughput_str)

        self.logger.info(f"[+] Processed: {' │ '.join(summary_parts)}")

        if failed_files:
            self.logger.warning(
                f"[!] [yellow]{len(failed_files)}[/] file(s) failed to process:"
            )
            for path, error in failed_files[:5]:
                self.logger.warning(f"    [-] {literal(path.name)}: {literal(error)}")
            if len(failed_files) > 5:
                self.logger.warning(
                    f"    ... and [yellow]{len(failed_files) - 5}[/] more"
                )

        if self.stats.throttle_events > 0:
            self.logger.warning(
                f"[!] Memory pressure deferred [yellow]{self.stats.throttle_events}[/] "
                "submission(s)"
            )
