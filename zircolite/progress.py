"""Progress of the steps a working database goes through, and where it shows.

A step reports ``(phase, done, total)``, with ``total`` 0 while its size is
unknown. In the main process a ``Steps`` line shows it; a parallel worker
writes it into its slot of a ``WorkerBoard``, which the main process reads to
draw one row per worker. A board slot is a few integers, so process workers
share the board through shared memory instead of sending messages.
"""

from collections.abc import MutableSequence, Sequence
from typing import Any, Protocol, Self

from rich.cells import cell_len, set_cell_size
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Column

from .console import console, is_quiet, literal

PHASE_LABELS = {
    "reading": "Reading events",
    "indexing": "Building indexes",
    "saving": "Saving the database",
    "loading": "Loading the database",
    "package": "Spooling events for the package",
    "prefilter": "Building the literal index",
    "rules": "Executing rules",
    "timeline": "Spooling timeline",
    "slicing": "Planning EVTX slices",
}
# The same steps in a worker's row, where the file name says the rest.
_ROW_LABELS = {
    "reading": "reading", "indexing": "indexing", "saving": "saving", "loading": "loading",
    "package": "package spool", "prefilter": "literal index", "rules": "rules",
    "timeline": "timeline",
}
_ROW_LABEL_WIDTH = max(map(len, _ROW_LABELS.values()))
# Board codes: 0 is a free slot or a worker between steps.
PHASES = ("", *PHASE_LABELS)
_CODES = {phase: code for code, phase in enumerate(PHASES)}
_FIELDS = 5  # file index + 1 (0 when idle), phase code, done, total, events


def shorten_filename(name: str, width: int) -> str:
    """Rotated log names often differ only at the end. Keep both ends in view."""
    if cell_len(name) <= width:
        return name
    tail = (width - 1) // 2
    return set_cell_size(name, width - 1 - tail) + "…" + set_cell_size(name[::-1], tail)[::-1]


class Reporter(Protocol):
    def __call__(self, phase: str, done: int = 0, total: int = 0, *,
                 events: int | None = None, item: str | None = None) -> None: ...

    def clear(self) -> None: ...


def _unknown_size(progress: Progress, task_id: Any) -> None:
    """Make a task's size unknown again, which ``update`` and ``reset`` cannot."""
    with progress._lock:
        for task in progress.tasks:
            if task.id == task_id:
                task.total = None


def _update(progress: Progress, task_id: Any, total: int, **values: Any) -> None:
    """``Progress.update``, with ``total`` 0 for a size unknown again."""
    if total:
        progress.update(task_id, total=total, **values)
        return
    _unknown_size(progress, task_id)
    progress.update(task_id, **values)


def step_progress(*, disable: bool = False) -> Progress:
    """One transient line per active step. The bar uses the space left by its labels."""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=None, table_column=Column(ratio=1)),
        TaskProgressColumn(),
        TextColumn("{task.fields[detail]}"),
        TimeElapsedColumn(),
        expand=True,
        console=console,
        transient=True,
        disable=disable,
    )


class Steps:
    """The main process's progress line, shown while a step runs.

    The first report starts the line and clear() takes it down before results
    are printed. Each new phase restarts the clock.
    """

    def __init__(self, *, source: str | None = None, disable: bool | None = None) -> None:
        self.source = source
        self.disable = (is_quiet() or not console.is_terminal) if disable is None else disable
        self._progress: Progress | None = None
        self._task: Any = None
        self._phase = ""

    def __call__(self, phase: str, done: int = 0, total: int = 0, *,
                 events: int | None = None, item: str | None = None) -> None:
        if self.disable:
            return
        item = item or self.source
        description = PHASE_LABELS.get(phase, phase)
        detail = "" if events is None else f"{events:,} events"
        if phase == "rules" and total:
            detail = f"{done:,}/{total:,} rules"
        elif phase in ("timeline", "Writing the timeline"):
            detail = f"{done:,}/{total:,} rows" if total else ("" if events is None else f"{events:,} rows")
        elif phase == "Merging timeline runs" and total:
            detail = f"{done:,}/{total:,} batches"
        if item:
            # Leave room for the spinner, percent, elapsed time, column gaps,
            # and a visible progress bar on terminals wide enough to hold one.
            min_bar = 12 if console.width >= 72 else 0
            min_name = 11 if console.width >= 72 else 8
            width = max(min_name, console.width - cell_len(description) - len(detail) - 19 - min_bar)
            description += f" [cyan]{literal(shorten_filename(item, width))}[/]"
        if self._progress is None:
            self._progress = step_progress()
            self._progress.start()
            self._task = self._progress.add_task(description, total=total or None, completed=done, detail=detail)
        elif phase != self._phase:
            # A new step: its own clock and estimate. reset() redraws at once,
            # so an unknown size has to be set before it.
            if not total:
                _unknown_size(self._progress, self._task)
            self._progress.reset(self._task, total=total or None, completed=done, description=description,
                                 detail=detail)
        else:
            _update(self._progress, self._task, total, completed=done, description=description, detail=detail)
        self._phase = phase

    def clear(self) -> None:
        if self._progress is not None:
            self._progress.stop()
            self._progress = None
            self._phase = ""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.clear()


class WorkerBoard:
    """One slot of plain integers per worker, which the main process reads to show them.

    ``shared`` puts the slots in shared memory for process workers; it must
    reach them when they start, through the pool's initializer arguments.
    Reads are not locked: a row drawn from two half-updated values is put
    right by the next refresh.
    """

    def __init__(self, slots: int, values: MutableSequence[int] | None = None) -> None:
        self.slots = max(1, slots)
        self.values: MutableSequence[int] = values if values is not None else [0] * (self.slots * _FIELDS)

    @classmethod
    def shared(cls, slots: int, context: Any) -> "WorkerBoard":
        return cls(slots, context.RawArray("q", max(1, slots) * _FIELDS))

    def slot(self, worker: int, file_index: int) -> "BoardSlot":
        return BoardSlot(self.values, (worker % self.slots) * _FIELDS, file_index)

    def rows(self) -> list[tuple[int, str, int, int, int]]:
        """``(file index, phase, done, total, events)`` of every busy slot."""
        values = list(self.values)
        rows = []
        for base in range(0, len(values), _FIELDS):
            file, code, done, total, events = values[base:base + _FIELDS]
            if file:
                rows.append((file - 1, PHASES[code] if 0 <= code < len(PHASES) else "", done, total, events))
        return rows


class BoardSlot:
    """A worker's slot on the board: a ``Reporter`` for the file it is working on."""

    def __init__(self, values: MutableSequence[int], base: int, file_index: int) -> None:
        self.values = values
        self.base = base
        for offset in range(1, _FIELDS):
            values[base + offset] = 0
        values[base] = file_index + 1

    def __call__(self, phase: str, done: int = 0, total: int = 0, *,
                 events: int | None = None, item: str | None = None) -> None:
        values, base = self.values, self.base
        code = _CODES.get(phase, 0)
        prev_code = values[base + 1]
        if code != prev_code:
            # Zero progress before swapping the phase code so the 10 Hz poller
            # never reads the previous phase's byte counts under the new phase.
            values[base + 2] = 0
            values[base + 3] = 0
            values[base + 1] = code
            values[base + 3] = total
            values[base + 2] = done
        elif total >= values[base + 3]:
            values[base + 3] = total
            values[base + 2] = done
        else:
            values[base + 2] = done
            values[base + 3] = total
        if events is not None:
            values[base + 4] = events

    def clear(self) -> None:
        """Rules follow on the same slot, so there is nothing to take down."""

    def release(self) -> None:
        self.values[self.base] = 0


def worker_progress(*, name_width: int = 20, disable: bool = False) -> Progress:
    """One row per busy worker: its file, its step, and how far the step is.

    Fixed widths keep the bars in place as rows come, go and change step.
    """
    max_name = min(36, max(12, console.width - 56))
    effective_name_width = min(name_width, max_name)
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}", table_column=Column(width=effective_name_width, no_wrap=True)),
        TextColumn("[cyan]{task.fields[phase]}[/]", table_column=Column(width=_ROW_LABEL_WIDTH, no_wrap=True)),
        BarColumn(bar_width=None, table_column=Column(ratio=1)),
        TaskProgressColumn(),
        TextColumn("{task.fields[detail]}"),
        expand=True,
        console=console,
        transient=True,
        disable=disable,
    )


def show_board(progress: Progress, tasks: dict[int, Any], board: WorkerBoard, names: Sequence[str],
               finished: set[int]) -> int:
    """Draw the board's busy slots as rows of ``progress``; returns the events they have read so far.

    ``tasks`` is keyed by board slot so a worker moving to a new file updates
    its existing row in place instead of removing and re-adding it at the end.
    A file the main process has already counted as finished is skipped, so its
    events are not counted twice.
    """
    values = list(board.values)
    busy: dict[int, tuple[int, str, int, int, int]] = {}
    for slot_idx, base in enumerate(range(0, len(values), _FIELDS)):
        file, code, done, total, events = values[base:base + _FIELDS]
        if file:
            file_idx = file - 1
            if file_idx not in finished and 0 <= file_idx < len(names):
                phase = PHASES[code] if 0 <= code < len(PHASES) else ""
                busy[slot_idx] = (file_idx, phase, done, total, events)
    for slot_idx in [slot_idx for slot_idx in tasks if slot_idx not in busy]:
        progress.remove_task(tasks.pop(slot_idx))
    live = 0
    for slot_idx, (file_idx, phase, done, total, events) in busy.items():
        label = _ROW_LABELS.get(phase, "starting")
        detail = f"[magenta]{events:,}[/] events" if events else ""
        if phase == "rules" and total:
            detail = f"{done:,}/{total:,} rules"
        elif phase == "timeline" and total:
            detail = f"{done:,}/{total:,} rows"
        elif phase == "timeline" and events:
            detail = f"[magenta]{events:,}[/] rows"
        if slot_idx not in tasks:
            tasks[slot_idx] = progress.add_task(names[file_idx], total=total or None, completed=done,
                                                phase=label, detail=detail)
        else:
            _update(progress, tasks[slot_idx], total, description=names[file_idx], completed=done,
                    phase=label, detail=detail)
        live += events
    return live
