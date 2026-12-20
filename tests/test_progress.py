"""Progress reporting: the main process's step line and the workers' board."""

import multiprocessing

from rich.console import Console

from zircolite.progress import PHASES, Steps, WorkerBoard, show_board, worker_progress


class TestWorkerBoard:
    def test_a_slot_reports_its_file_and_step(self):
        board = WorkerBoard(2)
        slot = board.slot(1, 7)

        slot("reading", 40, 100, events=1_000)
        assert board.rows() == [(7, "reading", 40, 100, 1_000)]

        slot("rules", 3, 9)
        assert board.rows() == [(7, "rules", 3, 9, 1_000)], "the events read stay with the file"

        slot.release()
        assert board.rows() == []

    def test_a_new_file_starts_its_slot_afresh(self):
        board = WorkerBoard(1)
        board.slot(0, 2)("rules", 5, 5, events=10)

        board.slot(0, 3)

        assert board.rows() == [(3, "", 0, 0, 0)]

    def test_more_workers_than_slots_share_rather_than_fail(self):
        board = WorkerBoard(2)
        board.slot(3, 0)("indexing")
        assert board.rows() == [(0, "indexing", 0, 0, 0)]

    def test_unknown_steps_read_as_no_step(self):
        board = WorkerBoard(1)
        board.slot(0, 0)("not a phase", 1, 2)
        assert board.rows() == [(0, "", 1, 2, 0)]
        assert PHASES[0] == ""

    def test_shared_board_lives_in_shared_memory(self):
        board = WorkerBoard.shared(3, multiprocessing.get_context("spawn"))
        board.slot(2, 4)("package", 1, 2)
        assert board.rows() == [(4, "package", 1, 2, 0)]


class TestShowBoard:
    def test_rows_follow_busy_slots_and_finished_files_are_not_counted_twice(self):
        board = WorkerBoard(3)
        progress = worker_progress(name_width=8, disable=True)
        tasks: dict = {}
        board.slot(0, 0)("reading", 50, 100, events=500)
        board.slot(1, 1)("rules", 2, 4, events=300)

        assert show_board(progress, tasks, board, ["a.evtx", "b.evtx"], set()) == 800
        assert len(progress.tasks) == 2
        assert progress.tasks[1].fields["detail"] == "2/4 rules"

        # File 1 finished: the main process has counted its events already.
        assert show_board(progress, tasks, board, ["a.evtx", "b.evtx"], {1}) == 500
        assert [task.description for task in progress.tasks] == ["a.evtx"]

    def test_a_step_of_unknown_size_drops_the_previous_total(self):
        board = WorkerBoard(1)
        progress = worker_progress(disable=True)
        tasks: dict = {}
        slot = board.slot(0, 0)
        slot("reading", 100, 100, events=5)
        show_board(progress, tasks, board, ["a.evtx"], set())

        slot("indexing")
        show_board(progress, tasks, board, ["a.evtx"], set())

        assert progress.tasks[0].total is None
        assert progress.tasks[0].fields["phase"] == "indexing"


class TestSteps:
    def test_a_disabled_line_ignores_reports(self):
        steps = Steps(disable=True)
        steps("reading", 1, 2, events=3, item="x.evtx")
        assert steps._progress is None

    def test_each_step_restarts_and_clear_takes_the_line_down(self):
        steps = Steps(disable=False)
        try:
            steps("reading", 5, 10, events=7, item="[x].evtx")
            task = steps._progress.tasks[0]
            assert task.description == "Reading events [cyan]\\[x].evtx[/]"
            assert (task.completed, task.total) == (5, 10)

            started = task.start_time
            steps("reading", 1, 20, events=9, item="y.evtx")
            task = steps._progress.tasks[0]
            assert task.description.endswith("y.evtx[/]") and task.total == 20
            assert task.start_time == started, "the next file of one step keeps its clock"

            steps("indexing")
            task = steps._progress.tasks[0]
            assert task.description == "Building indexes"
            assert task.total is None and task.completed == 0
        finally:
            steps.clear()
        assert steps._progress is None


def test_step_line_preserves_counts_when_the_bar_has_no_total():
    display = Console(width=60, color_system=None)
    with Steps(disable=False) as steps:
        steps("reading", events=7, item="workstation.evtx")
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
        assert "workstation.evtx" in output.get() and "7 events" in output.get()
        assert "%" not in output.get()
        steps("rules", 2, 3, item="workstation.evtx")
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
        assert "workstation.evtx" in output.get() and "2/3 rules" in output.get()


def test_long_name_leaves_room_for_rule_count(monkeypatch):
    import zircolite.progress as progress

    # A legacy Windows console is one column narrower than the width it is given.
    display = Console(width=60, height=24, color_system=None, legacy_windows=False)
    monkeypatch.setattr(progress, "console", display)
    with Steps(disable=False) as steps:
        steps("rules", 100, 1000, item="Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx")
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
    line = output.get().strip()
    assert len(line.splitlines()) == 1
    assert "100/1,000 rules" in line and "10%" in line and ".evtx" in line


def test_timeline_phase_labels_and_row_counts():
    board = WorkerBoard(1)
    progress = worker_progress(disable=True)
    tasks: dict = {}
    board.slot(0, 0)("timeline", 5, 10)
    show_board(progress, tasks, board, ["a.evtx"], set())
    assert progress.tasks[0].fields["phase"] == "timeline"
    assert progress.tasks[0].fields["detail"] == "5/10 rows"

    display = Console(width=80, color_system=None)
    with Steps(disable=False) as steps:
        steps("timeline", 4, 8)
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
        assert "Spooling timeline" in output.get() and "4/8 rows" in output.get()
        steps("Writing the timeline", 3, 6, events=3)
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
        assert "Writing the timeline" in output.get() and "3/6 rows" in output.get()
        steps("Merging timeline runs", 1, 2)
        with display.capture() as output:
            display.print(steps._progress.get_renderable())
        assert "Merging timeline runs" in output.get() and "1/2 batches" in output.get()


def test_step_and_worker_bars_stay_visible_on_standard_widths(monkeypatch):
    import zircolite.progress as progress

    long_name = "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx"
    for width in (80, 100, 120):
        display = Console(width=width, height=24, color_system=None, legacy_windows=False)
        monkeypatch.setattr(progress, "console", display)
        for phase, done, total, detail in (
            ("rules", 1000, 2000, "1,000/2,000 rules"),
            ("reading", 50, 100, "125,000 events"),
        ):
            with Steps(disable=False) as steps:
                steps(phase, done, total, events=125_000, item=long_name)
                with display.capture() as output:
                    display.print(steps._progress.get_renderable())
            line = output.get().strip()
            assert len(line.splitlines()) == 1
            assert ("━" in line or "╸" in line) and "50%" in line and detail in line

        nw = min(36, max(12, width - 56))
        prog = worker_progress(name_width=nw, disable=False)
        prog.add_task(long_name[:nw], total=2000, completed=1000, phase="rules", detail="1,000/2,000 rules")
        with display.capture() as output:
            display.print(prog.get_renderable())
        wline = output.get().strip()
        assert len(wline.splitlines()) == 1
        assert ("━" in wline or "╸" in wline) and "50%" in wline and "1,000/2,000 rules" in wline


def test_show_board_reuses_slot_task_in_place_for_next_file():
    board = WorkerBoard(2)
    progress = worker_progress(name_width=12, disable=True)
    tasks: dict = {}
    names = ["first.evtx", "second.evtx", "third.evtx"]

    board.slot(0, 0)("rules", 1, 4, events=10)
    board.slot(1, 1)("reading", 2, 4, events=20)
    show_board(progress, tasks, board, names, set())
    original_ids = [task.id for task in progress.tasks]
    assert len(progress.tasks) == 2

    board.slot(0, 2)("reading", 3, 6, events=30)
    show_board(progress, tasks, board, names, {0})
    assert len(progress.tasks) == 2
    assert [task.id for task in progress.tasks] == original_ids
    assert progress.tasks[0].description == "third.evtx"
    assert progress.tasks[0].fields["phase"] == "reading"
    assert progress.tasks[1].description == "second.evtx"


def test_board_slot_phase_switch_never_exposes_torn_counts():
    from zircolite.progress import _FIELDS, PHASES

    snapshots: list[tuple[int, int, int]] = []

    class RecordingValues(list):
        def __setitem__(self, index, value):
            super().__setitem__(index, value)
            snapshots.append((self[1], self[2], self[3]))

    backing = RecordingValues([0] * _FIELDS)
    board = WorkerBoard(1, backing)
    slot = board.slot(0, 0)
    slot("reading", 52_428_800, 67_108_864, events=100)
    snapshots.clear()

    slot("rules", 1, 500)

    rules_code = PHASES.index("rules")
    for code, done, total in snapshots:
        assert done <= total, f"torn write exposed {done}/{total} for phase {PHASES[code]}"
        if code == rules_code:
            assert done <= 500 and total <= 500
    assert board.rows() == [(0, "rules", 1, 500, 100)]
