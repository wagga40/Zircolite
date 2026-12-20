"""
Tests for the parallel processing module.
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import contextlib

from zircolite.evtx_slices import AUTO_MIN_CHUNKS, CHUNKS_PER_MIB, SLICE_CHUNKS
from zircolite.parallel import (
    MemoryAwareParallelProcessor,
    ParallelConfig,
    ParallelStats,
    calculate_optimal_workers,
    slice_chunks_for,
)

# ============================================================================
# CONFIGURATION DATACLASSES
# ============================================================================


class TestParallelConfig:
    """Tests for ParallelConfig dataclass."""

    def test_default_values(self):
        config = ParallelConfig()

        assert config.max_workers is None
        assert config.min_workers == 1
        assert config.memory_limit_percent == 85.0
        assert config.sort_by_size is True
        assert config.adaptive_memory is True

    def test_custom_values(self):
        config = ParallelConfig(
            max_workers=4,
            min_workers=2,
            memory_limit_percent=80.0,
        )

        assert config.max_workers == 4
        assert config.min_workers == 2
        assert config.memory_limit_percent == 80.0

    def test_override_new_fields(self):
        config = ParallelConfig(sort_by_size=False, adaptive_memory=False)
        assert config.sort_by_size is False
        assert config.adaptive_memory is False


class TestParallelStats:
    """Tests for ParallelStats dataclass."""

    def test_default_values(self):
        stats = ParallelStats()

        assert stats.processed_files == 0
        assert stats.total_events == 0
        assert stats.processing_time_seconds == 0.0
        assert stats.workers_used == 0
        assert stats.throttle_events == 0

    def test_custom_values(self):
        stats = ParallelStats(
            processed_files=8,
            total_events=1000,
            throttle_events=5,
        )

        assert stats.processed_files == 8
        assert stats.total_events == 1000
        assert stats.throttle_events == 5


# ============================================================================
# PROCESSOR INIT
# ============================================================================


class TestMemoryAwareParallelProcessorInit:
    """Tests for MemoryAwareParallelProcessor initialization."""

    def test_init_defaults(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        assert processor.config is not None
        assert processor.logger is test_logger
        assert isinstance(processor.stats, ParallelStats)

    def test_init_with_config(self, test_logger):
        config = ParallelConfig(max_workers=4)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        assert processor.config.max_workers == 4


# ============================================================================
# MEMORY HELPERS
# ============================================================================


class TestMemoryAwareParallelProcessorMemory:
    """Tests for memory-related methods."""

    def test_get_available_memory_mb(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.available = 8 * 1024 * 1024 * 1024
            available = processor.get_available_memory_mb()
            assert available == 8 * 1024

    def test_get_current_memory_mb(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        with patch.object(processor._process, 'memory_info') as mock_mem:
            mock_mem.return_value.rss = 512 * 1024 * 1024
            current = processor.get_current_memory_mb()
            assert current == 512.0

    def test_get_memory_percent(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.percent = 65.5
            percent = processor.get_memory_percent()
            assert percent == 65.5

    def test_should_throttle_below_limit(self, test_logger):
        config = ParallelConfig(memory_limit_percent=75.0)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.percent = 50.0
            assert processor.should_throttle() is False

    def test_should_throttle_above_limit(self, test_logger):
        config = ParallelConfig(memory_limit_percent=75.0)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.percent = 80.0
            assert processor.should_throttle() is True


# ============================================================================
# WORKER CALCULATION
# ============================================================================


class TestMemoryAwareParallelProcessorWorkerCalc:
    """Tests for worker calculation."""

    def test_calculate_optimal_workers_with_max_set(self, test_logger, tmp_path):
        config = ParallelConfig(max_workers=4)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        files = []
        for i in range(10):
            f = tmp_path / f"test_{i}.evtx"
            f.write_bytes(b"x" * 1000)
            files.append(f)

        workers = processor.calculate_optimal_workers(files)
        assert workers == 4

    def test_calculate_optimal_workers_auto(self, test_logger, tmp_path):
        config = ParallelConfig(max_workers=None)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        files = []
        for i in range(5):
            f = tmp_path / f"test_{i}.evtx"
            f.write_bytes(b"x" * 1024 * 1024)
            files.append(f)

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.available = 8 * 1024 * 1024 * 1024
            workers = processor.calculate_optimal_workers(files)
            assert workers >= 1
            assert workers <= len(files)

    def test_calculate_optimal_workers_respects_min(self, test_logger, tmp_path):
        config = ParallelConfig(max_workers=None, min_workers=2)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        f = tmp_path / "test.evtx"
        f.write_bytes(b"x" * 1000)
        files = [f]

        workers = processor.calculate_optimal_workers(files)
        assert workers == 1  # single file can't exceed file count

    def test_estimate_memory_per_file(self, test_logger, tmp_path):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        files = []
        for i in range(3):
            f = tmp_path / f"test_{i}.evtx"
            f.write_bytes(b"x" * (1024 * 1024))
            files.append(f)

        estimate = processor.estimate_memory_per_file(files)
        assert estimate > 0
        assert estimate < 100


# ============================================================================
# CONSOLIDATED WORKER CALCULATION (module-level function)
# ============================================================================


class TestConsolidatedWorkerCalc:
    """Tests for the module-level calculate_optimal_workers function."""

    def test_returns_max_workers_when_set(self):
        result = calculate_optimal_workers(
            file_sizes=[1024] * 5,
            available_memory_mb=8192,
            cpu_count=4,
            max_workers=3,
        )
        assert result == 3

    def test_max_workers_clamped_to_file_count(self):
        result = calculate_optimal_workers(
            file_sizes=[1024] * 2,
            available_memory_mb=8192,
            cpu_count=4,
            max_workers=10,
        )
        assert result == 2

    def test_respects_min_workers(self):
        result = calculate_optimal_workers(
            file_sizes=[1024] * 5,
            available_memory_mb=8192,
            cpu_count=4,
            min_workers=2,
            max_workers=5,
        )
        assert result >= 2

    def test_min_workers_clamped_to_file_count(self):
        """Never spawn more workers than files (idle threads)."""
        result = calculate_optimal_workers(
            file_sizes=[1024],
            available_memory_mb=8192,
            cpu_count=4,
            min_workers=4,
            max_workers=5,
        )
        assert result == 1

    def test_empty_file_list(self):
        assert calculate_optimal_workers([], 8192, 4) == 1

    def test_auto_scales_with_resources(self):
        result = calculate_optimal_workers(
            file_sizes=[1024 * 1024] * 10,
            available_memory_mb=16384,
            cpu_count=8,
        )
        assert 1 <= result <= 32
        assert result <= 10

    def test_process_workers_stop_at_the_cpu_count(self):
        sizes = [16 * 1024 * 1024] * 450
        assert calculate_optimal_workers(sizes, 65536, 10) == 20
        assert calculate_optimal_workers(sizes, 65536, 10, executor="process") == 10

    def test_process_workers_budget_an_interpreter_each(self):
        # Even a tiny input costs a whole interpreter holding the ruleset.
        assert calculate_optimal_workers([1024] * 20, 1000, 10, executor="process") == 6

    def test_an_explicit_count_is_not_capped_for_processes(self):
        assert calculate_optimal_workers([1024] * 20, 1000, 10, max_workers=12, executor="process") == 12

    def test_never_exceeds_max_cap(self):
        result = calculate_optimal_workers(
            file_sizes=[100] * 100,
            available_memory_mb=999999,
            cpu_count=64,
            max_cap=16,
        )
        assert result <= 16

    def test_utils_delegates_to_parallel(self, tmp_path):
        """utils.analyze_files_and_recommend_mode uses the consolidated function."""
        from zircolite.utils import analyze_files_and_recommend_mode

        files = []
        for i in range(3):
            p = tmp_path / f"f{i}.evtx"
            p.write_bytes(b"x" * (1024 * 1024))
            files.append(p)

        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.available = 16 * 1024**3
            mock_vm.return_value.total = 32 * 1024**3

            _, _, stats = analyze_files_and_recommend_mode(files)

        assert "parallel_workers" in stats
        assert stats["parallel_workers"] >= 1


# ============================================================================
# EVTX MEMORY ESTIMATE
# ============================================================================


EVTX_HEAD = b"ElfFile\x00" + b"\x00" * 120
MIB = 1024 * 1024

# Single-file peak RSS (MiB) with the merged Windows ruleset, keyed by EVTX size
# (MiB). Measured 2026-10-12 on arm64 macOS over T001, LOGS, BHG, HANCITOR and zirko.
MEASURED_EVTX_PEAKS = [
    (142, 275), (150, 313), (166, 264), (177, 282), (203, 329),
    (1000, 1154), (1200, 760), (1468, 750), (2048, 1271), (2048, 1422),
]


def _inputs(directory: Path, evtx: int, other: int = 0) -> list[Path]:
    """Files carrying only a signature; tests patch the size estimate."""
    files = []
    for i in range(evtx):
        files.append(directory / f"e{i}.evtx")
        files[-1].write_bytes(EVTX_HEAD)
    for i in range(other):
        files.append(directory / f"j{i}.json")
        files[-1].write_bytes(b'{"a": 1}\n')
    return files


class TestSliceSizeForTheMachine:
    """A run left to size its slices looks at its input, its cores and its memory."""

    LARGE = 13 * 1024**3

    @pytest.mark.parametrize("cores, memory_gib", [(10, 64), (8, 16), (12, 16), (4, 8), (2, 4)])
    def test_large_input_on_a_roomy_machine_keeps_the_standard_slice(self, cores, memory_gib):
        assert slice_chunks_for(self.LARGE, cores, memory_gib * 1024) == SLICE_CHUNKS

    @pytest.mark.parametrize("cores, memory_gib, expected_mib", [
        (8, 8, 64), (4, 4, 64), (16, 16, 64), (32, 32, 64), (8, 6, 32), (16, 8, 16), (8, 4, 16),
    ])
    def test_a_slice_is_halved_until_a_worker_per_core_fits_in_half_the_memory(self, cores, memory_gib,
                                                                               expected_mib):
        assert slice_chunks_for(self.LARGE, cores, memory_gib * 1024) == expected_mib * CHUNKS_PER_MIB

    def test_memory_never_takes_a_slice_under_the_floor(self):
        assert slice_chunks_for(self.LARGE, 8, 2 * 1024) == AUTO_MIN_CHUNKS
        assert slice_chunks_for(self.LARGE, 64, 1024) == AUTO_MIN_CHUNKS

    def test_small_input_is_cut_for_the_cores_whatever_the_memory(self):
        assert slice_chunks_for(157 * 1024**2, 10, 64 * 1024) == AUTO_MIN_CHUNKS
        assert slice_chunks_for(600 * 1024**2, 10, 64 * 1024) == 32 * CHUNKS_PER_MIB
        # The smaller of the two answers stands.
        assert slice_chunks_for(1000 * 1024**2, 8, 6 * 1024) == 32 * CHUNKS_PER_MIB
        assert slice_chunks_for(300 * 1024**2, 8, 8 * 1024) == 32 * CHUNKS_PER_MIB

    def test_memory_that_cannot_be_read_leaves_the_input_to_decide(self):
        assert slice_chunks_for(self.LARGE, 8, None) == SLICE_CHUNKS
        assert slice_chunks_for(157 * 1024**2, 8, None) == AUTO_MIN_CHUNKS

    def test_no_more_cores_count_than_workers_can_start(self):
        """128 cores would ask for 64 MiB slices that 32 workers have no use for."""
        assert slice_chunks_for(self.LARGE, 128, 512 * 1024) == SLICE_CHUNKS
        assert slice_chunks_for(self.LARGE, 0, 64 * 1024) == SLICE_CHUNKS


class TestEvtxMemoryEstimate:
    """EVTX records are bulky next to the rows they become; the estimate says so."""

    def test_the_signature_decides_not_the_name(self, tmp_path):
        import gzip

        from zircolite.parallel import is_plain_evtx

        evtx = tmp_path / "a.evtx"
        evtx.write_bytes(EVTX_HEAD)
        renamed = tmp_path / "a.json"
        renamed.write_bytes(EVTX_HEAD)
        impostor = tmp_path / "b.evtx"
        impostor.write_bytes(b'{"Event": {}}\n')
        compressed = tmp_path / "c.evtx.gz"
        compressed.write_bytes(gzip.compress(EVTX_HEAD))
        empty = tmp_path / "d.evtx"
        empty.write_bytes(b"")

        assert is_plain_evtx(evtx)
        assert is_plain_evtx(str(renamed))
        assert not is_plain_evtx(impostor)
        assert not is_plain_evtx(compressed)
        assert not is_plain_evtx(empty)
        assert not is_plain_evtx(tmp_path / "missing.evtx")
        assert not is_plain_evtx(tmp_path)

    def test_every_file_must_be_plain_evtx(self, tmp_path):
        from zircolite.parallel import all_plain_evtx

        evtx = _inputs(tmp_path, 2)
        assert all_plain_evtx(evtx)
        assert not all_plain_evtx([*evtx, *_inputs(tmp_path, 0, 1)])
        assert not all_plain_evtx([])

    @pytest.mark.parametrize("size_mib,evtx,expected", [
        (5, True, 5.0), (30, True, 4.0), (64, True, 3.5), (99, True, 3.5),
        (100, True, 2.5), (511, True, 2.5), (512, True, 2.0), (2048, True, 2.0),
        (5, False, 5.0), (30, False, 4.0), (100, False, 3.5), (2048, False, 3.5),
    ])
    def test_multiplier_drops_only_for_large_evtx(self, size_mib, evtx, expected):
        from zircolite.parallel import memory_multiplier_for

        assert memory_multiplier_for(size_mib, evtx=evtx) == expected
        assert memory_multiplier_for(size_mib) == memory_multiplier_for(size_mib, evtx=False)

    @pytest.mark.parametrize("size_mib,peak_mib", MEASURED_EVTX_PEAKS)
    def test_evtx_estimate_keeps_headroom_over_measured_peaks(self, size_mib, peak_mib):
        from zircolite.parallel import process_worker_mb

        assert process_worker_mb(size_mib, evtx=True) >= 1.5 * peak_mib

    def test_large_evtx_affords_more_process_workers(self):
        # T001: eight EVTX files averaging 1.7 GiB, 40 GiB free, 10 cores.
        sizes = [1704 * MIB] * 8
        assert calculate_optimal_workers(sizes, 40 * 1024, 10, executor="process") == 5
        assert calculate_optimal_workers(sizes, 40 * 1024, 10, executor="process", evtx=True) == 8

    def test_large_evtx_can_choose_processes_where_other_input_cannot(self):
        from zircolite.parallel import select_executor

        sizes = [512 * MIB] * 4
        assert select_executor("auto", sizes, 3072, 8)[0] == "thread"
        assert select_executor("auto", sizes, 3072, 8, evtx=True)[0] == "process"

    def test_processor_estimate_uses_the_evtx_multiplier(self, test_logger, tmp_path):
        evtx = _inputs(tmp_path, 2)
        other = _inputs(tmp_path, 0, 2)
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        with patch("zircolite.parallel.estimate_input_size", return_value=200 * MIB):
            assert processor.estimate_memory_per_file(evtx) == pytest.approx(200 * 2.5)
            assert processor.estimate_memory_per_file(other) == pytest.approx(200 * 3.5)
            # One file that is not plain EVTX keeps the whole list on the general estimate.
            assert processor.estimate_memory_per_file([*evtx, other[0]]) == pytest.approx(200 * 3.5)

    def test_processor_worker_count_uses_the_evtx_multiplier(self, test_logger, tmp_path):
        evtx = _inputs(tmp_path, 8)
        other = _inputs(tmp_path, 0, 8)
        processor = MemoryAwareParallelProcessor(ParallelConfig(executor="process"), logger=test_logger)

        with patch.object(processor, "get_available_memory_mb", return_value=16 * 1024), \
             patch("zircolite.parallel.os.cpu_count", return_value=10), \
             patch("zircolite.parallel.estimate_input_size", return_value=1024 * MIB):
            assert processor.calculate_optimal_workers(other) == 3
            assert processor.calculate_optimal_workers(evtx) == 6

    def test_mode_recommendation_reads_the_files(self, tmp_path):
        from zircolite.utils import analyze_files_and_recommend_mode

        evtx = _inputs(tmp_path, 8)
        other = _inputs(tmp_path, 0, 8)
        memory = MagicMock(available=16 * 1024**3, total=32 * 1024**3)

        with patch("zircolite.utils.psutil.virtual_memory", return_value=memory), \
             patch("zircolite.utils.os.cpu_count", return_value=10), \
             patch("zircolite.utils.estimate_input_size", return_value=1024 * MIB):
            _, _, evtx_stats = analyze_files_and_recommend_mode(evtx, "auto")
            _, _, other_stats = analyze_files_and_recommend_mode(other, "auto")

        assert evtx_stats["memory_per_file"] == pytest.approx(1024 * MIB * 2.0)
        assert other_stats["memory_per_file"] == pytest.approx(1024 * MIB * 3.5)
        assert (evtx_stats["executor"], evtx_stats["parallel_workers"]) == ("process", 6)
        assert (other_stats["executor"], other_stats["parallel_workers"]) == ("process", 3)


def _evtx_with_records(path: Path, chunks: list[tuple[int, int]]) -> Path:
    """An EVTX header followed by one chunk per (first, last) record-number pair."""
    import struct

    data = bytearray(EVTX_HEAD.ljust(4096, b"\x00"))
    for first, last in chunks:
        chunk = bytearray(65536)
        chunk[:8] = b"ElfChnk\x00"
        struct.pack_into("<QQ", chunk, 8, first, last)
        data += chunk
    path.write_bytes(bytes(data))
    return path


class TestEvtxRecordCount:
    """Records are counted from chunk headers, without parsing a record."""

    def test_sums_the_chunks(self, tmp_path):
        from zircolite.parallel import evtx_record_count

        path = _evtx_with_records(tmp_path / "a.evtx", [(1, 100), (101, 250)])
        assert evtx_record_count(path) == 250

    def test_skips_chunks_that_cannot_hold_their_claimed_records(self, tmp_path):
        from zircolite.parallel import evtx_record_count

        path = _evtx_with_records(tmp_path / "a.evtx", [(1, 100), (1, 2**64 - 1), (500, 10), (101, 150)])
        assert evtx_record_count(path) == 150

    def test_stops_at_the_first_missing_or_truncated_chunk(self, tmp_path):
        from zircolite.parallel import evtx_record_count

        path = _evtx_with_records(tmp_path / "a.evtx", [(1, 10), (11, 20)])
        with open(path, "ab") as handle:
            handle.write(b"ElfChnk\x00" + b"\x01" * 8)
        assert evtx_record_count(path) == 20
        gap = _evtx_with_records(tmp_path / "b.evtx", [(1, 10), (0, 0), (11, 20)])
        with open(gap, "r+b") as handle:
            handle.seek(4096 + 65536)
            handle.write(b"\x00" * 8)
        assert evtx_record_count(gap) == 10

    def test_other_inputs_hold_no_records(self, tmp_path):
        from zircolite.parallel import evtx_record_count

        other = tmp_path / "a.json"
        other.write_bytes(b'{"a": 1}\n')
        assert evtx_record_count(other) == 0
        assert evtx_record_count(tmp_path / "missing.evtx") == 0

    def test_limit_stops_the_scan(self, tmp_path):
        from zircolite.parallel import evtx_record_count, evtx_records_exceed

        path = _evtx_with_records(tmp_path / "a.evtx", [(1, 1000), (1001, 2000), (2001, 3000)])
        assert evtx_record_count(path, limit=1500) == 2000
        assert evtx_records_exceed([path, path], 5999)
        assert not evtx_records_exceed([path, path], 6000)


# ============================================================================
# LPT SCHEDULING
# ============================================================================


class TestLPTScheduling:
    """Tests for Longest Processing Time file scheduling."""

    def test_sort_files_by_size_descending(self, tmp_path):
        small = tmp_path / "small.evtx"
        medium = tmp_path / "medium.evtx"
        large = tmp_path / "large.evtx"
        small.write_bytes(b"x" * 100)
        medium.write_bytes(b"x" * 500)
        large.write_bytes(b"x" * 1000)

        result = MemoryAwareParallelProcessor.sort_files_by_size(
            [small, medium, large]
        )

        assert result[0] == large
        assert result[1] == medium
        assert result[2] == small

    def test_sort_handles_missing_files(self, tmp_path):
        existing = tmp_path / "exists.evtx"
        existing.write_bytes(b"x" * 500)
        missing = tmp_path / "missing.evtx"

        result = MemoryAwareParallelProcessor.sort_files_by_size(
            [missing, existing]
        )

        assert result[0] == existing
        assert result[1] == missing

    def test_sort_empty_list(self):
        assert MemoryAwareParallelProcessor.sort_files_by_size([]) == []

    def test_parallel_uses_sort_when_enabled(self, test_logger, tmp_path):
        files = []
        sizes = [100, 1000, 500]
        for i, size in enumerate(sizes):
            f = tmp_path / f"file_{i}.json"
            f.write_bytes(b"x" * size)
            files.append(f)

        processing_order = []

        def track_order(f):
            processing_order.append(f.name)
            return (1, {"file": str(f)})

        config = ParallelConfig(max_workers=1, sort_by_size=True)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)
        processor.process_files_parallel(
            files, track_order, disable_progress=True
        )

        assert processing_order[0] == "file_1.json"  # 1000 bytes
        assert processing_order[1] == "file_2.json"  # 500 bytes
        assert processing_order[2] == "file_0.json"  # 100 bytes

    def test_parallel_no_sort_when_disabled(self, test_logger, tmp_path):
        files = []
        sizes = [100, 1000, 500]
        for i, size in enumerate(sizes):
            f = tmp_path / f"file_{i}.json"
            f.write_bytes(b"x" * size)
            files.append(f)

        processing_order = []

        def track_order(f):
            processing_order.append(f.name)
            return (1, {"file": str(f)})

        config = ParallelConfig(max_workers=1, sort_by_size=False)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)
        processor.process_files_parallel(
            files, track_order, disable_progress=True
        )

        assert processing_order == ["file_0.json", "file_1.json", "file_2.json"]


# ============================================================================
# ADAPTIVE MEMORY ESTIMATION
# ============================================================================


class TestAdaptiveMemory:
    """Tests for runtime memory calibration."""

    def test_calibrate_memory_updates_estimate(self, test_logger, tmp_path):
        f = tmp_path / "test.evtx"
        f.write_bytes(b"x" * (1024 * 1024))

        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor._first_file_memory_before = 100.0

        processor.calibrate_memory(f, 120.0)  # 20 MB delta

        assert processor._calibrated_memory_per_file_mb is not None

        calibrated = processor.estimate_memory_per_file([f])
        assert calibrated == processor._calibrated_memory_per_file_mb

    def test_calibrate_no_op_if_no_before_snapshot(self, test_logger, tmp_path):
        f = tmp_path / "test.evtx"
        f.write_bytes(b"x" * 1024)

        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor.calibrate_memory(f, 200.0)

        assert processor._calibrated_memory_per_file_mb is None

    def test_calibrate_no_op_if_negative_delta(self, test_logger, tmp_path):
        f = tmp_path / "test.evtx"
        f.write_bytes(b"x" * 1024)

        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor._first_file_memory_before = 200.0
        processor.calibrate_memory(f, 100.0)  # delta < 0

        assert processor._calibrated_memory_per_file_mb is None

    def test_adaptive_memory_in_parallel_run(self, test_logger, tmp_path):
        files = []
        for i in range(3):
            f = tmp_path / f"test_{i}.json"
            f.write_bytes(b"x" * (512 * 1024))
            files.append(f)

        config = ParallelConfig(
            max_workers=1, adaptive_memory=True, sort_by_size=False
        )
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        def simple(f):
            return (10, {"file": str(f)})

        _, stats = processor.process_files_parallel(
            files, simple, disable_progress=True
        )

        assert stats.processed_files == 3


# ============================================================================
# THROTTLING
# ============================================================================


class TestRealThrottling:
    """Tests for submission-pausing throttle behaviour."""

    def test_submissions_deferred_under_pressure(self, test_logger, tmp_path):
        files = []
        for i in range(8):
            f = tmp_path / f"test_{i}.json"
            f.write_text("{}")
            files.append(f)

        config = ParallelConfig(
            max_workers=2,
            memory_limit_percent=10.0,
            sort_by_size=False,
        )
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        def simple_process(f):
            return (1, {"file": str(f)})

        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.percent = 95.0
            _, stats = processor.process_files_parallel(
                files, simple_process, disable_progress=True
            )

        assert stats.processed_files == 8
        assert stats.throttle_events > 0

    def test_all_files_eventually_processed_despite_throttle(
        self, test_logger, tmp_path
    ):
        """Even under sustained throttling, all files complete via safety valve."""
        files = []
        for i in range(5):
            f = tmp_path / f"test_{i}.json"
            f.write_text("{}")
            files.append(f)

        config = ParallelConfig(
            max_workers=1,
            memory_limit_percent=5.0,
            sort_by_size=False,
        )
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        def simple(f):
            return (1, None)

        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.percent = 99.0
            _, stats = processor.process_files_parallel(
                files, simple, disable_progress=True
            )

        assert stats.processed_files == 5

    def test_throttle_events_counted_under_memory_pressure(self, test_logger, tmp_path):
        """Legacy throttle_events counter is also incremented."""
        files = []
        for i in range(6):
            f = tmp_path / f"test_{i}.json"
            f.write_text('{}')
            files.append(f)

        config = ParallelConfig(
            max_workers=2,
            memory_limit_percent=10.0,
        )
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        def simple_process(f):
            return (1, {"file": str(f)})

        with patch('psutil.virtual_memory') as mock_vm:
            mock_vm.return_value.percent = 95.0
            results, stats = processor.process_files_parallel(
                files, simple_process, disable_progress=True,
            )

        assert stats.processed_files == 6
        assert stats.throttle_events > 0

    def test_pool_refills_after_throttle_clears(self, test_logger, tmp_path):
        """A brief memory spike must not cost worker slots for the rest of the run.

        Each completion used to submit at most one file, and none while
        throttled, so every deferral removed a slot for good: once memory
        recovered the run carried on one file at a time.
        """
        import threading
        import time

        num_workers, spike = 4, 3
        files = []
        for i in range(24):
            f = tmp_path / f"f{i:02}.json"
            f.write_text("{}")
            files.append(f)

        lock = threading.Lock()
        active = 0
        samples = []  # files in flight as each one starts

        def slow(path):
            nonlocal active
            with lock:
                active += 1
                samples.append(active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return 1, None

        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(
                max_workers=num_workers, adaptive_memory=False, sort_by_size=False
            ),
            logger=test_logger,
        )
        checks = 0

        def spike_then_recover():
            nonlocal checks
            checks += 1
            return checks <= spike

        processor.should_throttle = spike_then_recover
        _, stats = processor.process_files_parallel(files, slow, disable_progress=True)

        assert stats.processed_files == 24
        assert stats.throttle_events == spike
        assert max(samples[num_workers:]) == num_workers

    def test_budget_counts_files_submitted_but_not_yet_resident(self, test_logger):
        """RSS does not include a file submitted a moment ago, so it is added in."""
        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(memory_limit_percent=90.0), logger=test_logger
        )
        processor._calibrated_memory_per_file_mb = 40.0

        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 1000 * 1024 * 1024
            mock_vm.return_value.available = 180 * 1024 * 1024  # 82% used

            assert processor._would_exceed_memory_budget() is False  # 86%
            assert processor._would_exceed_memory_budget(pending=1) is False  # 90%
            assert processor._would_exceed_memory_budget(pending=2) is True  # 94%

    def test_refill_projects_each_file_on_top_of_the_ones_before(self, test_logger, tmp_path):
        """One refill can submit several files within microseconds.

        Checking each against current RSS alone let a refill of k slots commit
        k estimates while checking for one.
        """
        import time

        num_workers, spike = 4, 3
        files = []
        for i in range(12):
            f = tmp_path / f"f{i:02}.json"
            f.write_text("{}")
            files.append(f)

        def slow(path):
            time.sleep(0.05)
            return 1, None

        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(
                max_workers=num_workers, adaptive_memory=False, sort_by_size=False
            ),
            logger=test_logger,
        )
        checks = 0

        def spike_then_recover():
            nonlocal checks
            checks += 1
            return checks <= spike

        pending_seen = []
        budget = processor._would_exceed_memory_budget

        def spy(pending=0):
            pending_seen.append(pending)
            return budget(pending=pending)

        processor.should_throttle = spike_then_recover
        processor._would_exceed_memory_budget = spy
        _, stats = processor.process_files_parallel(files, slow, disable_progress=True)

        assert stats.processed_files == 12
        # The spike left at most one file in flight, so the refill after it
        # filled three or four slots, checking each against the ones it had
        # already submitted; every round starts from zero again
        assert max(pending_seen) >= 2
        assert pending_seen.count(0) > 1


# ============================================================================
# CALLBACKS
# ============================================================================


class TestCallbacks:
    """Tests for the on_result callback."""

    def test_on_result_called_per_file(self, test_logger, tmp_path):
        files = []
        for i in range(4):
            f = tmp_path / f"test_{i}.json"
            f.write_text("{}")
            files.append(f)

        received = []

        def capture(result):
            received.append(result)

        config = ParallelConfig(max_workers=2, sort_by_size=False)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        processor.process_files_parallel(
            files,
            lambda f: (10, {"name": f.name}),
            disable_progress=True,
            on_result=capture,
        )

        assert len(received) == 4
        names = {r["name"] for r in received}
        for f in files:
            assert f.name in names

    def test_on_result_not_called_for_none(self, test_logger, tmp_path):
        f = tmp_path / "test.json"
        f.write_text("{}")

        received = []
        config = ParallelConfig(max_workers=1)
        processor = MemoryAwareParallelProcessor(config=config, logger=test_logger)

        processor.process_files_parallel(
            [f],
            lambda x: (5, None),
            disable_progress=True,
            on_result=lambda r: received.append(r),
        )

        assert received == []

# ============================================================================
# FILE PROCESSING
# ============================================================================


class TestMemoryAwareParallelProcessorProcessFiles:
    """Tests for file processing."""

    def test_process_files_empty_list(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        def dummy_func(f):
            return (0, None)

        results, stats = processor.process_files_parallel([], dummy_func)

        assert results == []
        assert stats.processed_files == 0

    def test_process_files_simple(self, test_logger, tmp_path):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        files = []
        for i in range(3):
            f = tmp_path / f"test_{i}.json"
            f.write_text('{"test": true}')
            files.append(f)

        def simple_process(f):
            return (1, {"file": str(f)})

        results, stats = processor.process_files_parallel(
            files,
            simple_process,
            disable_progress=True
        )

        assert stats.processed_files == 3
        assert len(results) == 3

    def test_process_files_with_failures(self, test_logger, tmp_path):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        files = []
        for i in range(3):
            f = tmp_path / f"test_{i}.json"
            f.write_text('{"test": true}')
            files.append(f)

        call_count = [0]

        def failing_process(f):
            call_count[0] += 1
            if call_count[0] == 2:
                raise Exception("Simulated failure")
            return (1, {"file": str(f)})

        results, stats = processor.process_files_parallel(
            files,
            failing_process,
            disable_progress=True
        )

        assert stats.processed_files == 2
        assert len(results) == 2

    def test_long_names_keep_both_ends(self):
        from zircolite.progress import shorten_filename

        name = "Archive-ForwardedEvents-2021-06-04-09-12-10-163.evtx"
        short = shorten_filename(name, 40)
        assert len(short) == 40
        assert short.startswith("Archive-Forwarded") and short.endswith("09-12-10-163.evtx")
        assert shorten_filename("short.evtx", 40) == "short.evtx"

    def test_board_rows_follow_the_workers(self, test_logger, tmp_path):
        """A worker's slot shows while its file runs and is free again once it returns."""
        from zircolite.progress import WorkerBoard

        board = WorkerBoard(2)
        files = [tmp_path / "one.json", tmp_path / "two.json"]
        for f in files:
            f.write_text('{"x": 1}')
        seen = []

        def work(path):
            slot = board.slot(0, files.index(path))
            try:
                slot("rules", 1, 4, events=3)
                seen.append(board.rows())
            finally:
                slot.release()
            return (3, None)

        processor = MemoryAwareParallelProcessor(ParallelConfig(max_workers=1, sort_by_size=False), logger=test_logger)
        _, stats = processor.process_files_parallel(files, work, disable_progress=True, board=board)

        assert seen == [[(0, "rules", 1, 4, 3)], [(1, "rules", 1, 4, 3)]]
        assert board.rows() == []
        assert stats.total_events == 6


# ============================================================================
# EDGE CASES
# ============================================================================


class TestMemoryAwareParallelProcessorEdgeCases:
    """Edge case tests."""

    def test_handles_psutil_error(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)

        with patch('psutil.virtual_memory', side_effect=Exception("Error")):
            available = processor.get_available_memory_mb()
            assert available == 4096

    def test_handles_process_error(self, test_logger):
        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor._process = MagicMock()
        processor._process.memory_info.side_effect = Exception("Error")

        current = processor.get_current_memory_mb()
        assert current == 0


class TestParallelRobustness:
    """Regression tests for parallel processing fixes."""

    def test_log_summary_reports_failed_files(self, test_logger):
        """Failed files must be named in the log summary."""
        from zircolite.parallel import MemoryAwareParallelProcessor
        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor.stats.processed_files = 1
        processor.stats.total_events = 10
        processor.stats.processing_time_seconds = 0.5
        with patch.object(processor.logger, "warning") as mock_warn:
            processor._log_summary([(Path("/logs/bad.evtx"), "boom")])
        assert mock_warn.called
        messages = " ".join(str(c.args[0]) for c in mock_warn.call_args_list)
        assert "bad.evtx" in messages
        assert "boom" in messages

    def test_calibration_state_reset_between_runs(self, test_logger, tmp_path):
        """A reused processor instance must not inherit calibration."""
        from zircolite.parallel import MemoryAwareParallelProcessor, ParallelConfig
        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(adaptive_memory=False), logger=test_logger
        )
        processor._calibrated_memory_per_file_mb = 999.0
        files = [tmp_path / f"f{i}.txt" for i in range(2)]
        for f in files:
            f.write_text("x")

        def process_func(p):
            return 1, None

        processor.process_files_parallel(files, process_func, disable_progress=True)
        assert processor._calibrated_memory_per_file_mb is None


class TestCalibrationDoesNotSerialiseTheRun:
    """The memory snapshot precedes every submission, so the first delta
    covers all workers in flight. Dividing it by one file's size scaled the
    estimate by roughly the worker count, which pinned the predictive
    throttle on and reduced parallel processing to one file at a time."""

    def test_ratio_is_taken_against_all_resident_input(self, test_logger, tmp_path):
        from zircolite.parallel import MemoryAwareParallelProcessor

        f = tmp_path / "one.evtx"
        f.write_bytes(b"x" * (1024 * 1024))  # 1 MB

        # 4 workers, each holding a 1 MB file, 20 MB total delta -> 5x, not 20x
        processor = MemoryAwareParallelProcessor(logger=test_logger)
        processor._first_file_memory_before = 100.0
        processor.calibrate_memory(f, 120.0, resident_bytes=4 * 1024 * 1024)
        with_context = processor._calibrated_memory_per_file_mb

        naive = MemoryAwareParallelProcessor(logger=test_logger)
        naive._first_file_memory_before = 100.0
        naive.calibrate_memory(f, 120.0)
        without_context = naive._calibrated_memory_per_file_mb

        assert with_context < without_context
        # 0.7 * 5 + 0.3 * 5 (heuristic for a 1 MB file) == 5 MB
        assert with_context == pytest.approx(5.0, rel=0.01)

    def test_budget_projection_uses_system_wide_percent(self, test_logger):
        """should_throttle compares a system-wide percentage, so the
        predictive check has to compare the same quantity."""
        from zircolite.parallel import MemoryAwareParallelProcessor, ParallelConfig

        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(memory_limit_percent=85.0), logger=test_logger
        )
        processor._calibrated_memory_per_file_mb = 100.0

        with patch("psutil.virtual_memory") as mock_vm:
            total = 16 * 1024 * 1024 * 1024
            mock_vm.return_value.total = total
            mock_vm.return_value.available = int(total * 0.50)  # 50% used
            assert processor._would_exceed_memory_budget() is False

            mock_vm.return_value.available = int(total * 0.10)  # 90% used
            assert processor._would_exceed_memory_budget() is True

    def test_all_workers_stay_busy_when_memory_is_fine(self, test_logger, tmp_path):
        """With headroom, every file must still be submitted concurrently."""
        import threading

        from zircolite.parallel import MemoryAwareParallelProcessor, ParallelConfig

        files = []
        for i in range(6):
            f = tmp_path / f"f{i}.json"
            f.write_bytes(b"x" * 4096)
            files.append(f)

        peak = 0
        active = 0
        lock = threading.Lock()
        gate = threading.Barrier(3, timeout=5)

        def slow(path):
            nonlocal peak, active
            with lock:
                active += 1
                peak = max(peak, active)
            with contextlib.suppress(threading.BrokenBarrierError):
                gate.wait()
            with lock:
                active -= 1
            return 1, {"file": str(path)}

        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(max_workers=3, sort_by_size=False),
            logger=test_logger,
        )
        _, stats = processor.process_files_parallel(
            files, slow, disable_progress=True
        )

        assert stats.processed_files == 6
        assert peak >= 2


class TestParallelMemoryInsideACgroup:
    """The worker pool and its throttle read the container limit, not the host's memory."""

    @staticmethod
    def _limit(cgroup_tree, limit, current):
        child = cgroup_tree / "parent" / "child"
        (child / "memory.max").write_text(str(limit))
        (child / "memory.current").write_text(str(current))

    def test_available_memory_is_bounded_by_the_cgroup(self, cgroup_tree, test_logger):
        self._limit(cgroup_tree, 1 << 30, 256 << 20)
        processor = MemoryAwareParallelProcessor(logger=test_logger)
        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 32 << 30
            mock_vm.return_value.available = 8 << 30
            assert processor.get_available_memory_mb() == 768

    def test_memory_percent_is_relative_to_the_cgroup_limit(self, cgroup_tree, test_logger):
        self._limit(cgroup_tree, 1000 << 20, 900 << 20)
        processor = MemoryAwareParallelProcessor(logger=test_logger)
        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 32 << 30
            mock_vm.return_value.available = 28 << 30
            mock_vm.return_value.percent = 12.5
            assert processor.get_memory_percent() == pytest.approx(90.0)
            assert processor.should_throttle() is True

    def test_memory_budget_projects_against_the_cgroup_limit(self, cgroup_tree, test_logger):
        self._limit(cgroup_tree, 1000 << 20, 800 << 20)
        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(memory_limit_percent=85.0), logger=test_logger
        )
        processor._calibrated_memory_per_file_mb = 100.0
        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 32 << 30
            mock_vm.return_value.available = 28 << 30
            assert processor._would_exceed_memory_budget() is True  # 900 of 1000 MiB


class TestSiblingGroupingAndCancellation:
    def test_sort_files_by_size_groups_sibling_slices_together(self, tmp_path):
        from zircolite.evtx_slices import CHUNK_SIZE, EvtxSlice

        plain_big = tmp_path / "big.json"
        plain_big.write_bytes(b"a" * (CHUNK_SIZE * 20))
        plain_small = tmp_path / "small.json"
        plain_small.write_bytes(b"b" * (CHUNK_SIZE * 5))
        s_a0 = EvtxSlice(str(tmp_path / "a.evtx"), 0, 2, tuple(range(10)), 100, 0)
        s_a1 = EvtxSlice(str(tmp_path / "a.evtx"), 1, 2, (10,), 10, 100)
        s_b0 = EvtxSlice(str(tmp_path / "b.evtx"), 0, 2, tuple(range(8)), 80, 0)
        s_b1 = EvtxSlice(str(tmp_path / "b.evtx"), 1, 2, (8,), 8, 80)

        ordered = MemoryAwareParallelProcessor.sort_files_by_size(
            [plain_small, s_b1, s_a1, plain_big, s_b0, s_a0]
        )
        assert ordered == [plain_big, s_a0, s_a1, s_b0, s_b1, plain_small]

        plain_mid = tmp_path / "mid.json"
        plain_mid.write_bytes(b"c" * (CHUNK_SIZE * 10))
        assert MemoryAwareParallelProcessor.sort_files_by_size(
            [plain_small, plain_big, plain_mid]
        ) == [plain_big, plain_mid, plain_small]

    def test_measured_pool_sets_cancel_event_on_exception(self, test_logger, tmp_path):
        import threading

        files = [tmp_path / f"f{i}.json" for i in range(2)]
        for f in files:
            f.write_text("{}")
        cancel = threading.Event()
        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(max_workers=2, adaptive_memory=False),
            logger=test_logger,
        )

        def fail_on_result(_result):
            raise OSError("disk full")

        with pytest.raises(OSError, match="disk full"):
            processor.process_files_parallel(
                files,
                lambda p: (1, {"file": str(p)}),
                disable_progress=True,
                on_result=fail_on_result,
                cancel_event=cancel,
            )
        assert cancel.is_set() is True

    def test_calibrate_ratio_and_next_file_mb_budget(self, test_logger, tmp_path):
        f = tmp_path / "large.evtx"
        f.write_bytes(b"x" * (10 * 1024 * 1024))
        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(executor="process", memory_limit_percent=85.0),
            logger=test_logger,
        )
        processor._first_file_memory_before = 100.0
        # 2 workers baseline = 256 MB; total delta = 306 MB -> 50 MB above baseline for 10 MB resident
        processor.calibrate_memory(f, 406.0, resident_bytes=10 * 1024 * 1024, worker_count=2)
        assert processor._calibrated_ratio is not None
        assert processor._calibrated_ratio == pytest.approx(0.7 * 5.0 + 0.3 * 4.0, rel=0.01)

        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 1000 * 1024 * 1024
            mock_vm.return_value.available = 160 * 1024 * 1024  # 840 MB used (84%)
            assert processor._would_exceed_memory_budget(next_file_mb=0.1) is False
            assert processor._would_exceed_memory_budget(next_file_mb=10.0) is True

    def test_mixed_size_refill_uses_accumulated_pending_mb(self, test_logger, tmp_path):
        import threading

        big = tmp_path / "big.json"
        small = tmp_path / "small.json"
        big.write_bytes(b"a" * (50 * 1024 * 1024))
        small.write_bytes(b"b" * (1 * 1024 * 1024))

        processor = MemoryAwareParallelProcessor(
            config=ParallelConfig(
                max_workers=2,
                memory_limit_percent=85.0,
                adaptive_memory=False,
                sort_by_size=False,
            ),
            logger=test_logger,
        )
        processor._calibrated_memory_per_file_mb = 100.0
        processor._calibrated_ratio = 2.0

        # Direct projection checks: 700 MB used of 1000 MB (limit 850 MB -> 150 MB headroom).
        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 1000 * 1024 * 1024
            mock_vm.return_value.available = 300 * 1024 * 1024
            # After 60 MB slice (120 MB est), a 1 MB remainder (2 MB est) still fits (822 <= 850).
            assert processor._would_exceed_memory_budget(pending=1, next_file_mb=1.0, pending_mb=120.0) is False
            # After 60 MB slice (120 MB est), a 20 MB slice (40 MB est) exceeds budget (860 > 850).
            assert processor._would_exceed_memory_budget(pending=1, next_file_mb=20.0, pending_mb=120.0) is True
            # After 1 MB remainder (2 MB est), a 60 MB slice (120 MB est) still fits (822 <= 850).
            assert processor._would_exceed_memory_budget(pending=1, next_file_mb=60.0, pending_mb=2.0) is False

        # Integration check through _refill: first completion is throttled so one slot
        # empties; next completion sees 2 open slots and checks [small (2 MB est), big (100 MB est)]
        # in a single refill batch (105 MB headroom -> pending_mb advances from 0.0 to 2.0).
        seed = tmp_path / "seed.json"
        seed.write_bytes(b"s" * (1 * 1024 * 1024))
        blocker = tmp_path / "blocker.json"
        blocker.write_bytes(b"k" * (1 * 1024 * 1024))
        gate = threading.Event()
        seen_pending: list[float | None] = []
        throttle_calls = 0

        def throttle_once():
            nonlocal throttle_calls
            throttle_calls += 1
            return throttle_calls == 1

        orig_budget = processor._would_exceed_memory_budget

        def spy(pending=0):
            seen_pending.append(processor._cached_pending_mb)
            return orig_budget(pending=pending)

        processor.config.max_workers = 3
        processor.should_throttle = throttle_once
        processor._would_exceed_memory_budget = spy

        def run_with_refill(path):
            if path == seed:
                return 1, None
            if path == blocker:
                gate.wait(timeout=2)
                return 1, None
            return 1, None

        # Use 5 files so 3 start initially ([seed, blocker, small_seed]); wait — we need
        # [small, big] in file_queue! Put [blocker, seed, small_seed] initially and [small, big] queued.
        small_seed = tmp_path / "small_seed.json"
        small_seed.write_bytes(b"t" * (1 * 1024 * 1024))
        with patch("psutil.virtual_memory") as mock_vm:
            mock_vm.return_value.total = 1000 * 1024 * 1024
            mock_vm.return_value.available = 255 * 1024 * 1024  # 745 MB used -> 105 MB headroom
            mock_vm.return_value.percent = 74.5

            def worker(path):
                if path == small_seed:
                    gate.wait(timeout=2)
                if path == seed:
                    processor._calibrated_memory_per_file_mb = 100.0
                    processor._calibrated_ratio = 2.0
                    threading.Timer(0.05, gate.set).start()
                return run_with_refill(path)

            processor.process_files_parallel(
                [seed, blocker, small_seed, small, big], worker, disable_progress=True
            )

        assert 0.0 in seen_pending
        assert 2.0 in seen_pending
