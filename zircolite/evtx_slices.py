"""Large EVTX files read as several working databases.

EVTX chunks are self-contained: each carries its own string and template
tables. A run of chunks behind a copy of the file header, rewritten to count
only those chunks, is therefore an EVTX file of its own, and the parser reads
it record for record as it reads that part of the whole file. A file big
enough to keep one worker busy long after the others finish is split this way,
so its slices run in parallel and each working database holds a fraction of it.

Slices are sized by records and by chunks, both read from the chunk headers,
so two bounds cut a file the same way on every machine. A column takes its
type from the first value it receives, which makes the cut part of the result:
a run that picks its own chunk bound (``parallel.slice_chunks_for``) says
which, and passing that bound again gives the same slices anywhere.
"""

import io
import os
import struct
import time
import zlib
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import Any

from .shutdown import is_shutdown_requested

EVTX_MAGIC = b"ElfFile\x00"
HEADER_SIZE = 4096
CHUNK_SIZE = 65536
CHUNK_MAGIC = b"ElfChnk\x00"
# A record takes 24 bytes at the very least, so a chunk header claiming more
# than this describes no records: unused chunks carry such numbers.
MAX_CHUNK_RECORDS = CHUNK_SIZE // 24

# Records per slice. A file holding fewer than two slices' worth is read whole.
SLICE_RECORDS = 65536
# Chunks per slice, 128 MiB of file. Forwarded events with their rendered text
# run to eleven a chunk, and 65,536 of them make a database of 330 MiB, so a
# slice of bulky records closes on its size first. Dense logs, some 50 records
# a chunk, reach the record count long before.
SLICE_CHUNKS = 2048
CHUNKS_PER_MIB = 1024 * 1024 // CHUNK_SIZE
# The smallest slice a run picks for itself, 16 MiB of file.
AUTO_MIN_CHUNKS = 256

# Chunk headers one scan task reads: 64 MiB of file.
SCAN_SEGMENT = 1024
# A chunk header costs one read: about 1 us when the page cache holds it, about
# 60 us when it waits on an SSD. Threads overlap those waits, but each read
# also passes through the GIL, so on cached files threads only slow the scan
# down. The scan therefore stays on the calling thread until a segment reads
# slower than this per chunk, then hands the rest to the threads. Opening the
# file is not counted: it costs the same whether the reads wait or not, and
# would make every short segment look slow. Past these
# thread counts the GIL costs more than the overlap saves. os.pread reads in
# one system call where seek() then read() take two.
SLOW_READ_SECONDS = 10e-6
_pread = getattr(os, "pread", None)
SCAN_THREADS = 16 if _pread is not None else 8


@dataclass(frozen=True)
class EvtxSlice:
    """Chunks ``chunks`` of ``path``, in the order the parser reads them.

    ``records`` bounds the row IDs the slice can take and ``row_id_base`` is
    the sum of those bounds over the slices before it, so a slice's events
    are numbered after the previous slices' and row IDs stay unique per file.
    ``os.fspath`` gives the file; ``str`` names the slice, which is how runs
    key their work.
    """

    path: str
    index: int
    count: int
    chunks: tuple[int, ...]
    records: int
    row_id_base: int

    def __fspath__(self) -> str:
        return self.path

    def __str__(self) -> str:
        return f"{self.path} [{self.index + 1}/{self.count}]"

    @property
    def name(self) -> str:
        return f"{Path(self.path).name} [{self.index + 1}/{self.count}]"

    @property
    def input_size(self) -> int:
        return HEADER_SIZE + CHUNK_SIZE * len(self.chunks)


def _slot_count(path: str | PathLike[str]) -> int | None:
    """Chunk slots of an EVTX file, or None for anything else.

    A chunk cut short by the end of the file is never read, here or by the
    parser on the whole file.
    """
    try:
        with open(path, "rb", buffering=0) as source:
            header = source.read(HEADER_SIZE)
            if len(header) < HEADER_SIZE or not header.startswith(EVTX_MAGIC):
                return None
            return (os.fstat(source.fileno()).st_size - HEADER_SIZE) // CHUNK_SIZE
    except OSError:
        return None


def auto_chunks(total: int, cpus: int) -> int:
    """Chunks per slice for ``total`` bytes of EVTX on a machine of ``cpus`` cores.

    ``SLICE_CHUNKS``, halved while a slice is more than one core's share of
    the input: a few hundred MiB would otherwise make fewer slices than there
    are cores to read them.
    """
    share = total / max(1, cpus)
    chunks = SLICE_CHUNKS
    while chunks > AUTO_MIN_CHUNKS and chunks * CHUNK_SIZE > share:
        chunks //= 2
    return chunks


def slot_counts(paths: Sequence[str | PathLike[str]], records: int = SLICE_RECORDS,
                chunks: int = SLICE_CHUNKS) -> list[int]:
    """The chunk slots of each of ``paths`` worth scanning for slices of ``records`` or ``chunks``.

    0 for anything but an EVTX file, and for a file whose slots could not
    hold two slices even if every chunk were full: the plan would read it
    whole, so its chunk headers are not worth reading.
    """
    counts = []
    for path in paths:
        count = _slot_count(path) or 0
        counts.append(count if count * MAX_CHUNK_RECORDS >= 2 * records or count >= 2 * chunks else 0)
    return counts


_Heads = list[tuple[int, int] | None]
_UNPACK_RANGE = struct.Struct("<QQ").unpack_from
_MAX_OPEN_SCAN_FILES = 64


def _read_heads(
    path: str | PathLike[str],
    first: int,
    stop: int,
    fd: int | None = None,
) -> tuple[_Heads, float] | None:
    """``(first, last)`` record numbers per slot from ``first`` to ``stop``, and the seconds the reads took.

    A slot without a chunk gives None. None for the whole range when a stop
    was requested before the read.
    """
    if is_shutdown_requested():
        return None
    heads: _Heads = []
    if fd is not None and _pread is not None:
        started = time.perf_counter()
        for position in range(first, stop):
            head = _pread(fd, 24, HEADER_SIZE + position * CHUNK_SIZE)
            if len(head) < 24 or not head.startswith(CHUNK_MAGIC):
                heads.append(None)
            else:
                heads.append(_UNPACK_RANGE(head, 8))
        return heads, time.perf_counter() - started
    with open(path, "rb", buffering=0) as source:
        source_fd = source.fileno()
        started = time.perf_counter()
        for position in range(first, stop):
            offset = HEADER_SIZE + position * CHUNK_SIZE
            if _pread is not None:
                head = _pread(source_fd, 24, offset)
            else:
                source.seek(offset)
                head = source.read(24)
            if len(head) < 24 or not head.startswith(CHUNK_MAGIC):
                heads.append(None)
            else:
                heads.append(_UNPACK_RANGE(head, 8))
        seconds = time.perf_counter() - started
    return heads, seconds


_ORIGINAL_READ_HEADS = _read_heads


def _chunk_list(heads: _Heads) -> list[tuple[int, int, int, bool]] | None:
    """``(position, first, last, sane)`` per chunk, or None to read the file whole.

    None stands for a slot without a chunk before the last chunk of the file.
    The parser skips an empty slot and stops at a garbled one, flagging the
    file; a plan would have to copy both behaviours exactly, so it does not
    try. Empty slots after the last chunk are preallocated space.
    """
    chunks = []
    gap = False
    for position, head in enumerate(heads):
        if head is None:
            gap = True
            continue
        if gap:
            return None
        first, last = head
        chunks.append((position, first, last, first <= last < first + MAX_CHUNK_RECORDS))
    return chunks


def _plan(path: str | PathLike[str], chunks: list[tuple[int, int, int, bool]], records: int,
          size: int = SLICE_CHUNKS) -> list[EvtxSlice]:
    """The slices of a file from its chunks, or ``[]`` when it should be read whole.

    A slice closes at ``records`` records or ``size`` chunks, whichever comes
    first. The parser starts at the chunk holding the lowest record number and
    wraps around the end of the file, which is where a circular log keeps its
    oldest events, so the slices follow that order.
    """
    sane = [chunk for chunk in chunks if chunk[3]]
    if not sane:
        # No header says which chunk the parser starts at.
        return []
    if sum(last - first + 1 for _, first, last, _ in sane) < 2 * records and len(chunks) < 2 * size:
        return []
    start = min(sane, key=lambda chunk: chunk[1])[0]
    ordered = chunks[start:] + chunks[:start]
    groups: list[list[tuple[int, int, int, bool]]] = []
    current: list[tuple[int, int, int, bool]] = []
    held = 0
    for chunk in ordered:
        current.append(chunk)
        if chunk[3]:
            held += chunk[2] - chunk[1] + 1
        if held >= records or len(current) >= size:
            groups.append(current)
            current, held = [], 0
    if current:
        groups.append(current)
    if len(groups) < 2:
        return []
    slices = []
    base = 0
    for index, group in enumerate(groups):
        # A chunk whose header cannot be trusted may still hold records: it is
        # given room for as many as a chunk can carry.
        bound = sum(last - first + 1 if ok else MAX_CHUNK_RECORDS for _, first, last, ok in group)
        slices.append(EvtxSlice(str(path), index, len(groups), tuple(chunk[0] for chunk in group), bound, base))
        base += bound
    return slices


def _scan_segment(
    path: str | PathLike[str],
    first: int,
    stop: int,
    fd: int | None = None,
) -> tuple[_Heads, float] | None:
    """``_read_heads``, with a file that cannot be read as a stop for that file."""
    try:
        if fd is not None:
            return _read_heads(path, first, stop, fd=fd)
        return _read_heads(path, first, stop)
    except OSError:
        return None


def plan_files(paths: Sequence[str | PathLike[str]], records: int = SLICE_RECORDS,
               progress: Callable[[int, int, int], None] | None = None,
               slots: Sequence[int] | None = None, chunks: int = SLICE_CHUNKS) -> list[list[EvtxSlice]]:
    """The slices of each of ``paths`` (see ``plan_slices``), reading chunk headers on threads once reads are slow.

    ``progress`` receives ``(bytes scanned, bytes to scan, files done)`` on
    the calling thread as reads finish. A file that cannot be read, or whose
    scan a stop interrupts, is read whole. ``slots`` is what ``slot_counts``
    returns for the same paths, records and chunks, when the caller already has it.
    """
    plans: list[list[EvtxSlice]] = [[] for _ in paths]
    if slots is None:
        slots = slot_counts(paths, records, chunks)
    total = sum(slots) * CHUNK_SIZE
    segments = [(index, first, min(first + SCAN_SEGMENT, count))
                for index, count in enumerate(slots) if count for first in range(0, count, SCAN_SEGMENT)]
    pending = {index: -(-count // SCAN_SEGMENT) for index, count in enumerate(slots) if count}
    parts: dict[int, dict[int, _Heads]] = {index: {} for index in pending}
    failed: set[int] = set()
    scanned = 0
    files = len(paths) - len(pending)
    use_shared_fd = _pread is not None and _read_heads is _ORIGINAL_READ_HEADS
    open_sources: dict[int, Any] = {}

    def _get_fd(index: int) -> int | None:
        if not use_shared_fd or is_shutdown_requested():
            return None
        source = open_sources.get(index)
        if source is None:
            if len(open_sources) >= _MAX_OPEN_SCAN_FILES:
                return None
            try:
                source = open(paths[index], "rb", buffering=0)  # noqa: SIM115 -- closed on completion/finally
            except OSError:
                return None
            open_sources[index] = source
        return source.fileno()

    def _close_source(index: int) -> None:
        source = open_sources.pop(index, None)
        if source is not None:
            source.close()

    def finish(index: int, first: int, read: tuple[_Heads, float] | None) -> None:
        nonlocal scanned, files
        if read is None:
            failed.add(index)
        else:
            heads = parts[index][first] = read[0]
            scanned += len(heads) * CHUNK_SIZE
        pending[index] -= 1
        if not pending[index]:
            _close_source(index)
            files += 1
            if index not in failed:
                ordered = [head for _, piece in sorted(parts[index].items()) for head in piece]
                listed = _chunk_list(ordered)
                plans[index] = _plan(paths[index], listed, records, chunks) if listed is not None else []
            del parts[index]
        if progress is not None:
            progress(scanned, total, files)

    try:
        position = 0
        while position < len(segments):
            index, first, stop = segments[position]
            position += 1
            read = _scan_segment(paths[index], first, stop, _get_fd(index))
            finish(index, first, read)
            if read is not None and read[1] > SLOW_READ_SECONDS * (stop - first):
                break
        if position < len(segments):
            pool = ThreadPoolExecutor(SCAN_THREADS, thread_name_prefix="zircolite-plan")
            try:
                tasks = {
                    pool.submit(_scan_segment, paths[index], first, stop, _get_fd(index)): (index, first)
                    for index, first, stop in segments[position:]
                }
                for task in as_completed(tasks):
                    finish(*tasks[task], task.result())
            finally:
                pool.shutdown(wait=True, cancel_futures=True)
    finally:
        for source in open_sources.values():
            source.close()
        open_sources.clear()
    return plans


def plan_slices(path: str | PathLike[str], records: int = SLICE_RECORDS,
                chunks: int = SLICE_CHUNKS) -> list[EvtxSlice]:
    """The slices of ``path``, or ``[]`` when it should be read whole."""
    return plan_files([path], records, chunks=chunks)[0]


def slice_header(header: bytes, chunk_count: int) -> bytes:
    """``header`` rewritten for a file of ``chunk_count`` chunks."""
    patched = bytearray(header[:HEADER_SIZE])
    struct.pack_into("<QQ", patched, 8, 0, chunk_count - 1)
    struct.pack_into("<H", patched, 42, chunk_count)
    struct.pack_into("<I", patched, 124, zlib.crc32(bytes(patched[:120])))
    return bytes(patched)


class SliceReader(io.RawIOBase):
    """A slice as a file: the rewritten header, then its chunks back to back."""

    def __init__(self, evtx_slice: EvtxSlice) -> None:
        super().__init__()
        self._source = open(evtx_slice.path, "rb", buffering=0)  # noqa: SIM115 -- closed by close()
        try:
            header = self._source.read(HEADER_SIZE)
            if len(header) < HEADER_SIZE or not header.startswith(EVTX_MAGIC):
                raise ValueError(f"{evtx_slice.path} is no longer an EVTX file")
        except BaseException:
            self._source.close()
            raise
        try:
            self._fd: int | None = self._source.fileno()
        except (AttributeError, io.UnsupportedOperation, OSError):
            self._fd = None
        self._source_pos: int | None = HEADER_SIZE
        self._header = slice_header(header, len(evtx_slice.chunks))
        self._chunks = evtx_slice.chunks
        self._num_chunks = len(evtx_slice.chunks)
        self._size = HEADER_SIZE + CHUNK_SIZE * self._num_chunks
        self._position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            position = offset
        elif whence == io.SEEK_CUR:
            position = self._position + offset
        elif whence == io.SEEK_END:
            position = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if position < 0:
            raise ValueError("negative seek position")
        self._position = position
        return position

    def read(self, size: int | None = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        pos = self._position
        if pos >= self._size:
            return b""
        wanted = self._size - pos if size is None or size < 0 else min(size, self._size - pos)
        if wanted <= 0:
            return b""
        if pos >= HEADER_SIZE:
            chunk_idx, offset = divmod(pos - HEADER_SIZE, CHUNK_SIZE)
            if offset + wanted <= CHUNK_SIZE and chunk_idx < self._num_chunks:
                phys = HEADER_SIZE + self._chunks[chunk_idx] * CHUNK_SIZE + offset
                if _pread is not None and self._fd is not None:
                    data = _pread(self._fd, wanted, phys)
                else:
                    if self._source_pos != phys:
                        self._source.seek(phys)
                    self._source_pos = None
                    data = self._source.read(wanted) or b""
                    self._source_pos = phys + len(data)
                self._position = pos + len(data)
                return data
        buf = bytearray(wanted)
        got = self.readinto(buf)
        return bytes(buf[:got]) if got < wanted else bytes(buf)

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        if self.closed:
            raise ValueError("I/O operation on closed file")
        view = memoryview(buffer).cast("B")
        done = 0
        for piece in self._pieces(len(view)):
            if isinstance(piece, bytes):
                view[done:done + len(piece)] = piece
                got = len(piece)
            else:
                offset, length = piece
                if self._source_pos != offset:
                    self._source.seek(offset)
                self._source_pos = None
                got = self._source.readinto(view[done:done + length]) or 0
                self._source_pos = offset + got
                if got < length:
                    # The next piece belongs after the bytes not read.
                    done += got
                    self._position += got
                    break
            done += got
            self._position += got
        return done

    def _pieces(self, wanted: int) -> Iterator[bytes | tuple[int, int]]:
        """What to copy for the next ``wanted`` bytes: header bytes, or (file offset, length)."""
        position, end = self._position, min(self._size, self._position + wanted)
        while position < end:
            if position < HEADER_SIZE:
                piece = self._header[position:min(HEADER_SIZE, end)]
                yield piece
                position += len(piece)
                continue
            chunk, offset = divmod(position - HEADER_SIZE, CHUNK_SIZE)
            run_phys = HEADER_SIZE + self._chunks[chunk] * CHUNK_SIZE + offset
            run_len = min(CHUNK_SIZE - offset, end - position)
            position += run_len
            while (
                position < end
                and chunk + 1 < self._num_chunks
                and self._chunks[chunk + 1] == self._chunks[chunk] + 1
            ):
                chunk += 1
                step = min(CHUNK_SIZE, end - position)
                run_len += step
                position += step
            yield run_phys, run_len

    def close(self) -> None:
        if not self.closed:
            self._source.close()
        super().close()
