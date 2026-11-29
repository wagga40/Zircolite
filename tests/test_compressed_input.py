"""Tests for compressed / archived file input support (Feature 1)."""

import bz2
import gzip
import importlib.util
import json
import zipfile

import pytest

from zircolite.utils import (
    ARCHIVE_PASSWORD_ERROR_MESSAGE,
    COMPRESSED_SUFFIXES,
    open_maybe_compressed,
)

_HAS_PY7ZR = importlib.util.find_spec("py7zr") is not None


# =============================================================================
# Unit tests for open_maybe_compressed()
# =============================================================================

class TestOpenMaybeCompressed:
    """Unit tests for open_maybe_compressed()."""

    # ---- plain files ----

    def test_plain_file_binary(self, tmp_path):
        p = tmp_path / "plain.bin"
        p.write_bytes(b"hello world")
        with open_maybe_compressed(p) as f:
            assert f.read() == b"hello world"

    def test_plain_file_text(self, tmp_path):
        p = tmp_path / "plain.txt"
        p.write_text("hello\n", encoding="utf-8")
        with open_maybe_compressed(p, 'rt') as f:
            assert f.read() == "hello\n"

    # ---- gz ----

    def test_gz_binary(self, tmp_path):
        p = tmp_path / "data.json.gz"
        data = b'{"key": "value"}'
        with gzip.open(p, 'wb') as f:
            f.write(data)
        with open_maybe_compressed(p) as f:
            assert f.read() == data

    def test_gz_text(self, tmp_path):
        p = tmp_path / "data.log.gz"
        text = "line one\nline two\n"
        with gzip.open(p, 'wt', encoding="utf-8") as f:
            f.write(text)
        with open_maybe_compressed(p, 'rt') as f:
            assert f.read() == text

    # ---- bz2 ----

    def test_bz2_binary(self, tmp_path):
        p = tmp_path / "data.json.bz2"
        data = b'{"key": "value"}'
        with bz2.open(p, 'wb') as f:
            f.write(data)
        with open_maybe_compressed(p) as f:
            assert f.read() == data

    def test_bz2_text(self, tmp_path):
        p = tmp_path / "data.log.bz2"
        text = "auditd line one\n"
        with bz2.open(p, 'wt', encoding="utf-8") as f:
            f.write(text)
        with open_maybe_compressed(p, 'rt') as f:
            assert f.read() == text

    # ---- zip (no password) ----

    def test_zip_binary(self, tmp_path):
        p = tmp_path / "data.json.zip"
        data = b'{"key": "value"}'
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("data.json", data)
        with open_maybe_compressed(p) as f:
            assert f.read() == data

    def test_zip_text(self, tmp_path):
        p = tmp_path / "data.log.zip"
        text = "event line one\n"
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("data.log", text.encode("utf-8"))
        with open_maybe_compressed(p, 'rt') as f:
            assert f.read() == text

    def test_zip_with_password(self, tmp_path):
        p = tmp_path / "secure.json.zip"
        data = b'{"secret": true}'
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.setpassword(b"hunter2")
            zf.writestr(zipfile.ZipInfo("data.json"), data, zipfile.ZIP_DEFLATED)
        with open_maybe_compressed(p, password="hunter2") as f:
            assert f.read() == data

    def test_zip_with_password_bytes(self, tmp_path):
        p = tmp_path / "secure2.json.zip"
        data = b'{"secret": 42}'
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.setpassword(b"pass123")
            zf.writestr(zipfile.ZipInfo("data.json"), data, zipfile.ZIP_DEFLATED)
        with open_maybe_compressed(p, password=b"pass123") as f:
            assert f.read() == data

    def test_zip_unsupported_compression_raises_password_error(self, tmp_path):
        """zipfile raises NotImplementedError for WinZip-AES members; the friendly
        archive-password error must surface instead of a raw traceback."""
        from unittest.mock import patch
        p = tmp_path / "aes.json.zip"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("data.json", b'{"x": 1}')
        with patch(
            "zipfile.ZipFile.open",
            side_effect=NotImplementedError("That compression method is not supported"),
        ), pytest.raises(ValueError, match=ARCHIVE_PASSWORD_ERROR_MESSAGE):
            open_maybe_compressed(p)

    def test_zip_multi_file_raises(self, tmp_path):
        """Archives with more than one member are rejected."""
        p = tmp_path / "multi.zip"
        with zipfile.ZipFile(p, 'w') as zf:
            zf.writestr("a.json", b'{}')
            zf.writestr("b.json", b'{}')
        with pytest.raises(ValueError, match="2 files"):
            open_maybe_compressed(p)

    def test_zip_empty_raises(self, tmp_path):
        p = tmp_path / "empty.zip"
        with zipfile.ZipFile(p, 'w'):
            pass
        with pytest.raises(ValueError, match="no files"):
            open_maybe_compressed(p)

    # ---- 7z (no password) ----

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_binary(self, tmp_path):
        import py7zr
        p = tmp_path / "data.json.7z"
        data = b'{"key": "value"}'
        with py7zr.SevenZipFile(p, 'w') as szf:
            szf.writestr(data, "data.json")
        with open_maybe_compressed(p) as f:
            assert f.read() == data

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_text(self, tmp_path):
        import py7zr
        p = tmp_path / "data.log.7z"
        text = "event line\n"
        with py7zr.SevenZipFile(p, 'w') as szf:
            szf.writestr(text.encode("utf-8"), "data.log")
        with open_maybe_compressed(p, 'rt') as f:
            assert f.read() == text

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_member_inside_a_directory(self, tmp_path):
        import py7zr

        from zircolite import LogTypeDetector
        folder = tmp_path / "logs"
        folder.mkdir()
        data = b'{"EventID": 1}\n'
        (folder / "events.jsonl").write_bytes(data)
        p = tmp_path / "logs.7z"
        with py7zr.SevenZipFile(p, 'w') as szf:
            szf.writeall(folder, "logs")
        with open_maybe_compressed(p) as f:
            assert f.read() == data
        assert LogTypeDetector().detect(p).input_type == "json"

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_with_password(self, tmp_path):
        import py7zr
        p = tmp_path / "secure.json.7z"
        data = b'{"secret": true}'
        with py7zr.SevenZipFile(p, 'w', password="hunter2") as szf:
            szf.writestr(data, "data.json")
        with open_maybe_compressed(p, password="hunter2") as f:
            assert f.read() == data

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_wrong_password_raises_value_error(self, tmp_path):
        """Opening a password-protected .7z with wrong password raises ValueError with a clear message."""
        import py7zr
        p = tmp_path / "secure.json.7z"
        with py7zr.SevenZipFile(p, 'w', password="correct") as szf:
            szf.writestr(b'{"x": 1}', "data.json")
        with pytest.raises(ValueError, match=ARCHIVE_PASSWORD_ERROR_MESSAGE):
            open_maybe_compressed(p, password="wrong")

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_wrong_password_reported_when_py7zr_raises_eof(self, tmp_path, monkeypatch):
        """A wrong key can run the stream out instead of tripping the CRC.

        Which one happens is not stable across archives or py7zr backends, so
        the EOF case has to reach the same message as the others.
        """
        import py7zr

        p = tmp_path / "secure.json.7z"
        with py7zr.SevenZipFile(p, 'w', password="correct") as szf:
            szf.writestr(b'{"x": 1}', "data.json")

        def boom(*args, **kwargs):
            raise EOFError("Already at end of stream")

        monkeypatch.setattr(py7zr, "SevenZipFile", boom)
        with pytest.raises(ValueError, match=ARCHIVE_PASSWORD_ERROR_MESSAGE):
            open_maybe_compressed(p, password="wrong")

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_truncated_without_password_is_not_called_a_password_problem(
        self, tmp_path, monkeypatch
    ):
        """The same EOFError with no password means the archive is short."""
        import py7zr

        p = tmp_path / "plain.json.7z"
        with py7zr.SevenZipFile(p, 'w') as szf:
            szf.writestr(b'{"x": 1}', "data.json")

        def boom(*args, **kwargs):
            raise EOFError("Already at end of stream")

        monkeypatch.setattr(py7zr, "SevenZipFile", boom)
        with pytest.raises(ValueError, match="truncated or corrupt"):
            open_maybe_compressed(p)

    def test_7z_missing_package_raises_importerror(self, tmp_path, monkeypatch):
        """Opening a .7z without py7zr installed raises ImportError."""
        import sys
        # Setting the module entry to None is the only reliable way to block
        # re-import when the package is actually installed on the system.
        monkeypatch.setitem(sys.modules, "py7zr", None)
        p = tmp_path / "data.7z"
        p.write_bytes(b"\x37\x7a\xbc\xaf\x27\x1c")  # 7z magic bytes
        with pytest.raises(ImportError):
            open_maybe_compressed(p)

    def test_detection_degrades_without_py7zr_instead_of_crashing(
        self, tmp_path, monkeypatch
    ):
        """Detection runs before open_maybe_compressed, so it must not raise first.

        Both 7z branches used to name PasswordRequired in an except clause the
        import itself could reach, so a missing py7zr surfaced as an
        UnboundLocalError no later clause caught.
        """
        import sys

        from zircolite.detector import LogTypeDetector

        monkeypatch.setitem(sys.modules, "py7zr", None)
        p = tmp_path / "events.json.7z"
        p.write_bytes(b"\x37\x7a\xbc\xaf\x27\x1c")

        detector = LogTypeDetector()

        assert detector._sevenzip_inner_extension(p) == ".json"
        assert detector._sevenzip_sample(p) == b""


# =============================================================================
# Integration tests: stream JSON events from compressed/archived files
# =============================================================================

class TestStreamingWithCompressedJSON:
    """Integration tests: stream JSON events from compressed files."""

    def test_stream_jsonl_gz(self, tmp_path, field_mappings_file, test_logger):
        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [
            {"EventID": "4688", "CommandLine": "powershell.exe"},
            {"EventID": "4624", "CommandLine": "cmd.exe"},
        ]
        gz_file = tmp_path / "events.json.gz"
        with gzip.open(gz_file, 'wt', encoding='utf-8') as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

        cfg = ProcessingConfig(no_output=True)
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(gz_file)], input_type='json')
        assert total == 2
        core.close()

    def test_stream_jsonl_bz2(self, tmp_path, field_mappings_file, test_logger):
        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [{"EventID": "4688", "CommandLine": "notepad.exe"}]
        bz2_file = tmp_path / "events.json.bz2"
        with bz2.open(bz2_file, 'wt', encoding='utf-8') as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

        cfg = ProcessingConfig(no_output=True)
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(bz2_file)], input_type='json')
        assert total == 1
        core.close()

    def test_stream_jsonl_zip(self, tmp_path, field_mappings_file, test_logger):
        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [
            {"EventID": "4688", "CommandLine": "whoami.exe"},
            {"EventID": "4624", "CommandLine": "net.exe"},
        ]
        payload = "".join(json.dumps(ev) + "\n" for ev in events).encode("utf-8")
        zip_file = tmp_path / "events.json.zip"
        with zipfile.ZipFile(zip_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("events.json", payload)

        cfg = ProcessingConfig(no_output=True)
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(zip_file)], input_type='json')
        assert total == 2
        core.close()

    def test_stream_jsonl_zip_with_password(self, tmp_path, field_mappings_file, test_logger):
        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [{"EventID": "4688", "CommandLine": "mimikatz.exe"}]
        payload = "".join(json.dumps(ev) + "\n" for ev in events).encode("utf-8")
        zip_file = tmp_path / "secure.json.zip"
        with zipfile.ZipFile(zip_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.setpassword(b"secret")
            zf.writestr(zipfile.ZipInfo("events.json"), payload, zipfile.ZIP_DEFLATED)

        cfg = ProcessingConfig(no_output=True, archive_password="secret")
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(zip_file)], input_type='json')
        assert total == 1
        core.close()

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_stream_jsonl_7z(self, tmp_path, field_mappings_file, test_logger):
        import py7zr

        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [{"EventID": "4688", "CommandLine": "calc.exe"}]
        payload = "".join(json.dumps(ev) + "\n" for ev in events).encode("utf-8")
        szf_file = tmp_path / "events.json.7z"
        with py7zr.SevenZipFile(szf_file, 'w') as szf:
            szf.writestr(payload, "events.json")

        cfg = ProcessingConfig(no_output=True)
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(szf_file)], input_type='json')
        assert total == 1
        core.close()

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_stream_jsonl_7z_with_password(self, tmp_path, field_mappings_file, test_logger):
        import py7zr

        from zircolite.config import ProcessingConfig
        from zircolite.core import ZircoliteCore

        events = [{"EventID": "4688", "CommandLine": "secret.exe"}]
        payload = "".join(json.dumps(ev) + "\n" for ev in events).encode("utf-8")
        szf_file = tmp_path / "secure.json.7z"
        with py7zr.SevenZipFile(szf_file, 'w', password="pwd7z") as szf:
            szf.writestr(payload, "events.json")

        cfg = ProcessingConfig(no_output=True, archive_password="pwd7z")
        core = ZircoliteCore(field_mappings_file, cfg, logger=test_logger)
        total = core.run_streaming([str(szf_file)], input_type='json')
        assert total == 1
        core.close()


class TestLineAndXmlReadersWithArchivePassword:
    """Every reader must hand the archive password on, not only the JSON ones.

    py7zr, because the standard library cannot write an encrypted zip: setting a
    zip password there only affects reading, so the archive would open without one.
    """

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    @pytest.mark.parametrize(("fixture", "reader", "flag"), [
        ("audit_sample.log", "stream_auditd_events", "auditd_logs"),
        ("sysmon_linux_sample.log", "stream_sysmon_linux_events", "sysmon4linux"),
        ("evtxtract_sample.log", "stream_evtxtract_events", "evtxtract"),
    ])
    def test_password_protected_archive_is_read(
        self, tmp_path, field_mappings_file, test_logger, default_args_config, fixture, reader, flag
    ):
        from pathlib import Path

        import py7zr

        from zircolite.config import ExtractorConfig, ProcessingConfig
        from zircolite.extractor import EvtxExtractor
        from zircolite.streaming import StreamingEventProcessor

        source = Path(__file__).parent / "fixtures" / fixture
        archive = tmp_path / (fixture + ".7z")
        with py7zr.SevenZipFile(archive, "w", password="hunter2") as szf:
            szf.writestr(source.read_bytes(), fixture)
        extractor = EvtxExtractor(extractor_config=ExtractorConfig(**{flag: True}), logger=test_logger)
        processor = StreamingEventProcessor(
            field_mappings_file, default_args_config,
            ProcessingConfig(no_output=True, archive_password="hunter2"), logger=test_logger,
        )

        plain = list(getattr(processor, reader)(str(source), extractor))
        from_archive = list(getattr(processor, reader)(str(archive), extractor))

        assert plain, f"{fixture} yields no events; the comparison would prove nothing"
        assert len(from_archive) == len(plain)


# =============================================================================
# Constants and detection tests
# =============================================================================

class TestCompressedConstants:
    """Test compressed-handling constants."""

    def test_compressed_suffixes_defined(self):
        """COMPRESSED_SUFFIXES contains expected archive/compression extensions."""
        assert frozenset(('.gz', '.bz2', '.zip', '.7z')) == COMPRESSED_SUFFIXES


# =============================================================================
# Detection tests: LogTypeDetector identifies content inside archives
# =============================================================================

class TestDetectorWithCompressedFiles:
    """Test that LogTypeDetector correctly identifies compressed log files."""

    def test_detect_json_gz(self, tmp_path):
        from zircolite.detector import LogTypeDetector

        events = [{"EventID": "4688", "CommandLine": "powershell.exe"}]
        gz_file = tmp_path / "events.json.gz"
        with gzip.open(gz_file, 'wt', encoding='utf-8') as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

        result = LogTypeDetector().detect(gz_file)
        assert result.input_type == "json"

    def test_detect_log_bz2(self, tmp_path):
        from zircolite.detector import LogTypeDetector

        bz2_file = tmp_path / "audit.log.bz2"
        log_line = (
            "type=SYSCALL msg=audit(1705318200.123:456): arch=c000003e "
            "syscall=59 success=yes exit=0 pid=5678 uid=0 comm=\"bash\" exe=\"/bin/bash\"\n"
        )
        with bz2.open(bz2_file, 'wt', encoding='utf-8') as f:
            f.write(log_line * 5)

        result = LogTypeDetector().detect(bz2_file)
        assert result.input_type == "auditd"

    def test_detect_json_zip(self, tmp_path):
        from zircolite.detector import LogTypeDetector

        events = [{"EventID": "4688", "CommandLine": "cmd.exe"}]
        payload = "".join(json.dumps(ev) + "\n" for ev in events).encode("utf-8")
        zip_file = tmp_path / "events.json.zip"
        with zipfile.ZipFile(zip_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("events.json", payload)

        result = LogTypeDetector().detect(zip_file)
        assert result.input_type == "json"

    @staticmethod
    def _large_json_7z(path, size):
        """A .7z whose single JSON-lines member expands to ``size`` bytes."""
        import py7zr

        line = b'{"EventID": "4688", "CommandLine": "cmd.exe"}\n'
        payload = line * (size // len(line))
        # A fast preset keeps building the fixture cheap; the ratio is still
        # in the hundreds for repetitive data like this.
        filters = [{"id": py7zr.FILTER_LZMA2, "preset": 1}]
        with py7zr.SevenZipFile(path, "w", filters=filters) as szf:
            szf.writestr(payload, "events.json")
        return payload

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_sample_is_the_members_first_bytes(self, tmp_path):
        from zircolite.detector import LogTypeDetector

        archive = tmp_path / "events.json.7z"
        payload = self._large_json_7z(archive, 4 * LogTypeDetector.SAMPLE_BYTES)

        sample = LogTypeDetector()._sevenzip_sample(archive)

        assert sample == payload[: LogTypeDetector.SAMPLE_BYTES]
        assert LogTypeDetector().detect(archive).input_type == "json"

    @pytest.mark.requires_py7zr
    @pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
    def test_7z_sample_does_not_hold_the_whole_member(self, tmp_path, monkeypatch):
        """Sampling must stop at SAMPLE_BYTES, not extract the member first.

        py7zr hands the writer blocks of up to its memory limit (128 MB by
        default), so shrink the block to make the member decompress in many
        small steps. Opening the archive costs a fixed ~16 MB of LZMA
        dictionary whatever the member size, so the member is made three
        times that: holding it would push the peak well past the bound,
        stopping at the sample leaves the peak near the fixed cost.
        """
        import tracemalloc

        import py7zr.py7zr

        from zircolite.detector import LogTypeDetector

        archive = tmp_path / "events.json.7z"
        self._large_json_7z(archive, 48 * 1024 * 1024)
        monkeypatch.setattr(py7zr.py7zr, "get_memory_limit", lambda: 64 * 1024)

        tracemalloc.start()
        try:
            sample = LogTypeDetector()._sevenzip_sample(archive)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert len(sample) == LogTypeDetector.SAMPLE_BYTES
        assert peak < 32 * 1024 * 1024


class TestZipMacOSMetadata:
    """Regression tests for macOS-created ZIP archives."""

    def test_zip_with_macosx_entries_accepted(self, tmp_path):
        """A single real file plus __MACOSX metadata counts as single-file archive."""
        import zipfile
        zip_path = tmp_path / "mac.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("events.json", b'{"EventID": 1}\n')
            zf.writestr("__MACOSX/._events.json", b"\x00\x05\x16\x07")
        with open_maybe_compressed(zip_path) as f:
            data = f.read()
        assert data == b'{"EventID": 1}\n'


@pytest.mark.requires_py7zr
@pytest.mark.skipif(not _HAS_PY7ZR, reason="py7zr not installed")
class TestDetectorSevenZipPasswords:
    """A wrong 7-Zip password stops detection, as a wrong zip password does."""

    EVENTS = b'{"EventID": 1, "CommandLine": "cmd.exe"}\n' * 2000

    def _encrypted(self, path, *, header):
        import py7zr

        with py7zr.SevenZipFile(path, "w", password="correct", header_encryption=header) as szf:
            szf.writestr(self.EVENTS, "data.json")

    @pytest.mark.parametrize("header", [False, True], ids=["data", "header"])
    def test_wrong_password_is_a_password_error(self, tmp_path, header):
        from zircolite.detector import LogTypeDetector

        archive = tmp_path / "secure.json.7z"
        self._encrypted(archive, header=header)

        with pytest.raises(ValueError, match=ARCHIVE_PASSWORD_ERROR_MESSAGE):
            LogTypeDetector(archive_password="wrong").detect(archive)

    @pytest.mark.parametrize("header", [False, True], ids=["data", "header"])
    def test_right_password_reads_the_member(self, tmp_path, header):
        from zircolite.detector import LogTypeDetector

        archive = tmp_path / "secure.json.7z"
        self._encrypted(archive, header=header)

        assert LogTypeDetector(archive_password="correct").detect(archive).input_type == "json"

    @pytest.mark.parametrize("password", [None, "anything"])
    def test_a_damaged_plain_7z_still_falls_back_to_its_name(self, tmp_path, password):
        import py7zr

        from zircolite.detector import LogTypeDetector

        archive = tmp_path / "events.json.7z"
        with py7zr.SevenZipFile(archive, "w") as szf:
            szf.writestr(self.EVENTS, "data.json")
        damaged = bytearray(archive.read_bytes())
        # Past the 32-byte signature header, inside the compressed stream.
        for offset in range(40, 72):
            damaged[offset] ^= 0xFF
        archive.write_bytes(bytes(damaged))

        assert LogTypeDetector(archive_password=password).detect(archive).input_type == "json"

    def test_wrong_password_stops_the_run(self, tmp_path):
        import subprocess
        import sys
        from pathlib import Path

        archive = tmp_path / "secure.json.7z"
        self._encrypted(archive, header=False)
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps([{"title": "all", "rule": ["SELECT * FROM logs"]}]))
        root = Path(__file__).resolve().parent.parent

        completed = subprocess.run(
            [sys.executable, str(root / "zircolite.py"), "-e", str(archive), "-r", str(rules),
             "-o", str(tmp_path / "results.json"), "-l", str(tmp_path / "run.log"),
             "--archive-password", "wrong"],
            cwd=tmp_path, capture_output=True, text=True, timeout=120,
        )

        output = completed.stdout + completed.stderr
        assert completed.returncode == 1, output
        assert "Wrong or missing archive password" in output
        assert "Error streaming" not in output
