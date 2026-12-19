import hashlib
import io
import json
import multiprocessing
import os
import signal
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

import backend.app.storage as storage_module
from backend.app.config import Settings
from backend.app.models import EvidenceScanStatus
from backend.app.storage import (
    DevelopmentUnscannedScanner,
    EvidenceStorageError,
    EvidenceTooLarge,
    EvidenceUnsupportedType,
    EvidenceValidationError,
    PrivateEvidenceStorage,
    ScannerUnavailable,
    scan_with_deadline,
    scanner_for_environment,
)


class SlowScanner:
    def __init__(self, started=None, diagnostics_path=None):
        self.started = started
        self.diagnostics_path = diagnostics_path

    def scan(self, path):
        del path
        _record_process_milestone(self.diagnostics_path, "slow_scanner_execution_entered")
        if self.started is not None:
            self.started.set()
        time.sleep(30)
        return EvidenceScanStatus.CLEAN


class CleanScanner:
    def __init__(self, started=None, diagnostics_path=None):
        self.started = started
        self.diagnostics_path = diagnostics_path

    def scan(self, path):
        del path
        _record_process_milestone(self.diagnostics_path, "clean_scanner_execution_entered")
        if self.started is not None:
            self.started.set()
        return EvidenceScanStatus.CLEAN


class InvalidResultScanner:
    def scan(self, path):
        del path
        return "clean"


class IgnoreTerminationScanner:
    def __init__(self, started):
        self.started = started

    def scan(self, path):
        del path
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        self.started.set()
        while True:
            time.sleep(0.05)


class SignalingSlowScanner:
    def __init__(self, started, release):
        self.started = started
        self.release = release

    def scan(self, path):
        del path
        self.started.set()
        self.release.wait()
        return EvidenceScanStatus.CLEAN


class ParentCrashScanner:
    def __init__(self, ready, pid_file):
        self.ready = ready
        self.pid_file = pid_file

    def scan(self, path):
        del path
        Path(self.pid_file).write_text(str(os.getpid()), encoding="ascii")
        self.ready.set()
        # Keep the scanner alive with no shared synchronization primitive.
        # The parent deliberately terminates this process after recovery checks.
        while True:
            signal.pause()


def _scan_from_worker(path, lease_path, ready, pid_file, process_group_file):
    del lease_path
    # Isolate all descendants so exceptional cleanup can terminate and reap
    # scanner processes even if the scanner PID file was not written.
    os.setpgid(0, 0)
    Path(process_group_file).write_text(str(os.getpgrp()), encoding="ascii")
    scan_with_deadline(
        ParentCrashScanner(ready, pid_file), Path(path), timeout_seconds=60
    )


def _record_process_milestone(path, milestone):
    if path is None:
        return
    with Path(path).open("a", encoding="ascii") as stream:
        stream.write(
            json.dumps(
                {
                    "milestone": milestone,
                    "pid": os.getpid(),
                    "parent_pid": os.getppid(),
                    "monotonic_ns": time.monotonic_ns(),
                }
            )
            + "\n"
        )


def _read_process_milestones(path):
    return path.read_text(encoding="ascii") if path.exists() else "none"


def _exit_scanner_child(_scanner, _path, _result_pipe):
    os._exit(7)


class _ObservedScannerProcess:
    """Parent-side, test-only timing wrapper around the real spawned process."""

    def __init__(self, process, events):
        self._process = process
        self._events = events

    def __getattr__(self, name):
        return getattr(self._process, name)

    def start(self):
        began = time.monotonic_ns()
        self._events.append({"event": "process_start_begin", "monotonic_ns": began})
        try:
            return self._process.start()
        finally:
            self._events.append(
                {
                    "event": "process_start_return",
                    "pid": self._process.pid,
                    "duration_ns": time.monotonic_ns() - began,
                    "monotonic_ns": time.monotonic_ns(),
                }
            )

    def join(self, timeout=None):
        began = time.monotonic_ns()
        try:
            result = self._process.join(timeout)
        except BaseException:
            returned = time.monotonic_ns()
            self._events.append(
                {
                    "event": "process_join_raised",
                    "timeout": timeout,
                    "duration_ns": returned - began,
                    "monotonic_ns": returned,
                }
            )
            raise
        returned = time.monotonic_ns()
        alive = self._process.is_alive()
        exitcode = self._process.exitcode
        self._events.append(
            {
                "event": "process_join_return",
                "timeout": timeout,
                "alive": alive,
                "exitcode": exitcode,
                "duration_ns": returned - began,
                "monotonic_ns": returned,
                "observation_monotonic_ns": time.monotonic_ns(),
            }
        )
        return result

    def terminate(self):
        self._events.append({"event": "process_terminate", "monotonic_ns": time.monotonic_ns()})
        return self._process.terminate()

    def kill(self):
        self._events.append({"event": "process_kill", "monotonic_ns": time.monotonic_ns()})
        return self._process.kill()


def _diagnostic_scanner_child(scanner, path, result_pipe, diagnostics_path):
    _record_process_milestone(diagnostics_path, "scanner_child_worker_entered")
    storage_module._scanner_child(scanner, path, result_pipe)


def _windows_scanner_lease_holder(path, ready, release, pid_file, diagnostics_path=None):
    staged_path = Path(path)
    lease_fd = storage_module._open_scanner_lease(
        staged_path.with_suffix(".scan.lease")
    )
    stage_fd = -1
    try:
        _record_process_milestone(diagnostics_path, "scanner_child_entered")
        storage_module._lock_os_lease(lease_fd, blocking=True)
        stage_fd = storage_module._open_windows_stage_guard(staged_path)
        Path(pid_file).write_text(str(os.getpid()), encoding="ascii")
        _record_process_milestone(diagnostics_path, "scanner_lease_and_stage_guard_acquired")
        ready.set()
        release.wait()
    finally:
        if stage_fd >= 0:
            os.close(stage_fd)
        storage_module._unlock_os_lease(lease_fd)
        _record_process_milestone(diagnostics_path, "scanner_lease_released")


def _windows_api_worker(path, ready, release, pid_file, diagnostics_path=None):
    _record_process_milestone(diagnostics_path, "api_worker_entered")
    scanner = multiprocessing.get_context("spawn").Process(
        target=_windows_scanner_lease_holder,
        args=(path, ready, release, pid_file, diagnostics_path),
    )
    start_began = time.monotonic_ns()
    scanner.start()
    _record_process_milestone(
        diagnostics_path,
        f"scanner_child_started_pid_{scanner.pid}_start_ns_{time.monotonic_ns() - start_began}",
    )
    join_began = time.monotonic_ns()
    scanner.join()
    _record_process_milestone(
        diagnostics_path,
        "scanner_child_joined_"
        f"pid_{scanner.pid}_exit_{scanner.exitcode}_join_ns_"
        f"{time.monotonic_ns() - join_began}",
    )


def _recover_storage_to_file(root, identity, result_path, diagnostics_path=None):
    _record_process_milestone(diagnostics_path, "recovery_child_entered")
    if diagnostics_path is not None and os.name == "nt":
        for method_name, milestone_prefix in (
            ("_verify_directory_owner", "recovery_owner_check"),
            ("_secure_windows_path", "recovery_acl_check"),
        ):
            original = getattr(PrivateEvidenceStorage, method_name)
            counter = [0]

            def timed_check(
                path,
                *,
                _original=original,
                _counter=counter,
                _prefix=milestone_prefix,
            ):
                _counter[0] += 1
                index = _counter[0]
                began = time.monotonic_ns()
                try:
                    return _original(path)
                finally:
                    _record_process_milestone(
                        diagnostics_path,
                        f"{_prefix}_{index}_{time.monotonic_ns() - began}ns",
                    )

            setattr(PrivateEvidenceStorage, method_name, staticmethod(timed_check))
    storage = PrivateEvidenceStorage(root, UUID(identity))
    _record_process_milestone(diagnostics_path, "recovery_cleanup_started")
    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=1)
    _record_process_milestone(diagnostics_path, "recovery_cleanup_finished")
    Path(result_path).write_text(json.dumps(result), encoding="utf-8")
    _record_process_milestone(diagnostics_path, "recovery_result_written")


def _recover_storage_process(root, identity, result_queue):
    storage = PrivateEvidenceStorage(root, UUID(identity))
    result_queue.put(storage.cleanup_orphans(lambda _key: False, grace_seconds=1))


def _validated_process_group_id(marker_path, owner_pid):
    if owner_pid is None or owner_pid <= 1:
        raise ValueError("API worker PID is unavailable")
    marker = Path(marker_path).read_text(encoding="ascii")
    if not marker.isascii() or not marker.isdecimal():
        raise ValueError("Scanner process-group marker is malformed")
    process_group_id = int(marker)
    if marker != str(process_group_id) or process_group_id != owner_pid:
        raise ValueError("Scanner process-group marker does not match its API worker")
    return process_group_id


def _terminate_owned_linux_process_group(
    marker_path,
    owner_pid,
    owner_pidfd,
    *,
    descendants_reaped,
    signal_group,
):
    if descendants_reaped:
        return None
    if owner_pidfd is None:
        raise RuntimeError("API worker identity is not pinned")
    # The open pidfd pins the leader's kernel PID identity, preventing a
    # recycled numeric PGID from making killpg target an unrelated group.
    os.fstat(owner_pidfd)
    process_group_id = _validated_process_group_id(marker_path, owner_pid)
    signal_group(process_group_id, signal.SIGKILL)
    return process_group_id


def _report_cleanup_errors(cleanup_errors, primary_error):
    if not cleanup_errors:
        return
    details = "; ".join(f"{label}: {error!r}" for label, error in cleanup_errors)
    if primary_error is not None:
        primary_error.add_note(f"Crash-handoff cleanup issue(s): {details}")
    else:
        raise RuntimeError(f"Crash-handoff cleanup failed: {details}") from cleanup_errors[0][1]


@pytest.mark.parametrize(
    "marker_contents",
    [None, "", "not-a-pid", "043210"],
    ids=["missing", "empty", "malformed", "noncanonical"],
)
def test_invalid_process_group_markers_never_signal_a_group(
    tmp_path, marker_contents
):
    marker = tmp_path / "scanner.pgid"
    if marker_contents is not None:
        marker.write_text(marker_contents, encoding="ascii")
    identity_file = tmp_path / "pinned-worker"
    identity_file.touch()
    identity_fd = os.open(identity_file, os.O_RDONLY)
    signaled = []
    try:
        with pytest.raises((OSError, ValueError)):
            _terminate_owned_linux_process_group(
                marker,
                43210,
                identity_fd,
                descendants_reaped=False,
                signal_group=lambda *args: signaled.append(args),
            )
    finally:
        os.close(identity_fd)
    assert signaled == []


def test_mismatched_process_group_marker_never_signals_a_group(tmp_path):
    marker = tmp_path / "scanner.pgid"
    marker.write_text("43211", encoding="ascii")
    identity_file = tmp_path / "pinned-worker"
    identity_file.touch()
    identity_fd = os.open(identity_file, os.O_RDONLY)
    signaled = []
    try:
        with pytest.raises(ValueError, match="does not match"):
            _terminate_owned_linux_process_group(
                marker,
                43210,
                identity_fd,
                descendants_reaped=False,
                signal_group=lambda *args: signaled.append(args),
            )
    finally:
        os.close(identity_fd)
    assert signaled == []


def test_group_signal_requires_a_pinned_worker_identity(tmp_path):
    marker = tmp_path / "scanner.pgid"
    marker.write_text("43210", encoding="ascii")
    signaled = []
    with pytest.raises(RuntimeError, match="identity is not pinned"):
        _terminate_owned_linux_process_group(
            marker,
            43210,
            None,
            descendants_reaped=False,
            signal_group=lambda *args: signaled.append(args),
        )
    assert signaled == []


def test_reaped_scanner_does_not_signal_stale_process_group(tmp_path):
    signaled = []
    result = _terminate_owned_linux_process_group(
        tmp_path / "missing-marker-is-not-read",
        None,
        None,
        descendants_reaped=True,
        signal_group=lambda *args: signaled.append(args),
    )
    assert result is None
    assert signaled == []


def test_cleanup_error_does_not_replace_original_test_failure():
    original_error = AssertionError("original assertion failure")
    with pytest.raises(AssertionError, match="original assertion failure") as raised:
        try:
            raise original_error
        except AssertionError as caught:
            try:
                raise
            finally:
                _report_cleanup_errors(
                    [("scanner cleanup", RuntimeError("cleanup failed"))], caught
                )
    assert raised.value is original_error
    assert any("scanner cleanup" in note for note in raised.value.__notes__)


def _kill_and_reap_linux_child(pid, pidfd, timeout_seconds=10):
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass

    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            waited_pid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            # PR_SET_CHILD_SUBREAPER should make the orphan waitable here. If
            # another reaper already collected it, it is no longer running.
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return pid
            raise RuntimeError(f"Scanner process {pid} is alive but not waitable") from None
        if waited_pid == pid:
            return pid
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out reaping scanner process {pid}")
        time.sleep(0.02)


def _reap_linux_process_group(pgid, timeout_seconds=10):
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            waited_pid, _ = os.waitpid(-pgid, os.WNOHANG)
        except ChildProcessError:
            # A descendant may not have been reparented to this subreaper yet.
            # Keep checking the isolated group instead of assuming it is gone.
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            waited_pid = 0
        if waited_pid == 0 and time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out reaping test process group {pgid}")
        if waited_pid == 0:
            time.sleep(0.02)


def _stop_multiprocessing_process(process, timeout_seconds=10):
    if process is None or process.pid is None:
        return
    if process.is_alive():
        try:
            process.kill()
        except ProcessLookupError:
            # It may have exited between is_alive() and kill(). Still join it
            # below so its exit status and process handle are collected.
            pass
    process.join(timeout=timeout_seconds)
    if process.is_alive():
        raise TimeoutError(f"Timed out stopping child process {process.pid}")
    process.close()


@pytest.fixture
def storage(tmp_path):
    root = tmp_path / "private-evidence"
    identity = uuid4()
    PrivateEvidenceStorage.initialize_root(root, identity)
    return PrivateEvidenceStorage(root, identity)


def stage(storage, content, filename="proof.txt", media_type="text/plain", max_bytes=1024):
    return storage.stage_upload(io.BytesIO(content), filename, media_type, max_bytes=max_bytes)


def test_storage_stages_promotes_and_opens_only_opaque_private_object(storage):
    content = b"BuildTrace evidence\n"
    staged = stage(storage, content, filename="PROOF.TXT")
    assert staged.original_filename == "PROOF.TXT"
    assert staged.media_type == "text/plain"
    assert staged.byte_size == len(content)
    assert staged.scan_status == EvidenceScanStatus.NOT_SCANNED
    assert staged.sha256 == hashlib.sha256(content).hexdigest()
    assert (storage.staging_root / f"{staged.storage_key}.part").exists()
    assert not (storage.objects_root / f"{staged.storage_key}").exists()

    storage.promote(staged)
    final_path = storage.objects_root / str(staged.storage_key)
    assert final_path.exists()
    assert final_path.name == str(staged.storage_key)
    with storage.open_object(staged.storage_key) as file_obj:
        assert file_obj.read() == content
    storage.finalize_commit(staged)
    if os.name != "nt":
        assert oct(final_path.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize(
    ("content", "filename", "media_type", "max_bytes"),
    [
        (b"", "empty.txt", "text/plain", 50),
        (b"text", "proof.exe", "text/plain", 50),
        (b"text", "proof.txt", "application/pdf", 50),
        (b"not a pdf", "proof.PDF", "application/pdf", 50),
        (b"\xff\xfe\x00", "binary.txt", "text/plain", 50),
        (b"too large", "large.txt", "text/plain", 4),
    ],
)
def test_storage_rejects_empty_mismatched_or_invalid_attachments(
    storage, content, filename, media_type, max_bytes
):
    with pytest.raises(
        (EvidenceValidationError, EvidenceTooLarge, EvidenceUnsupportedType)
    ):
        stage(storage, content, filename, media_type, max_bytes)
    assert list(storage.staging_root.iterdir()) == []


def test_storage_requires_valid_pdf_png_jpeg_signatures(storage):
    valid_files = (
        (b"%PDF-1.7\nbody", "proof.pdf", "application/pdf"),
        (b"\x89PNG\r\n\x1a\nbody", "proof.png", "image/png"),
        (b"\xff\xd8\xffbody\xff\xd9", "proof.jpeg", "image/jpeg"),
    )
    for content, filename, media_type in valid_files:
        staged = stage(storage, content, filename, media_type)
        storage.discard(staged)


def test_storage_sanitizes_path_and_header_injection_in_display_filename(storage):
    staged = stage(
        storage,
        b"plain text",
        filename="..\\private\\report\r\nX-Injected.txt",
    )
    assert "/" not in staged.original_filename
    assert "\\" not in staged.original_filename
    assert "\r" not in staged.original_filename
    assert "\n" not in staged.original_filename
    assert Path(staged.original_filename).name == staged.original_filename
    storage.discard(staged)


def test_storage_never_overwrites_an_existing_opaque_key(storage):
    second = stage(storage, b"second")
    existing = storage.objects_root / str(second.storage_key)
    existing.write_bytes(b"preserve me")
    with pytest.raises(EvidenceStorageError):
        storage.promote(second)
    assert existing.read_bytes() == b"preserve me"
    storage.discard(second)
    existing.unlink()


def test_storage_rejects_a_symlinked_storage_directory(tmp_path):
    root = tmp_path / "private"
    identity = uuid4()
    PrivateEvidenceStorage.initialize_root(root, identity)
    (root / "objects").rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (root / "objects").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("This platform does not permit creating symlinks in the test environment")
    with pytest.raises(EvidenceStorageError):
        PrivateEvidenceStorage(root, identity)


def test_storage_refuses_public_frontend_locations():
    with pytest.raises(EvidenceStorageError):
        PrivateEvidenceStorage(Path.cwd() / "frontend" / "private-evidence", uuid4())


def test_storage_identity_is_required_and_must_match(tmp_path):
    root = tmp_path / "private"
    first_identity = uuid4()
    PrivateEvidenceStorage.initialize_root(root, first_identity)
    with pytest.raises(EvidenceStorageError, match="does not match"):
        PrivateEvidenceStorage(root, uuid4())
    assert (root / ".buildtrace-storage.json").exists()


def test_storage_refuses_nonempty_unrecognized_root_without_mutating_it(tmp_path):
    root = tmp_path / "unrelated"
    root.mkdir()
    existing = root / "keep.txt"
    existing.write_text("keep", encoding="utf-8")
    before_mode = stat.S_IMODE(root.stat().st_mode)
    with pytest.raises(EvidenceStorageError, match="nonempty"):
        PrivateEvidenceStorage.initialize_root(root, uuid4())
    assert existing.read_text(encoding="utf-8") == "keep"
    assert stat.S_IMODE(root.stat().st_mode) == before_mode


@pytest.mark.parametrize("platform", ["posix", "windows"])
def test_foreign_storage_root_is_rejected_before_any_mutation(
    tmp_path, monkeypatch, platform
):
    root = tmp_path / f"foreign-{platform}"
    root.mkdir()
    existing = root / "keep.txt"
    existing.write_text("keep", encoding="utf-8")
    before_mode = stat.S_IMODE(root.stat().st_mode)
    if platform == "posix":
        monkeypatch.setattr(
            PrivateEvidenceStorage,
            "_verify_directory_owner",
            staticmethod(lambda _path: PrivateEvidenceStorage._verify_posix_directory_owner(root)),
        )
        monkeypatch.setattr(os, "getuid", lambda: root.stat().st_uid + 1, raising=False)
    else:
        monkeypatch.setattr(
            PrivateEvidenceStorage, "_windows_owner_sid", staticmethod(lambda _path: "S-foreign")
        )
        monkeypatch.setattr(
            PrivateEvidenceStorage,
            "_windows_current_sid",
            staticmethod(lambda: "S-current"),
        )
        monkeypatch.setattr(
            PrivateEvidenceStorage,
            "_verify_directory_owner",
            staticmethod(lambda path: PrivateEvidenceStorage._verify_windows_directory_owner(path)),
        )
    with pytest.raises(EvidenceStorageError, match="owned by another account"):
        PrivateEvidenceStorage.initialize_root(root, uuid4())
    assert existing.read_text(encoding="utf-8") == "keep"
    assert stat.S_IMODE(root.stat().st_mode) == before_mode
    assert {item.name for item in root.iterdir()} == {"keep.txt"}


def test_windows_owner_check_compares_filesystem_owner_to_current_sid(
    tmp_path, monkeypatch
):
    root = tmp_path / "owner-check"
    root.mkdir()
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(
        PrivateEvidenceStorage, "_windows_owner_sid", staticmethod(lambda _path: "S-foreign")
    )
    monkeypatch.setattr(
        PrivateEvidenceStorage,
        "_windows_current_sid",
        staticmethod(lambda: "S-current"),
    )
    with pytest.raises(EvidenceStorageError, match="owned by another account"):
        PrivateEvidenceStorage._verify_directory_owner(root)


def test_storage_refuses_repository_and_unsafe_ancestor_roots_without_changing_them():
    repository = Path(__file__).resolve().parents[1]
    with pytest.raises(EvidenceStorageError):
        PrivateEvidenceStorage.initialize_root(repository, uuid4())
    with pytest.raises(EvidenceStorageError):
        PrivateEvidenceStorage.initialize_root(repository.parent, uuid4())


def test_storage_refuses_to_open_a_symlinked_object(storage, tmp_path):
    staged = stage(storage, b"trusted text")
    storage.promote(staged)
    object_path = storage.objects_root / str(staged.storage_key)
    object_path.unlink()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret target")
    try:
        object_path.symlink_to(outside)
    except (OSError, NotImplementedError):
        storage.discard(staged)
        pytest.skip("This platform does not permit creating file symlinks in the test environment")
    with pytest.raises(EvidenceStorageError):
        storage.open_object(staged.storage_key)
    storage.finalize_commit(staged)
    object_path.unlink()


def test_storage_refuses_paths_marked_as_reparse_points(storage, monkeypatch):
    staged = stage(storage, b"content")
    storage.promote(staged)
    object_path = storage.objects_root / str(staged.storage_key)
    original_check = storage._is_link_or_reparse
    monkeypatch.setattr(
        storage,
        "_is_link_or_reparse",
        lambda path: path == object_path or original_check(path),
    )
    with pytest.raises(EvidenceStorageError):
        storage.open_object(staged.storage_key)
    storage.finalize_commit(staged)
    object_path.unlink()


def test_orphan_cleanup_preserves_live_leases_and_referenced_files(storage):
    active_stage = stage(storage, b"active")
    os.utime(
        storage._staging_path(active_stage.storage_key),
        (time.time() - 100, time.time() - 100),
    )
    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=10, now=time.time())
    assert result["staging_removed"] == 0
    assert storage._staging_path(active_stage.storage_key).exists()

    storage.promote(active_stage)
    committed_key = active_stage.storage_key
    storage.finalize_commit(active_stage)
    committed_path = storage.objects_root / str(committed_key)
    os.utime(committed_path, (time.time() - 100, time.time() - 100))

    orphan = stage(storage, b"orphan")
    storage.promote(orphan)
    orphan_key = orphan.storage_key
    storage.defer_ambiguous_commit(orphan)
    now = time.time() + 20
    result = storage.cleanup_orphans(
        lambda key: key == committed_key, grace_seconds=10, now=now
    )
    assert result["objects_removed"] == 1
    assert committed_path.exists()
    assert not (storage.objects_root / str(orphan_key)).exists()


def test_stale_unlocked_staging_file_is_removed_after_grace(storage):
    staged = stage(storage, b"abandoned")
    staged_path = storage._staging_path(staged.storage_key)
    os.utime(staged_path, (time.time() - 100, time.time() - 100))
    storage._unlock_lease(staged._lease_fd)
    staged._closed = True
    with storage_module._ACTIVE_STAGING_LOCK:
        storage_module._ACTIVE_STAGING_KEYS.discard(staged.storage_key)

    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=10, now=time.time())
    assert result["staging_removed"] == 1
    assert not staged_path.exists()


def test_staging_unlink_failure_releases_cleanup_lease(storage, monkeypatch):
    staged = stage(storage, b"stale")
    part_path = storage._staging_path(staged.storage_key)
    lease_path = storage._lease_path(staged.storage_key)
    old = time.time() - 100
    os.utime(part_path, (old, old))
    storage._unlock_lease(staged._lease_fd)
    staged._closed = True
    with storage_module._ACTIVE_STAGING_LOCK:
        storage_module._ACTIVE_STAGING_KEYS.discard(staged.storage_key)
    original_unlink = Path.unlink
    failed = False

    def fail_part_unlink(path, *args, **kwargs):
        nonlocal failed
        if path == part_path and not failed:
            failed = True
            raise OSError("injected unlink failure")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_part_unlink)
    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=10)
    assert result["staging_removed"] == 0
    assert part_path.exists()
    # A cleanup descriptor was closed and the per-key lease is immediately
    # available to a later recovery attempt.
    fd = storage._try_lock_existing_lease(lease_path)
    if fd is None:
        fd = os.open(lease_path, os.O_CREAT | os.O_RDWR, 0o600)
        storage._lock_lease(fd, blocking=True)
    else:
        assert type(fd) is int
    storage._unlock_lease(fd)

    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=10)
    assert result["staging_removed"] == 1
    assert not part_path.exists()


def test_discard_unlink_failure_releases_request_lease_and_preserves_stage(
    storage, monkeypatch
):
    staged = stage(storage, b"recover after discard error")
    part_path = storage._staging_path(staged.storage_key)
    lease_path = storage._lease_path(staged.storage_key)
    scan_lease_path = storage._scanner_lease_path(staged.storage_key)
    old = time.time() - 100
    os.utime(part_path, (old, old))
    original_unlink = Path.unlink

    def fail_stage_unlink(path, *args, **kwargs):
        if path == part_path:
            raise OSError("injected staging unlink failure")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_stage_unlink)
    with pytest.raises(EvidenceStorageError, match="Unable to clean up staged evidence"):
        storage.discard(staged)
    assert staged._closed
    assert part_path.exists()
    assert scan_lease_path.exists()

    lease_fd = storage._try_lock_existing_lease(lease_path)
    assert isinstance(lease_fd, int)
    storage._unlock_lease(lease_fd)
    monkeypatch.setattr(Path, "unlink", original_unlink)
    result = storage.cleanup_orphans(lambda _key: False, grace_seconds=10)
    assert result["staging_removed"] == 1
    assert not part_path.exists()


@pytest.mark.skipif(sys.platform != "linux", reason="Crash handoff test requires Linux subreaper")
def test_scanner_lease_survives_abrupt_api_worker_exit(storage, tmp_path):
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    previous = ctypes.c_int()
    assert libc.prctl(37, ctypes.byref(previous), 0, 0, 0) == 0
    assert libc.prctl(36, 1, 0, 0, 0) == 0
    cleanup_errors = []
    primary_error = None
    api_worker = recovery = result_queue = None
    api_worker_pidfd = scanner_pidfd = None
    scanner_pid = process_group_id = None
    scanner_reaped = False
    try:
        # Check pidfd support before starting children. If unavailable, the
        # test fails without leaving a scanner whose identity cannot be pinned.
        probe_pidfd = os.pidfd_open(os.getpid())
        try:
            signal.pidfd_send_signal(probe_pidfd, 0)
        finally:
            os.close(probe_pidfd)

        context = multiprocessing.get_context("spawn")
        staged = stage(storage, b"scanner protected bytes")
        part_path = storage._staging_path(staged.storage_key)
        lease_path = storage._lease_path(staged.storage_key)
        os.utime(part_path, (time.time() - 100, time.time() - 100))
        storage._unlock_lease(staged._lease_fd)
        staged._closed = True
        with storage_module._ACTIVE_STAGING_LOCK:
            storage_module._ACTIVE_STAGING_KEYS.discard(staged.storage_key)

        ready = context.Event()
        pid_file = tmp_path / "scanner.pid"
        process_group_file = tmp_path / "scanner.pgid"
        api_worker = context.Process(
            target=_scan_from_worker,
            args=(str(part_path), str(lease_path), ready, str(pid_file), str(process_group_file)),
        )
        api_worker.start()
        # Pin the worker identity before it can be terminated. Its pidfd also
        # prevents the worker PID/PGID number from being reused during cleanup.
        api_worker_pidfd = os.pidfd_open(api_worker.pid)
        assert ready.wait(timeout=20)
        scanner_pid = int(pid_file.read_text(encoding="ascii"))
        scanner_pidfd = os.pidfd_open(scanner_pid)
        process_group_id = int(process_group_file.read_text(encoding="ascii"))
        assert process_group_id == api_worker.pid
        assert os.getpgid(api_worker.pid) == api_worker.pid
        assert scanner_pid != api_worker.pid

        # Abruptly kill the API worker. Its scanner descendant must retain its
        # independent lease after ownership of the API process is gone.
        os.kill(api_worker.pid, signal.SIGKILL)
        api_worker.join(timeout=10)
        assert not api_worker.is_alive()

        result_queue = context.Queue()
        recovery = context.Process(
            target=_recover_storage_process,
            args=(
                str(storage.root),
                json.loads((storage.root / ".buildtrace-storage.json").read_text())["identity"],
                result_queue,
            ),
        )
        recovery.start()
        recovery.join(timeout=10)
        assert not recovery.is_alive()
        assert recovery.exitcode == 0
        assert result_queue.get(timeout=2)["staging_removed"] == 0
        assert part_path.exists()

        _kill_and_reap_linux_child(scanner_pid, scanner_pidfd)
        scanner_reaped = True
        result = storage.cleanup_orphans(lambda _key: False, grace_seconds=1)
        assert result["staging_removed"] == 1
        assert not part_path.exists()
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        def cleanup(description, action):
            try:
                action()
            except BaseException as exc:
                cleanup_errors.append((description, exc))

        try:
            # Stop the recovery child before dealing with the scanner group.
            cleanup("stop recovery process", lambda: _stop_multiprocessing_process(recovery))
            cleanup("stop API worker", lambda: _stop_multiprocessing_process(api_worker))

            group_marker = tmp_path / "scanner.pgid"
            terminated_group_id = None
            if not scanner_reaped:
                try:
                    terminated_group_id = _terminate_owned_linux_process_group(
                        group_marker,
                        api_worker.pid if api_worker is not None else None,
                        api_worker_pidfd,
                        descendants_reaped=scanner_reaped,
                        signal_group=os.killpg,
                    )
                except (OSError, RuntimeError, ValueError) as exc:
                    cleanup_errors.append(("terminate verified scanner process group", exc))
                    # The scanner PID has its own pidfd. It is safe to stop
                    # that exact process if marker validation prevents group
                    # cleanup; never fall back to signaling an unchecked PGID.
                    if scanner_pid is not None and scanner_pidfd is not None:
                        try:
                            _kill_and_reap_linux_child(scanner_pid, scanner_pidfd)
                            scanner_reaped = True
                        except BaseException as child_exc:
                            cleanup_errors.append(("stop pinned scanner process", child_exc))
                if terminated_group_id is not None:
                    try:
                        _reap_linux_process_group(terminated_group_id)
                        scanner_reaped = True
                    except BaseException as group_exc:
                        cleanup_errors.append(("reap verified scanner process group", group_exc))
                        if scanner_pid is not None and scanner_pidfd is not None:
                            try:
                                _kill_and_reap_linux_child(scanner_pid, scanner_pidfd)
                                scanner_reaped = True
                            except BaseException as child_exc:
                                cleanup_errors.append(("stop pinned scanner process", child_exc))

            if result_queue is not None:
                # This parent never enqueues data, so it has no feeder thread
                # to join. Closing is immediate; recovery's feeder flush is
                # bounded by its process join above.
                cleanup("close recovery result queue", result_queue.close)
            for descriptor_name, descriptor in (
                ("close scanner pidfd", scanner_pidfd),
                ("close API worker pidfd", api_worker_pidfd),
            ):
                if descriptor is not None:
                    cleanup(descriptor_name, lambda fd=descriptor: os.close(fd))
        finally:
            restore_result = libc.prctl(36, previous.value, 0, 0, 0)
            if restore_result != 0:
                cleanup_errors.append(
                    (
                        "restore Linux child-subreaper setting",
                        OSError(ctypes.get_errno(), "prctl failed"),
                    )
                )
            _report_cleanup_errors(cleanup_errors, primary_error)


@pytest.mark.skipif(os.name != "nt", reason="Windows process-handle test")
def test_scanner_lease_survives_abrupt_api_worker_exit_windows(storage, tmp_path):
    import ctypes

    context = multiprocessing.get_context("spawn")
    staged = stage(storage, b"scanner protected bytes")
    part_path = storage._staging_path(staged.storage_key)
    os.utime(part_path, (time.time() - 100, time.time() - 100))
    storage._unlock_lease(staged._lease_fd)
    staged._closed = True
    with storage_module._ACTIVE_STAGING_LOCK:
        storage_module._ACTIVE_STAGING_KEYS.discard(staged.storage_key)

    ready = context.Event()
    release = context.Event()
    pid_file = tmp_path / "scanner-windows.pid"
    diagnostics_path = tmp_path / "scanner-windows-milestones.jsonl"
    api_worker = context.Process(
        target=_windows_api_worker,
        args=(str(part_path), ready, release, str(pid_file), str(diagnostics_path)),
    )
    recovery = None
    cleanup_after_scan = None
    scanner_pid = None
    process_handle = None
    api_started_at = time.monotonic()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel32.OpenProcess
    open_process.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    open_process.restype = ctypes.c_void_p
    try:
        _record_process_milestone(diagnostics_path, "test_parent_before_api_worker_start")
        api_start_began = time.monotonic_ns()
        api_worker.start()
        _record_process_milestone(
            diagnostics_path,
            "api_worker_started_"
            f"pid_{api_worker.pid}_start_ns_"
            f"{time.monotonic_ns() - api_start_began}",
        )
        ready_observed = ready.wait(timeout=20)
        ready_elapsed = time.monotonic() - api_started_at
        assert ready_observed, (
            "scanner child did not reach lease-ready state within 20 seconds; "
            f"api_pid={api_worker.pid}, api_alive={api_worker.is_alive()}, "
            f"api_exitcode={api_worker.exitcode}, "
            f"scanner_pidfile_exists={pid_file.exists()}, elapsed={ready_elapsed:.3f}s, "
            f"milestones={_read_process_milestones(diagnostics_path)}"
        )
        scanner_pid = int(pid_file.read_text(encoding="ascii"))
        scan_lease_fd = storage._try_lock_existing_lease(
            storage._scanner_lease_path(staged.storage_key)
        )
        assert scan_lease_fd is False, (
            f"scanner lease was not held; parent_pid={os.getpid()}, "
            f"api_pid={api_worker.pid}, scanner_pid={scanner_pid}, "
            f"elapsed={time.monotonic() - api_started_at:.3f}s, "
            f"milestones={_read_process_milestones(diagnostics_path)}"
        )
        process_handle = open_process(0x0001 | 0x00100000, False, scanner_pid)
        assert process_handle, (
            f"could not pin scanner process; scanner_pid={scanner_pid}, "
            f"milestones={_read_process_milestones(diagnostics_path)}"
        )
        api_terminated_at = time.monotonic()
        api_worker.terminate()
        api_worker.join(timeout=10)
        assert not api_worker.is_alive(), (
            f"api worker failed to terminate; api_pid={api_worker.pid}, "
            f"api_exitcode={api_worker.exitcode}, scanner_pid={scanner_pid}, "
            f"elapsed={time.monotonic() - api_terminated_at:.3f}s"
        )

        scanner_survived = kernel32.WaitForSingleObject(process_handle, 0) == 0x00000102

        result_path = tmp_path / "first-recovery.json"
        recovery = context.Process(
            target=_recover_storage_to_file,
            args=(
                str(storage.root),
                json.loads((storage.root / ".buildtrace-storage.json").read_text())["identity"],
                str(result_path),
                str(diagnostics_path),
            ),
        )
        recovery_started_at = time.monotonic()
        recovery_start_began = time.monotonic_ns()
        recovery.start()
        _record_process_milestone(
            diagnostics_path,
            "recovery_process_started_"
            f"pid_{recovery.pid}_start_ns_"
            f"{time.monotonic_ns() - recovery_start_began}",
        )
        # Windows spawn initialization plus the measured per-path ownership
        # and ACL checks can consume almost the original 10-second bound before
        # the recovery result is written. Keep the wait bounded while allowing
        # that verified recovery path to complete and the child to exit.
        recovery.join(timeout=15)
        assert not recovery.is_alive(), (
            f"recovery child failed to join; recovery_pid={recovery.pid}, "
            f"recovery_exitcode={recovery.exitcode}, scanner_pid={scanner_pid}, "
            f"scanner_survived={scanner_survived}, "
            f"elapsed={time.monotonic() - recovery_started_at:.3f}s, "
            f"result_exists={result_path.exists()}, "
            f"milestones={_read_process_milestones(diagnostics_path)}"
        )
        assert recovery.exitcode == 0, (
            f"recovery child failed; recovery_pid={recovery.pid}, "
            f"exitcode={recovery.exitcode}, "
            f"milestones={_read_process_milestones(diagnostics_path)}"
        )
        recovered = json.loads(result_path.read_text(encoding="utf-8"))
        if scanner_survived:
            assert recovered["staging_removed"] == 0
            assert part_path.exists()
        else:
            # Windows process supervision can terminate scanner descendants
            # with their owning worker. In that case recovery may safely reap.
            assert recovered["staging_removed"] == 1
            assert not part_path.exists()
        if scanner_survived:
            assert kernel32.TerminateProcess(process_handle, 1)
            assert kernel32.WaitForSingleObject(process_handle, 5_000) == 0

        if scanner_survived:
            upload_fd = storage._try_lock_existing_lease(
                storage._lease_path(staged.storage_key)
            )
            scan_fd = storage._try_lock_existing_lease(
                storage._scanner_lease_path(staged.storage_key)
            )
            assert type(upload_fd) is int
            assert type(scan_fd) is int
            storage._unlock_lease(upload_fd)
            storage._unlock_lease(scan_fd)
            cleanup_path = tmp_path / "second-recovery.json"
            cleanup_after_scan = context.Process(
                target=_recover_storage_to_file,
                args=(
                    str(storage.root),
                    json.loads((storage.root / ".buildtrace-storage.json").read_text())["identity"],
                    str(cleanup_path),
                    str(diagnostics_path),
                ),
            )
            cleanup_started_at = time.monotonic()
            cleanup_start_began = time.monotonic_ns()
            cleanup_after_scan.start()
            _record_process_milestone(
                diagnostics_path,
                "cleanup_process_started_"
                f"pid_{cleanup_after_scan.pid}_start_ns_"
                f"{time.monotonic_ns() - cleanup_start_began}",
            )
            cleanup_after_scan.join(timeout=15)
            assert not cleanup_after_scan.is_alive(), (
                f"post-scan cleanup child failed to join; "
                f"cleanup_pid={cleanup_after_scan.pid}, "
                f"cleanup_exitcode={cleanup_after_scan.exitcode}, "
                f"scanner_pid={scanner_pid}, "
                f"elapsed={time.monotonic() - cleanup_started_at:.3f}s, "
                f"result_exists={cleanup_path.exists()}, "
                f"milestones={_read_process_milestones(diagnostics_path)}"
            )
            assert cleanup_after_scan.exitcode == 0, (
                f"cleanup child failed; cleanup_pid={cleanup_after_scan.pid}, "
                f"exitcode={cleanup_after_scan.exitcode}, "
                f"milestones={_read_process_milestones(diagnostics_path)}"
            )
            assert json.loads(cleanup_path.read_text(encoding="utf-8"))["staging_removed"] == 1
            assert not part_path.exists()
    finally:
        # The orphan scanner is terminated explicitly below. Setting a shared
        # multiprocessing Event after force-terminating its owner can block on
        # Windows semaphore cleanup.
        if api_worker.is_alive():
            api_worker.kill()
            api_worker.join(timeout=10)
        if recovery is not None and recovery.is_alive():
            recovery.kill()
            recovery.join(timeout=10)
        if cleanup_after_scan is not None and cleanup_after_scan.is_alive():
            cleanup_after_scan.kill()
            cleanup_after_scan.join(timeout=10)
        if scanner_pid is None and pid_file.exists():
            try:
                scanner_pid = int(pid_file.read_text(encoding="ascii"))
            except (OSError, ValueError):
                scanner_pid = None
        if scanner_pid is not None:
            handle = open_process(0x0001 | 0x00100000, False, scanner_pid)
            if handle:
                try:
                    kernel32.TerminateProcess(handle, 1)
                    kernel32.WaitForSingleObject(handle, 5_000)
                finally:
                    kernel32.CloseHandle(handle)
        for process in (api_worker, recovery, cleanup_after_scan):
            if process is not None and not process.is_alive():
                try:
                    process_pid = process.pid
                    process_exitcode = process.exitcode
                    process.close()
                    _record_process_milestone(
                        diagnostics_path,
                        f"parent_closed_process_pid_{process_pid}_exit_{process_exitcode}",
                    )
                except ValueError:
                    pass
        if process_handle:
            kernel32.CloseHandle(process_handle)


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM ignore is POSIX-specific")
def test_scanner_hard_kills_sigterm_ignoring_child_with_bounded_cleanup(tmp_path):
    context = multiprocessing.get_context("spawn")
    started = context.Event()
    target = tmp_path / "scanner-input.txt"
    target.write_text("private", encoding="utf-8")

    def run_stubborn_scanner():
        return scan_with_deadline(
            IgnoreTerminationScanner(started), target, timeout_seconds=1
        )

    began = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(run_stubborn_scanner)
        assert started.wait(timeout=10)
        with pytest.raises(ScannerUnavailable, match="timed out") as error:
            future.result(timeout=5)
    elapsed = time.monotonic() - began
    assert error.value.termination_confirmed
    assert elapsed < 5
    assert target.read_text(encoding="utf-8") == "private"
    assert not multiprocessing.active_children()
    assert scan_with_deadline(CleanScanner(), target, timeout_seconds=5) == (
        EvidenceScanStatus.CLEAN
    )


def test_recovery_preserves_referenced_ambiguous_commit_and_cleans_its_lease(storage):
    staged = stage(storage, b"possibly committed")
    storage.promote(staged)
    key = staged.storage_key
    storage.defer_ambiguous_commit(staged)
    old_time = time.time() - 100
    os.utime(storage._object_path(key), (old_time, old_time))
    os.utime(storage._lease_path(key), (old_time, old_time))

    result = storage.cleanup_orphans(
        lambda candidate: candidate == key, grace_seconds=10, now=time.time()
    )

    assert result["objects_removed"] == 0
    assert storage._object_path(key).exists()
    assert not storage._lease_path(key).exists()


def test_scanner_configuration_fails_closed_and_development_is_explicit():
    with pytest.raises(ScannerUnavailable):
        scanner_for_environment("development")
    assert isinstance(
        scanner_for_environment("development", mode="development_unscanned"),
        DevelopmentUnscannedScanner,
    )
    scanner = scanner_for_environment("development", mode="development_unscanned")
    assert scanner.scan(Path("unused")) == EvidenceScanStatus.NOT_SCANNED
    with pytest.raises(ScannerUnavailable):
        scanner_for_environment("production", mode="development_unscanned")
    with pytest.raises(ScannerUnavailable):
        scanner_for_environment("development", mode="configured")


def test_scanner_settings_require_explicit_valid_environment_and_opt_in():
    defaults = Settings(_env_file=None, jwt_secret="x" * 32)
    assert defaults.evidence_scanner_mode == "disabled"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, jwt_secret="x" * 32, app_environment="prod")
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            jwt_secret="x" * 32,
            app_environment="production",
            evidence_scanner_mode="development_unscanned",
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            jwt_secret="x" * 32,
            evidence_scanner_timeout_seconds=0,
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            jwt_secret="x" * 32,
            evidence_scanner_timeout_seconds=float("inf"),
        )
    explicit_development = Settings(
        _env_file=None,
        jwt_secret="x" * 32,
        app_environment="development",
        evidence_scanner_mode="development_unscanned",
    )
    assert explicit_development.evidence_scanner_mode == "development_unscanned"


def test_scanner_wait_rejects_sentinel_observed_at_or_after_deadline():
    sentinel = object()
    process = type("SentinelProcess", (), {"sentinel": sentinel})()
    deadline_ns = 1_000_000_000
    observations = iter((deadline_ns - 1, deadline_ns))
    waits = []

    def report_ready(objects, *, timeout):
        waits.append((objects, timeout))
        return [sentinel]

    assert not storage_module._process_completed_before_deadline(
        process,
        deadline_ns,
        wait_for=report_ready,
        monotonic_ns=lambda: next(observations),
    )
    assert waits == [([sentinel], 1 / 1_000_000_000)]


def test_scanner_wait_accepts_only_a_timely_sentinel():
    sentinel = object()
    process = type("SentinelProcess", (), {"sentinel": sentinel})()
    observations = iter((100, 999))
    assert storage_module._process_completed_before_deadline(
        process,
        1_000,
        wait_for=lambda objects, *, timeout: [sentinel],
        monotonic_ns=lambda: next(observations),
    )


def test_scanner_wait_rejects_empty_wait_result():
    sentinel = object()
    process = type("SentinelProcess", (), {"sentinel": sentinel})()
    observations = iter((100, 200))
    assert not storage_module._process_completed_before_deadline(
        process,
        1_000,
        wait_for=lambda objects, *, timeout: [],
        monotonic_ns=lambda: next(observations),
    )


def test_scanner_collects_posix_exit_status_within_original_deadline():
    class DelayedExitStatus:
        def __init__(self, available_on_join):
            self.available_on_join = available_on_join
            self.joins = 0
            self.exitcode = None

        def join(self, timeout):
            assert timeout == 0
            self.joins += 1
            if self.joins >= self.available_on_join:
                self.exitcode = 0

    now_ns = 100
    waits = []

    def bounded_wait(seconds):
        nonlocal now_ns
        remaining_ns = 5_000_000 - now_ns
        assert 0 < seconds <= remaining_ns / 1_000_000_000
        waits.append(seconds)
        now_ns += round(seconds * 1_000_000_000)

    process = DelayedExitStatus(available_on_join=2)
    collected, exitcode = storage_module._collect_process_exitcode_before_deadline(
        process,
        5_000_000,
        monotonic_ns=lambda: now_ns,
        wait_for=bounded_wait,
    )
    assert (collected, exitcode) == (True, 0)
    assert process.joins == 2
    assert waits == [0.001]


def test_scanner_collects_immediate_exit_status_without_waiting():
    class ImmediateExitStatus:
        def join(self, timeout):
            assert timeout == 0

        exitcode = 0

    def unexpected_wait(_seconds):
        pytest.fail("immediately available exit status must not wait")

    collected, exitcode = storage_module._collect_process_exitcode_before_deadline(
        ImmediateExitStatus(),
        1_000,
        monotonic_ns=lambda: 100,
        wait_for=unexpected_wait,
    )
    assert (collected, exitcode) == (True, 0)


def test_scanner_rejects_exit_status_collected_at_deadline():
    class DelayedExitStatus:
        def join(self, timeout):
            assert timeout == 0

        exitcode = 0

    collected, exitcode = storage_module._collect_process_exitcode_before_deadline(
        DelayedExitStatus(), 1_000, monotonic_ns=lambda: 1_000
    )
    assert not collected
    assert exitcode == 0


def test_scanner_exit_status_polling_is_bounded_and_rejects_late_status():
    class UncollectedExitStatus:
        def __init__(self):
            self.joins = 0
            self.exitcode = None

        def join(self, timeout):
            assert timeout == 0
            self.joins += 1

    deadline_ns = 2_500_000
    now_ns = 100
    waits = []
    process = UncollectedExitStatus()

    def bounded_wait(seconds):
        nonlocal now_ns
        remaining_ns = deadline_ns - now_ns
        assert 0 < seconds <= remaining_ns / 1_000_000_000
        waits.append(seconds)
        now_ns += round(seconds * 1_000_000_000)
        if now_ns >= deadline_ns:
            process.exitcode = 0

    collected, exitcode = storage_module._collect_process_exitcode_before_deadline(
        process,
        deadline_ns,
        monotonic_ns=lambda: now_ns,
        wait_for=bounded_wait,
    )
    assert not collected
    assert exitcode is None
    assert process.exitcode == 0
    assert waits == [0.001, 0.001, 0.0004999]
    assert process.joins == len(waits)


def test_scanner_rejects_invalid_result_and_unsuccessful_child_exit(monkeypatch):
    with pytest.raises(ScannerUnavailable, match="invalid result"):
        scan_with_deadline(
            InvalidResultScanner(), Path("not-opened-by-test"), timeout_seconds=5
        )

    monkeypatch.setattr(storage_module, "_scanner_child", _exit_scanner_child)
    with pytest.raises(ScannerUnavailable, match="Evidence scanner failed"):
        scan_with_deadline(CleanScanner(), Path("not-opened-by-test"), timeout_seconds=5)
    monkeypatch.undo()
    assert scan_with_deadline(CleanScanner(), Path("not-opened-by-test"), 5) == (
        EvidenceScanStatus.CLEAN
    )


def test_scanner_quarantines_unconfirmed_child_and_retains_capacity(monkeypatch):
    class Slots:
        released = 0

        def acquire(self, *, blocking):
            assert blocking is False
            return True

        def release(self):
            self.released += 1

    class Pipe:
        def close(self):
            pass

    class UnstoppableProcess:
        sentinel = object()
        exitcode = None
        pid = 424242

        def __init__(self):
            self.terminate_count = 0
            self.kill_count = 0
            self.join_timeouts = []
            self.closed = False

        def start(self):
            pass

        def is_alive(self):
            return True

        def terminate(self):
            self.terminate_count += 1

        def kill(self):
            self.kill_count += 1

        def join(self, timeout=None):
            self.join_timeouts.append(timeout)

        def close(self):
            self.closed = True

    process = UnstoppableProcess()

    class Context:
        def Pipe(self, *, duplex):
            assert duplex is False
            return Pipe(), Pipe()

        def Process(self, **_kwargs):
            return process

    slots = Slots()
    quarantined = []
    quarantined_paths = set()
    monkeypatch.setattr(storage_module, "_SCANNER_SLOTS", slots)
    monkeypatch.setattr(storage_module, "_QUARANTINED_SCANNERS", quarantined)
    monkeypatch.setattr(storage_module, "_QUARANTINED_SCANNER_PATHS", quarantined_paths)
    monkeypatch.setattr(storage_module.multiprocessing, "get_context", lambda _name: Context())
    monkeypatch.setattr(storage_module, "wait_for_processes", lambda _items, *, timeout: [])

    target = Path("quarantined-scanner-input")
    with pytest.raises(ScannerUnavailable, match="timed out") as caught:
        scan_with_deadline(CleanScanner(), target, timeout_seconds=1)

    assert not caught.value.termination_confirmed
    assert process.terminate_count == 1
    assert process.kill_count == 1
    assert process.join_timeouts == [
        storage_module._SCANNER_GRACEFUL_STOP_SECONDS,
        storage_module._SCANNER_HARD_STOP_SECONDS,
    ]
    assert quarantined == [process]
    assert os.path.abspath(target) in quarantined_paths
    assert slots.released == 0
    assert not process.closed


def test_scanner_process_deadline_terminates_worker_and_releases_capacity(
    tmp_path, monkeypatch
):
    context = multiprocessing.get_context("spawn")
    diagnostics_path = tmp_path / "scanner-deadline-child.jsonl"
    parent_events = []
    original_get_context = storage_module.multiprocessing.get_context
    original_wait = storage_module.wait_for_processes

    class ObservedContext:
        def __init__(self, wrapped):
            self._wrapped = wrapped

        def __getattr__(self, name):
            return getattr(self._wrapped, name)

        def Process(self, *args, **kwargs):
            if kwargs.get("target") is storage_module._scanner_child:
                scanner, path, result_pipe = kwargs["args"]
                kwargs["target"] = _diagnostic_scanner_child
                kwargs["args"] = (
                    scanner,
                    path,
                    result_pipe,
                    getattr(scanner, "diagnostics_path", None),
                )
            return _ObservedScannerProcess(
                self._wrapped.Process(*args, **kwargs), parent_events
            )

    monkeypatch.setattr(
        storage_module.multiprocessing,
        "get_context",
        lambda method=None: ObservedContext(original_get_context(method)),
    )

    def observed_wait(objects, *, timeout=None):
        began = time.monotonic_ns()
        ready = original_wait(objects, timeout=timeout)
        returned = time.monotonic_ns()
        parent_events.append(
            {
                "event": "process_sentinel_wait_return",
                "timeout": timeout,
                "ready": bool(ready),
                "duration_ns": returned - began,
                "monotonic_ns": returned,
            }
        )
        return ready

    monkeypatch.setattr(storage_module, "wait_for_processes", observed_wait)

    def diagnostics():
        return (
            f"parent_pid={os.getpid()}, child_milestones="
            f"{_read_process_milestones(diagnostics_path)}, "
            f"parent_events={json.dumps(parent_events, sort_keys=True)}"
        )

    slow_started = context.Event()
    slow_began_at = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as executor:
        slow_scan = executor.submit(
            scan_with_deadline,
            SlowScanner(slow_started, diagnostics_path),
            Path("not-opened-by-test"),
            15,
        )
        assert slow_started.wait(timeout=10), (
            "slow scanner child did not enter scan within 10 seconds; "
            f"elapsed={time.monotonic() - slow_began_at:.3f}s, {diagnostics()}"
        )
        try:
            with pytest.raises(ScannerUnavailable, match="timed out") as timeout:
                slow_scan.result(timeout=20)
        except BaseException as exc:
            pytest.fail(
                f"slow scanner did not follow the bounded timeout contract: {exc!r}; "
                f"{diagnostics()}"
            )
        parent_events.append(
            {
                "event": "slow_scan_finished_capacity_released_by_service",
                "termination_confirmed": timeout.value.termination_confirmed,
                "monotonic_ns": time.monotonic_ns(),
            }
        )
    slow_elapsed = time.monotonic() - slow_began_at
    assert timeout.value.termination_confirmed
    assert any(event["event"] == "process_terminate" for event in parent_events), diagnostics()
    assert any(
        event["event"] == "process_sentinel_wait_return"
        and event["timeout"] <= 15
        and event["ready"] is False
        for event in parent_events
    ), diagnostics()
    assert any(
        event["event"] == "process_join_return"
        and event["timeout"] == storage_module._SCANNER_GRACEFUL_STOP_SECONDS
        and event["alive"] is False
        and event["exitcode"] == -signal.SIGTERM
        for event in parent_events
    ), diagnostics()
    clean_started = context.Event()
    clean_began_at = time.monotonic()
    try:
        clean_result = scan_with_deadline(
            CleanScanner(clean_started, diagnostics_path),
            Path("not-opened-by-test"),
            15,
        )
    except ScannerUnavailable as exc:
        pytest.fail(
            "CleanScanner failed after the slow worker timeout; "
            f"slow_started={slow_started.is_set()}, "
            f"slow_elapsed={slow_elapsed:.3f}s, "
            f"termination_confirmed={timeout.value.termination_confirmed}, "
            f"clean_started={clean_started.is_set()}, "
            f"clean_elapsed={time.monotonic() - clean_began_at:.3f}s, "
            f"error={exc}, {diagnostics()}"
        )
    assert clean_result == EvidenceScanStatus.CLEAN
    assert any(
        event["event"] == "process_sentinel_wait_return" and event["ready"] is True
        for event in parent_events
    ), diagnostics()
    parent_events.append(
        {"event": "clean_scan_completed_capacity_reused", "monotonic_ns": time.monotonic_ns()}
    )
    assert clean_started.is_set(), (
        "clean result returned without entering scanner child; " + diagnostics()
    )
    assert not [child for child in multiprocessing.active_children() if child.name]
    assert [
        event.get("milestone")
        for event in map(json.loads, diagnostics_path.read_text(encoding="ascii").splitlines())
    ] == [
        "scanner_child_worker_entered",
        "slow_scanner_execution_entered",
        "scanner_child_worker_entered",
        "clean_scanner_execution_entered",
    ]
    assert not [child for child in multiprocessing.active_children() if child.name], diagnostics()


def test_scanner_process_capacity_is_bounded():
    context = multiprocessing.get_context("spawn")
    started = (context.Event(), context.Event())
    release = context.Event()
    with ThreadPoolExecutor(max_workers=2) as executor:
        pending = [
            executor.submit(
                scan_with_deadline,
                SignalingSlowScanner(event, release),
                Path("not-opened-by-test"),
                60,
            )
            for event in started
        ]
        try:
            assert all(event.wait(timeout=20) for event in started)
            with pytest.raises(ScannerUnavailable, match="capacity"):
                scan_with_deadline(CleanScanner(), Path("not-opened-by-test"), 1)
        finally:
            release.set()
        assert [future.result(timeout=15) for future in pending] == [
            EvidenceScanStatus.CLEAN,
            EvidenceScanStatus.CLEAN,
        ]
