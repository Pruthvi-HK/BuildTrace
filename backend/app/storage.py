"""Private, bounded filesystem storage for evidence uploads."""

from __future__ import annotations

import codecs
import csv
import errno
import hashlib
import json
import multiprocessing
import os
import posixpath
import shutil
import stat
import subprocess
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from multiprocessing.connection import wait as wait_for_processes
from pathlib import Path
from threading import BoundedSemaphore, Lock
from typing import BinaryIO, Protocol
from uuid import UUID, uuid4

from backend.app.models import EvidenceScanStatus

_CHUNK_SIZE = 64 * 1024
_SCANNER_EXIT_STATUS_POLL_INTERVAL_NS = 1_000_000
_MEDIA_TYPES = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
}
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_IDENTITY_MARKER = ".buildtrace-storage.json"
_SCANNER_SLOTS = BoundedSemaphore(2)
_ACTIVE_STAGING_KEYS: set[UUID] = set()
_ACTIVE_STAGING_LOCK = Lock()
_QUARANTINED_SCANNERS: list[multiprocessing.Process] = []
_QUARANTINED_SCANNER_PATHS: set[str] = set()
_QUARANTINED_STAGES: list[object] = []
_SCANNER_GRACEFUL_STOP_SECONDS = 0.25
_SCANNER_HARD_STOP_SECONDS = 1.0
_WINDOWS_LEASE_LOCKS: dict[int, object] = {}
_WINDOWS_LEASE_LOCKS_GUARD = Lock()


class EvidenceValidationError(Exception):
    """The submitted upload violates an evidence validation rule."""


class EvidenceTooLarge(Exception):
    """An individual or aggregate evidence upload exceeds its configured bound."""


class EvidenceUnsupportedType(Exception):
    """The extension, declared media type, or signature is not accepted."""


class EvidenceStorageError(Exception):
    """Private storage could not safely complete an operation."""


class ScannerUnavailable(Exception):
    """No approved scanner is available for this application environment."""

    def __init__(self, message: str, *, termination_confirmed: bool = True) -> None:
        super().__init__(message)
        self.termination_confirmed = termination_confirmed


def scanner_path_is_quarantined(path: Path) -> bool:
    return os.path.abspath(path) in _QUARANTINED_SCANNER_PATHS


def _scanner_child(scanner: EvidenceScanner, path: str, result_pipe) -> None:
    staged_path = Path(path)
    lease_fd = -1
    stage_guard_fd = -1
    try:
        if staged_path.suffix == ".part":
            scan_lease_path = staged_path.with_suffix(".scan.lease")
            if PrivateEvidenceStorage._is_link_or_reparse(scan_lease_path):
                raise EvidenceStorageError("Scanner lease path is unsafe")
            lease_fd = _open_scanner_lease(scan_lease_path)
            _lock_os_lease(lease_fd, blocking=True)
        # Recovery takes upload lease then scan lease. If it wins first, it
        # removes the staged path and this child never reads it.
        if staged_path.suffix == ".part" and (
            PrivateEvidenceStorage._is_link_or_reparse(staged_path)
            or not staged_path.is_file()
        ):
            result_pipe.send(None)
            return
        if staged_path.suffix == ".part" and os.name == "nt":
            # A Windows handle that omits FILE_SHARE_DELETE prevents recovery
            # from unlinking the bytes even if the API worker exits abruptly.
            stage_guard_fd = _open_windows_stage_guard(staged_path)
        result = scanner.scan(Path(path))
        result_pipe.send(result.value if isinstance(result, EvidenceScanStatus) else None)
    except BaseException:
        try:
            result_pipe.send(None)
        except (BrokenPipeError, OSError):
            pass
    finally:
        if stage_guard_fd >= 0:
            os.close(stage_guard_fd)
        if lease_fd >= 0:
            _unlock_os_lease(lease_fd)
        result_pipe.close()


def _lock_os_lease(fd: int, *, blocking: bool) -> bool:
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes

        class Overlapped(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_void_p),
                ("InternalHigh", ctypes.c_void_p),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        overlapped = Overlapped()
        flags = 0x00000002 | (0 if blocking else 0x00000001)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        lock_file = kernel32.LockFileEx
        lock_file.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(Overlapped),
        ]
        lock_file.restype = wintypes.BOOL
        if not lock_file(
            msvcrt.get_osfhandle(fd), flags, 0, 1, 0, ctypes.byref(overlapped)
        ):
            error = ctypes.get_last_error()
            if not blocking and error == 33:  # ERROR_LOCK_VIOLATION
                return False
            raise OSError(error, "Unable to acquire private storage lease")
        with _WINDOWS_LEASE_LOCKS_GUARD:
            _WINDOWS_LEASE_LOCKS[fd] = overlapped
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
    return True


def _open_scanner_lease(path: Path) -> int:
    if os.name != "nt":
        return os.open(
            path,
            os.O_RDWR
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(str(path), 0xC0000000, 0, None, 3, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "Unable to protect scanner lease")
    try:
        return msvcrt.open_osfhandle(
            handle, os.O_RDWR | getattr(os, "O_BINARY", 0)
        )
    except Exception:
        kernel32.CloseHandle(handle)
        raise


def _open_windows_stage_guard(path: Path) -> int:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(str(path), 0x80000000, 0x00000001, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "Unable to protect staged evidence")
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except Exception:
        kernel32.CloseHandle(handle)
        raise


def _unlock_os_lease(fd: int) -> None:
    try:
        if os.name == "nt":
            import ctypes
            import msvcrt
            from ctypes import wintypes

            with _WINDOWS_LEASE_LOCKS_GUARD:
                overlapped = _WINDOWS_LEASE_LOCKS.pop(fd, None)
            if overlapped is not None:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                unlock_file = kernel32.UnlockFileEx
                unlock_file.argtypes = [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    ctypes.POINTER(type(overlapped)),
                ]
                unlock_file.restype = wintypes.BOOL
                if not unlock_file(
                    msvcrt.get_osfhandle(fd), 0, 1, 0, ctypes.byref(overlapped)
                ):
                    raise OSError(ctypes.get_last_error(), "Unable to release storage lease")
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _process_completed_before_deadline(
    process: multiprocessing.Process,
    deadline_ns: int,
    *,
    wait_for=None,
    monotonic_ns=None,
) -> bool:
    """Return true only when the process sentinel is observed before deadline."""
    wait_for = wait_for or wait_for_processes
    monotonic_ns = monotonic_ns or time.monotonic_ns
    remaining_ns = deadline_ns - monotonic_ns()
    if remaining_ns <= 0:
        return False
    ready = wait_for([process.sentinel], timeout=remaining_ns / 1_000_000_000)
    observed_ns = monotonic_ns()
    return process.sentinel in ready and observed_ns < deadline_ns


def _collect_process_exitcode_before_deadline(
    process: multiprocessing.Process,
    deadline_ns: int,
    *,
    monotonic_ns=None,
    wait_for=None,
    poll_interval_ns: int = _SCANNER_EXIT_STATUS_POLL_INTERVAL_NS,
) -> tuple[bool, int | None]:
    """Collect a ready child's status without extending its scan deadline.

    On POSIX, a process sentinel can become readable just before ``waitpid``
    reports the child as reapable. Check the nonblocking join after short,
    deadline-capped waits, and accept status only before the original deadline.
    """
    monotonic_ns = monotonic_ns or time.monotonic_ns
    wait_for = wait_for or time.sleep
    while True:
        process.join(0)
        exitcode = process.exitcode
        observed_ns = monotonic_ns()
        if exitcode is not None:
            return observed_ns < deadline_ns, exitcode
        remaining_ns = deadline_ns - observed_ns
        if remaining_ns <= 0:
            return False, None
        wait_for(min(poll_interval_ns, remaining_ns) / 1_000_000_000)
        if monotonic_ns() >= deadline_ns:
            return False, None


def scan_with_deadline(
    scanner: EvidenceScanner, path: Path, timeout_seconds: float
) -> EvidenceScanStatus:
    """Run one scanner in a bounded, killable process; never leave a timed-out job."""
    if isinstance(scanner, DevelopmentUnscannedScanner):
        # This explicit development mode performs no file inspection and has no
        # blocking work to isolate; avoid spawning a child for a constant result.
        return scanner.scan(path)
    if timeout_seconds <= 0 or not _SCANNER_SLOTS.acquire(blocking=False):
        raise ScannerUnavailable("Evidence scanner capacity is unavailable")
    process = None
    receive_pipe = send_pipe = None
    release_capacity = True

    def stop_process() -> bool:
        nonlocal release_capacity
        if process is None or not process.is_alive():
            return True
        try:
            process.terminate()
            process.join(_SCANNER_GRACEFUL_STOP_SECONDS)
            if process.is_alive():
                process.kill()
                process.join(_SCANNER_HARD_STOP_SECONDS)
        except (OSError, AssertionError, ValueError):
            pass
        if process.is_alive():
            # Keep the process and capacity slot pinned. The request layer also
            # retains the staging lease, so recovery cannot unlink bytes still
            # being read by this child. This is a fail-closed quarantine.
            _QUARANTINED_SCANNERS.append(process)
            _QUARANTINED_SCANNER_PATHS.add(os.path.abspath(path))
            release_capacity = False
            return False
        return True

    try:
        context = multiprocessing.get_context("spawn")
        receive_pipe, send_pipe = context.Pipe(duplex=False)
        process = context.Process(
            target=_scanner_child,
            args=(scanner, str(path), send_pipe),
            daemon=True,
        )
        process.start()
        send_pipe.close()
        send_pipe = None
        deadline_ns = time.monotonic_ns() + int(timeout_seconds * 1_000_000_000)
        if not _process_completed_before_deadline(process, deadline_ns):
            confirmed = stop_process()
            raise ScannerUnavailable(
                "Evidence scan timed out",
                termination_confirmed=confirmed,
            )
        # POSIX sentinel readiness can precede waitpid status availability.
        # Collect without blocking and within the same authoritative deadline.
        collected, exitcode = _collect_process_exitcode_before_deadline(
            process, deadline_ns
        )
        if not collected:
            confirmed = stop_process()
            raise ScannerUnavailable(
                "Evidence scan timed out", termination_confirmed=confirmed
            )
        if exitcode != 0 or not receive_pipe.poll():
            raise ScannerUnavailable("Evidence scanner failed")
        value = receive_pipe.recv()
        try:
            return EvidenceScanStatus(value)
        except (TypeError, ValueError) as exc:
            raise ScannerUnavailable("Evidence scanner returned an invalid result") from exc
    except ScannerUnavailable:
        raise
    except Exception as exc:
        confirmed = stop_process()
        raise ScannerUnavailable(
            "Evidence scanner failed", termination_confirmed=confirmed
        ) from exc
    finally:
        for pipe in (receive_pipe, send_pipe):
            if pipe is not None:
                pipe.close()
        if release_capacity and process is not None and not process.is_alive():
            try:
                process.close()
            except (OSError, ValueError):
                pass
        if release_capacity:
            _SCANNER_SLOTS.release()


class EvidenceScanner(Protocol):
    """A scanner runs in a killable child process and must not spawn child jobs."""

    def scan(self, path: Path) -> EvidenceScanStatus: ...


class DevelopmentUnscannedScanner:
    """Explicit development mode; this scanner never claims a file is clean."""

    def scan(self, path: Path) -> EvidenceScanStatus:
        del path
        return EvidenceScanStatus.NOT_SCANNED


def scanner_for_environment(
    app_environment: str,
    configured_scanner: EvidenceScanner | None = None,
    *,
    mode: str = "disabled",
) -> EvidenceScanner:
    if (
        configured_scanner is not None
        and (app_environment != "production" or mode == "configured")
    ):
        return configured_scanner
    if app_environment == "development" and mode == "development_unscanned":
        return DevelopmentUnscannedScanner()
    raise ScannerUnavailable("Evidence scanning is not configured")


@dataclass(slots=True)
class StagedEvidenceFile:
    storage_key: UUID
    original_filename: str
    media_type: str
    byte_size: int
    sha256: str
    scan_status: EvidenceScanStatus
    _lease_fd: int = field(repr=False)
    _promoted: bool = field(default=False, repr=False)
    _closed: bool = field(default=False, repr=False)


def sanitize_filename(filename: str) -> str:
    """Return a safe display basename; never use it as a storage path."""
    basename = posixpath.basename(filename.replace("\\", "/"))
    basename = "".join(
        "_" if unicodedata.category(char) in {"Cc", "Cf"} else char
        for char in basename
    ).strip(" .")
    if basename in {"", ".", ".."}:
        basename = "attachment"
    if len(basename) > 255:
        stem, extension = os.path.splitext(basename)
        basename = stem[: max(1, 255 - len(extension))] + extension[:254]
    return basename


def _validate_display_filename(filename: str) -> tuple[str, str]:
    display_name = sanitize_filename(filename)
    extension = Path(display_name).suffix.lower()
    media_type = _MEDIA_TYPES.get(extension)
    if media_type is None:
        raise EvidenceUnsupportedType("Unsupported evidence file extension")
    return display_name, media_type


def _validate_text_bytes(decoder, chunk: bytes) -> None:
    try:
        decoded = decoder.decode(chunk, final=False)
    except UnicodeDecodeError as exc:
        raise EvidenceValidationError("TXT attachments must be valid UTF-8 text") from exc
    if any(
        unicodedata.category(char) == "Cc" and char not in "\t\n\r"
        for char in decoded
    ):
        raise EvidenceValidationError("TXT attachments cannot contain binary control bytes")


class PrivateEvidenceStorage:
    """Opaque-key file store with staging leases and conservative orphan cleanup."""

    def __init__(self, root: Path | str, expected_identity: UUID) -> None:
        self.root = self._validated_candidate(root)
        self._assert_private_location()
        marker = self.root / _IDENTITY_MARKER
        if self._is_link_or_reparse(marker):
            raise EvidenceStorageError("Evidence storage marker cannot be a link")
        try:
            marker_data = json.loads(marker.read_text(encoding="utf-8"))
            marker_identity = UUID(marker_data["identity"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise EvidenceStorageError("Evidence storage identity is unavailable") from exc
        if marker_identity != expected_identity or marker_data.get("version") != 1:
            raise EvidenceStorageError("Evidence storage does not match the configured database")
        self.staging_root = self.root / ".staging"
        self.objects_root = self.root / "objects"
        self._validate_initialized_layout()
        self._secure_verified_tree()

    @classmethod
    def initialize_root(cls, root: Path | str, identity: UUID) -> None:
        """Create a marker only for a new/empty root or a matching partial install."""
        candidate = cls._validated_candidate(root)
        cls._assert_candidate_location(candidate)
        try:
            candidate.mkdir(mode=0o700, parents=True, exist_ok=True)
            if cls._is_link_or_reparse(candidate) or not candidate.is_dir():
                raise EvidenceStorageError("Evidence storage root is not a safe directory")
            # An existing tree is never modified until ownership is verified.
            cls._verify_directory_owner(candidate)
            marker = candidate / _IDENTITY_MARKER
            if marker.exists():
                if cls._is_link_or_reparse(marker):
                    raise EvidenceStorageError("Evidence storage marker cannot be a link")
                cls._verify_directory_owner(marker)
                try:
                    content = json.loads(marker.read_text(encoding="utf-8"))
                    if content != {"version": 1, "identity": str(identity)}:
                        raise EvidenceStorageError("Evidence storage identity mismatch")
                except (OSError, ValueError, TypeError) as exc:
                    raise EvidenceStorageError("Evidence storage marker is invalid") from exc
                if {entry.name for entry in candidate.iterdir()} - {
                    _IDENTITY_MARKER,
                    ".staging",
                    "objects",
                }:
                    raise EvidenceStorageError("Storage root contains unrecognized entries")
            else:
                allowed = {".staging", "objects"}
                unexpected = {entry.name for entry in candidate.iterdir()} - allowed
                if unexpected:
                    raise EvidenceStorageError(
                        "Refusing to initialize a nonempty unrecognized storage directory"
                    )
                for name in allowed:
                    existing = candidate / name
                    if existing.exists() and (
                        cls._is_link_or_reparse(existing) or not existing.is_dir()
                    ):
                        raise EvidenceStorageError("Evidence storage layout is unsafe")
                    if existing.exists():
                        cls._verify_directory_owner(existing)
                    if existing.exists() and any(existing.iterdir()):
                        raise EvidenceStorageError(
                            "Refusing to adopt evidence files without a storage identity"
                        )
                descriptor = os.open(
                    marker,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                    0o600,
                )
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    json.dump({"version": 1, "identity": str(identity)}, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
            for name in (".staging", "objects"):
                (candidate / name).mkdir(mode=0o700, exist_ok=True)
            cls._validate_layout(candidate)
            verified_paths = (
                candidate,
                marker,
                candidate / ".staging",
                candidate / "objects",
                *(candidate / ".staging").iterdir(),
                *(candidate / "objects").iterdir(),
            )
            # Check every pre-existing and newly-created object before applying
            # ACLs or modes. Never recursively secure an unverified tree.
            for path in verified_paths:
                cls._verify_directory_owner(path)
            if os.name != "nt":
                candidate.chmod(0o700)
                marker.chmod(0o600)
                (candidate / ".staging").chmod(0o700)
                (candidate / "objects").chmod(0o700)
            else:
                for path in verified_paths:
                    cls._secure_windows_path(path)
        except EvidenceStorageError:
            raise
        except OSError as exc:
            raise EvidenceStorageError("Unable to initialize private evidence storage") from exc

    @classmethod
    def validate_initialization_root(cls, root: Path | str) -> None:
        """Reject existing data before creating a database identity or marker."""
        candidate = cls._validated_candidate(root)
        cls._assert_candidate_location(candidate)
        if not candidate.exists():
            return
        if cls._is_link_or_reparse(candidate) or not candidate.is_dir():
            raise EvidenceStorageError("Evidence storage root is not a safe directory")
        cls._verify_directory_owner(candidate)
        entries = {entry.name for entry in candidate.iterdir()}
        if _IDENTITY_MARKER in entries:
            raise EvidenceStorageError("A storage identity marker already exists")
        if entries - {".staging", "objects"}:
            raise EvidenceStorageError("Refusing to initialize a nonempty unrecognized directory")
        for name in entries:
            path = candidate / name
            if cls._is_link_or_reparse(path) or not path.is_dir() or any(path.iterdir()):
                raise EvidenceStorageError("Refusing to adopt existing storage contents")
            cls._verify_directory_owner(path)

    @classmethod
    def _validated_candidate(cls, root: Path | str) -> Path:
        candidate = Path(os.path.expandvars(str(root))).expanduser().absolute()
        for component in (candidate, *candidate.parents):
            if component.exists() and cls._is_link_or_reparse(component):
                raise EvidenceStorageError("Evidence storage path cannot traverse a link")
        resolved = candidate.resolve(strict=False)
        if os.name != "nt":
            parent = resolved.parent
            while not parent.exists() and parent != parent.parent:
                parent = parent.parent
            for component in (parent, *parent.parents):
                mode = component.stat(follow_symlinks=False).st_mode
                shared_write = mode & (stat.S_IWGRP | stat.S_IWOTH)
                sticky = mode & stat.S_ISVTX
                if shared_write and not sticky:
                    raise EvidenceStorageError(
                        "Evidence storage has a parent directory writable by other users"
                    )
        return resolved

    @staticmethod
    def _is_link_or_reparse(path: Path) -> bool:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        attributes = getattr(info, "st_file_attributes", 0)
        return stat.S_ISLNK(info.st_mode) or bool(attributes & _REPARSE_POINT)

    def _assert_private_location(self) -> None:
        self._assert_candidate_location(self.root)

    @staticmethod
    def _assert_candidate_location(root: Path) -> None:
        repository_root = Path(__file__).resolve().parents[2]
        home = Path.home().resolve()
        protected = (
            repository_root,
            repository_root / "backend",
            repository_root / "frontend",
            repository_root / "backend" / "static",
            repository_root / "backend" / "app",
            repository_root / "backend" / "app" / "static",
        )
        if root == Path(root.anchor) or root == home or root in home.parents:
            raise EvidenceStorageError("Evidence storage must be a dedicated private directory")
        for protected_path in protected:
            try:
                root.relative_to(protected_path)
                raise EvidenceStorageError(
                    "Evidence storage cannot be inside application or public directories"
                )
            except ValueError:
                pass
            try:
                protected_path.relative_to(root)
            except ValueError:
                continue
            raise EvidenceStorageError("Evidence storage cannot contain application directories")

    def _validate_initialized_layout(self) -> None:
        self._validate_layout(self.root)

    @classmethod
    def _validate_layout(cls, root: Path) -> None:
        if cls._is_link_or_reparse(root) or not root.is_dir():
            raise EvidenceStorageError("Evidence storage root is not safe")
        expected = {_IDENTITY_MARKER, ".staging", "objects"}
        if {entry.name for entry in root.iterdir()} != expected:
            raise EvidenceStorageError("Evidence storage layout contains unrecognized entries")
        directories = (root / ".staging", root / "objects")
        for directory in directories:
            if cls._is_link_or_reparse(directory) or not directory.is_dir():
                raise EvidenceStorageError("Evidence storage directory is not safe")
        marker = root / _IDENTITY_MARKER
        if cls._is_link_or_reparse(marker) or not marker.is_file():
            raise EvidenceStorageError("Evidence storage marker is not a safe file")
        for directory in directories:
            for entry in directory.iterdir():
                if cls._is_link_or_reparse(entry):
                    raise EvidenceStorageError("Evidence storage cannot contain links")
                valid_name = False
                try:
                    stem = entry.name.removesuffix(".scan.lease")
                    UUID(stem.removesuffix(".part").removesuffix(".lease"))
                    valid_name = True
                except ValueError:
                    pass
                if not valid_name or not entry.is_file():
                    raise EvidenceStorageError("Evidence storage contains an unrecognized object")

    def _secure_verified_tree(self) -> None:
        if os.name == "nt":
            for path in (
                self.root,
                self.root / _IDENTITY_MARKER,
                self.staging_root,
                self.objects_root,
                *self.staging_root.iterdir(),
                *self.objects_root.iterdir(),
            ):
                self._verify_directory_owner(path)
                self._secure_windows_path(path)
            return
        for path in (
            self.root,
            self.root / _IDENTITY_MARKER,
            self.staging_root,
            self.objects_root,
            *self.staging_root.iterdir(),
            *self.objects_root.iterdir(),
        ):
            self._verify_directory_owner(path)
            if path.is_dir():
                path.chmod(0o700)
            elif path.name.endswith((".part", ".lease")) or path.parent == self.objects_root:
                path.chmod(0o600)

    @staticmethod
    def _verify_directory_owner(path: Path) -> None:
        if PrivateEvidenceStorage._is_link_or_reparse(path):
            raise EvidenceStorageError("Evidence storage cannot contain links")
        try:
            if os.name != "nt":
                PrivateEvidenceStorage._verify_posix_directory_owner(path)
                return
            PrivateEvidenceStorage._verify_windows_directory_owner(path)
        except EvidenceStorageError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise EvidenceStorageError(
                "Unable to verify evidence storage ownership"
            ) from exc

    @staticmethod
    def _verify_posix_directory_owner(path: Path) -> None:
        if path.stat(follow_symlinks=False).st_uid != os.getuid():
            raise EvidenceStorageError("Evidence storage is owned by another account")

    @staticmethod
    def _verify_windows_directory_owner(path: Path) -> None:
        owner_sid = PrivateEvidenceStorage._windows_owner_sid(path)
        current_sid = PrivateEvidenceStorage._windows_current_sid()
        if owner_sid != current_sid:
            raise EvidenceStorageError("Evidence storage is owned by another account")

    @staticmethod
    def _windows_current_sid() -> str:
        whoami = shutil.which("whoami")
        if whoami is None:
            raise RuntimeError("Current Windows identity is unavailable")
        result = subprocess.run(
            [whoami, "/user", "/fo", "csv", "/nh"],
            check=True,
            capture_output=True,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        sid = next(csv.reader(result.splitlines()))[-1]
        if not sid.startswith("S-"):
            raise ValueError("Current Windows SID is invalid")
        return sid

    @staticmethod
    def _windows_owner_sid(path: Path) -> str:
        import ctypes

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        owner = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        get_info = advapi.GetNamedSecurityInfoW
        get_info.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        get_info.restype = ctypes.c_uint32
        result = get_info(
            str(path),
            1,
            1,
            ctypes.byref(owner),
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if result:
            raise ctypes.WinError(result)
        try:
            sid_text = ctypes.c_wchar_p()
            convert = advapi.ConvertSidToStringSidW
            convert.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
            convert.restype = ctypes.c_int
            if not convert(owner, ctypes.byref(sid_text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return sid_text.value
            finally:
                kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        finally:
            kernel.LocalFree(descriptor)

    @staticmethod
    def _secure_windows_path(path: Path) -> None:
        icacls = shutil.which("icacls")
        whoami = shutil.which("whoami")
        if icacls is None or whoami is None:
            raise EvidenceStorageError("Unable to set private evidence storage permissions")
        try:
            identity = subprocess.run(
                [whoami, "/user", "/fo", "csv", "/nh"],
                check=True,
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
            row = next(csv.reader(identity.splitlines()))
            sid = row[-1]
            if not sid.startswith("S-"):
                raise ValueError("Current Windows user SID was not available")
            if PrivateEvidenceStorage._is_link_or_reparse(path):
                raise EvidenceStorageError("Evidence storage cannot contain links")
            rights = "(OI)(CI)F" if path.is_dir() else "F"
            subprocess.run(
                [icacls, str(path), "/inheritance:r", "/grant:r", f"*{sid}:{rights}"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            raise EvidenceStorageError(
                "Unable to set private evidence storage permissions"
            ) from exc

    @staticmethod
    def _lock_lease(fd: int, *, blocking: bool) -> bool:
        try:
            return _lock_os_lease(fd, blocking=blocking)
        except OSError as exc:
            if not blocking and exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                return False
            raise

    @staticmethod
    def _unlock_lease(fd: int) -> None:
        try:
            _unlock_os_lease(fd)
        except OSError:
            pass

    def _lease_path(self, key: UUID) -> Path:
        return self.staging_root / f"{key}.lease"

    def _scanner_lease_path(self, key: UUID) -> Path:
        return self.staging_root / f"{key}.scan.lease"

    def _staging_path(self, key: UUID) -> Path:
        return self.staging_root / f"{key}.part"

    def _object_path(self, key: UUID) -> Path:
        if not isinstance(key, UUID):
            raise EvidenceStorageError("Invalid evidence storage key")
        return self.objects_root / str(key)

    def stage_upload(
        self,
        source: BinaryIO,
        filename: str,
        declared_media_type: str | None,
        *,
        max_bytes: int,
    ) -> StagedEvidenceFile:
        display_name, expected_media_type = _validate_display_filename(filename)
        declared_media_type = (declared_media_type or "").split(";", 1)[0].strip().lower()
        if declared_media_type != expected_media_type:
            raise EvidenceUnsupportedType("Evidence file type does not match its extension")
        if max_bytes <= 0:
            raise EvidenceStorageError("Evidence size limit is not configured")

        key = uuid4()
        lease_path = self._lease_path(key)
        scanner_lease_path = self._scanner_lease_path(key)
        staged_path = self._staging_path(key)
        lease_fd = -1
        staged_fd = -1
        try:
            source.seek(0)
            lease_fd = os.open(
                lease_path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0),
                0o600,
            )
            os.write(lease_fd, b"0")
            self._lock_lease(lease_fd, blocking=True)
            scan_fd = os.open(
                scanner_lease_path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0),
                0o600,
            )
            try:
                os.write(scan_fd, b"0")
            finally:
                os.close(scan_fd)
            staged_fd = os.open(
                staged_path,
                os.O_CREAT
                | os.O_EXCL
                | os.O_WRONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            digest = hashlib.sha256()
            prefix = bytearray()
            suffix = bytearray()
            decoder = (
                codecs.getincrementaldecoder("utf-8")("strict")
                if expected_media_type == "text/plain"
                else None
            )
            byte_size = 0
            with os.fdopen(staged_fd, "wb") as staged:
                staged_fd = -1
                while True:
                    chunk = source.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    if not isinstance(chunk, bytes):
                        raise EvidenceValidationError("Evidence attachment must be binary data")
                    byte_size += len(chunk)
                    if byte_size > max_bytes:
                        raise EvidenceTooLarge(
                            "Evidence file exceeds the configured size limit"
                        )
                    digest.update(chunk)
                    if len(prefix) < 8:
                        prefix.extend(chunk[: 8 - len(prefix)])
                    suffix.extend(chunk)
                    if len(suffix) > 3:
                        del suffix[:-3]
                    if decoder is not None:
                        _validate_text_bytes(decoder, chunk)
                    staged.write(chunk)
                if decoder is not None:
                    _validate_text_bytes(decoder, b"")
                if byte_size == 0:
                    raise EvidenceValidationError("Empty evidence attachments are not allowed")
                self._validate_signature(expected_media_type, bytes(prefix), bytes(suffix))
                staged.flush()
                os.fsync(staged.fileno())
            os.chmod(staged_path, 0o600)
            with _ACTIVE_STAGING_LOCK:
                _ACTIVE_STAGING_KEYS.add(key)
            return StagedEvidenceFile(
                storage_key=key,
                original_filename=display_name,
                media_type=expected_media_type,
                byte_size=byte_size,
                sha256=digest.hexdigest(),
                scan_status=EvidenceScanStatus.NOT_SCANNED,
                _lease_fd=lease_fd,
            )
        except (EvidenceValidationError, EvidenceTooLarge, EvidenceUnsupportedType):
            self._remove_unreturned_stage(key, staged_fd, lease_fd)
            scanner_lease_path.unlink(missing_ok=True)
            raise
        except OSError as exc:
            self._remove_unreturned_stage(key, staged_fd, lease_fd)
            scanner_lease_path.unlink(missing_ok=True)
            raise EvidenceStorageError("Unable to stage evidence attachment") from exc
        except Exception as exc:
            self._remove_unreturned_stage(key, staged_fd, lease_fd)
            scanner_lease_path.unlink(missing_ok=True)
            raise EvidenceStorageError("Unable to stage evidence attachment") from exc

    @staticmethod
    def _validate_signature(media_type: str, prefix: bytes, suffix: bytes) -> None:
        if media_type == "application/pdf" and not prefix.startswith(b"%PDF-"):
            raise EvidenceUnsupportedType("PDF file signature is invalid")
        if media_type == "image/png" and not prefix.startswith(b"\x89PNG\r\n\x1a\n"):
            raise EvidenceUnsupportedType("PNG file signature is invalid")
        if media_type == "image/jpeg" and not prefix.startswith(b"\xff\xd8\xff"):
            raise EvidenceUnsupportedType("JPEG file signature is invalid")
        if media_type == "image/jpeg" and not suffix.endswith(b"\xff\xd9"):
            raise EvidenceUnsupportedType("JPEG file is incomplete")

    def _remove_unreturned_stage(self, key: UUID, staged_fd: int, lease_fd: int) -> None:
        if staged_fd >= 0:
            os.close(staged_fd)
        staged_path = self._staging_path(key)
        try:
            if staged_path.exists() and not self._is_link_or_reparse(staged_path):
                staged_path.unlink()
        except OSError:
            pass
        if lease_fd >= 0:
            self._unlock_lease(lease_fd)
        try:
            self._lease_path(key).unlink(missing_ok=True)
        except OSError:
            pass

    def promote(self, staged: StagedEvidenceFile) -> None:
        if staged._closed or staged._promoted:
            raise EvidenceStorageError("Staged evidence file is no longer promotable")
        source = self._staging_path(staged.storage_key)
        destination = self._object_path(staged.storage_key)
        try:
            if self._is_link_or_reparse(source) or not source.is_file():
                raise EvidenceStorageError("Staged evidence file is unavailable")
            os.link(source, destination, follow_symlinks=False)
            staged._promoted = True
            os.chmod(destination, 0o600)
            source.unlink()
            self._fsync_directory(self.objects_root)
        except EvidenceStorageError:
            raise
        except OSError as exc:
            raise EvidenceStorageError("Unable to promote evidence attachment") from exc

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        if os.name == "nt":
            return
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _touch_private_path(path: Path) -> None:
        if os.name == "nt":
            os.utime(path, None)
        else:
            os.utime(path, None, follow_symlinks=False)

    def discard(self, staged: StagedEvidenceFile) -> None:
        if staged._closed:
            return
        if scanner_path_is_quarantined(self._staging_path(staged.storage_key)):
            self.retain_quarantined_stage(staged)
            raise EvidenceStorageError("Evidence file is retained for scanner safety")
        paths = [self._staging_path(staged.storage_key)]
        if staged._promoted:
            paths.append(self._object_path(staged.storage_key))
        scanner_lease = self._scanner_lease_path(staged.storage_key)
        scanner_fd = self._try_lock_existing_lease(scanner_lease)
        if scanner_fd is False:
            self.retain_quarantined_stage(staged)
            raise EvidenceStorageError("Evidence file is retained for scanner safety")
        if type(scanner_fd) is int:
            self._unlock_lease(scanner_fd)
        try:
            for path in paths:
                if path.exists() and self._is_link_or_reparse(path):
                    raise EvidenceStorageError("Refusing to remove an unsafe evidence path")
            for path in paths:
                path.unlink(missing_ok=True)
            scanner_lease.unlink(missing_ok=True)
            self._unlock_lease(staged._lease_fd)
            staged._closed = True
            self._lease_path(staged.storage_key).unlink(missing_ok=True)
        except EvidenceStorageError:
            raise
        except OSError as exc:
            raise EvidenceStorageError("Unable to clean up staged evidence") from exc
        finally:
            # Always close the request's descriptor after a confirmed scanner
            # exit. If unlink failed, leave the lease path and bytes for recovery.
            if not staged._closed:
                self._unlock_lease(staged._lease_fd)
                staged._closed = True
            with _ACTIVE_STAGING_LOCK:
                _ACTIVE_STAGING_KEYS.discard(staged.storage_key)

    @staticmethod
    def retain_quarantined_stage(staged: StagedEvidenceFile) -> None:
        """Keep the active lease and staged bytes while an unconfirmed child may read them."""
        if staged not in _QUARANTINED_STAGES:
            _QUARANTINED_STAGES.append(staged)

    def finalize_commit(self, staged: StagedEvidenceFile) -> None:
        """Release the live lease after the database commit succeeded."""
        if staged._closed:
            return
        staged._closed = True
        with _ACTIVE_STAGING_LOCK:
            _ACTIVE_STAGING_KEYS.discard(staged.storage_key)
        try:
            self._unlock_lease(staged._lease_fd)
        except OSError:
            # The database reference is committed; a stale lease only delays cleanup.
            pass
        try:
            self._lease_path(staged.storage_key).unlink(missing_ok=True)
        except OSError:
            # The database reference is committed, so a stale lease is safe.
            pass
        try:
            self._scanner_lease_path(staged.storage_key).unlink(missing_ok=True)
        except OSError:
            # Recovery can remove the idle marker after its grace period.
            pass

    def defer_ambiguous_commit(self, staged: StagedEvidenceFile) -> None:
        """Keep promoted bytes for grace-period reconciliation after uncertain commit."""
        if staged._closed:
            return
        if staged._promoted:
            path = self._object_path(staged.storage_key)
            try:
                self._touch_private_path(path)
                self._touch_private_path(self._lease_path(staged.storage_key))
            except OSError:
                pass
        staged._closed = True
        with _ACTIVE_STAGING_LOCK:
            _ACTIVE_STAGING_KEYS.discard(staged.storage_key)
        try:
            self._unlock_lease(staged._lease_fd)
        except OSError:
            pass

    def open_object(self, key: UUID) -> BinaryIO:
        path = self._object_path(key)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            if self._is_link_or_reparse(path):
                raise EvidenceStorageError("Evidence object is unavailable")
            if os.name == "nt":
                descriptor = self._open_windows_no_follow(path)
            else:
                descriptor = os.open(path, flags)
            opened_info = os.fstat(descriptor)
            current_info = path.lstat()
            if (
                not stat.S_ISREG(opened_info.st_mode)
                or self._is_link_or_reparse(path)
                or (opened_info.st_dev, opened_info.st_ino)
                != (current_info.st_dev, current_info.st_ino)
            ):
                os.close(descriptor)
                raise EvidenceStorageError("Evidence object is unavailable")
            return os.fdopen(descriptor, "rb")
        except EvidenceStorageError:
            raise
        except OSError as exc:
            raise EvidenceStorageError("Evidence object is unavailable") from exc

    @staticmethod
    def _open_windows_no_follow(path: Path) -> int:
        import ctypes
        import msvcrt

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        create_file.restype = ctypes.c_void_p
        handle = create_file(
            str(path),
            0x80000000,  # GENERIC_READ
            0x00000001,  # FILE_SHARE_READ only
            None,
            3,  # OPEN_EXISTING
            0x00200000,  # FILE_FLAG_OPEN_REPARSE_POINT
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except Exception:
            kernel32.CloseHandle(handle)
            raise

    def cleanup_orphans(
        self,
        is_referenced: Callable[[UUID], bool],
        *,
        grace_seconds: int,
        now: float | None = None,
    ) -> dict[str, int]:
        """Remove stale unreferenced files only after obtaining their lease."""
        if grace_seconds <= 0:
            raise ValueError("Orphan cleanup grace period must be positive")
        current_time = now if now is not None else time.time()
        cutoff = current_time - grace_seconds
        removed_staging = 0
        removed_objects = 0

        for part_path in self.staging_root.glob("*.part"):
            try:
                key = UUID(part_path.stem)
                if os.name == "nt":
                    with _ACTIVE_STAGING_LOCK:
                        if key in _ACTIVE_STAGING_KEYS:
                            continue
                if part_path.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
                lease_fd = self._try_lock_existing_lease(self._lease_path(key))
                if type(lease_fd) is not int:
                    continue
                scan_lease_path = self._scanner_lease_path(key)
                scan_fd = self._try_lock_existing_lease(scan_lease_path)
                if type(scan_fd) is not int:
                    self._release_cleanup_lease(lease_fd, self._lease_path(key), unlink=False)
                    continue
                removed = False
                try:
                    part_path.unlink(missing_ok=True)
                    removed = True
                finally:
                    self._release_cleanup_lease(scan_fd, scan_lease_path, unlink=removed)
                    self._release_cleanup_lease(lease_fd, self._lease_path(key))
                if removed:
                    removed_staging += 1
            except (OSError, ValueError):
                continue

        for object_path in self.objects_root.iterdir():
            if object_path.name.endswith(".lease"):
                continue
            try:
                key = UUID(object_path.name)
                if object_path.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
                lease_path = self._lease_path(key)
                lease_fd = self._try_lock_existing_lease(lease_path)
                if lease_fd is False:
                    continue
                try:
                    # Submission code holds this same lease from staging through
                    # commit/finalization. Query PostgreSQL only after acquiring it.
                    if is_referenced(key):
                        continue
                    if self._is_link_or_reparse(object_path):
                        continue
                    object_path.unlink(missing_ok=True)
                    removed_objects += 1
                finally:
                    self._release_cleanup_lease(lease_fd, lease_path)
            except (OSError, ValueError):
                continue

        for lease_path in self.staging_root.glob("*.lease"):
            if lease_path.name.endswith(".scan.lease"):
                continue
            try:
                key = UUID(lease_path.stem)
                if self._staging_path(key).exists():
                    continue
                if lease_path.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
                lease_fd = self._try_lock_existing_lease(lease_path)
                if lease_fd is False:
                    continue
                self._release_cleanup_lease(lease_fd, lease_path)
            except (OSError, ValueError):
                continue

        for lease_path in self.staging_root.glob("*.scan.lease"):
            try:
                key = UUID(lease_path.name.removesuffix(".scan.lease"))
                if self._staging_path(key).exists():
                    continue
                if lease_path.stat(follow_symlinks=False).st_mtime > cutoff:
                    continue
                lease_fd = self._try_lock_existing_lease(lease_path)
                if type(lease_fd) is int:
                    self._release_cleanup_lease(lease_fd, lease_path)
            except (OSError, ValueError):
                continue

        return {"staging_removed": removed_staging, "objects_removed": removed_objects}

    def _try_lock_existing_lease(self, path: Path) -> int | None | bool:
        if not path.exists():
            return None
        if self._is_link_or_reparse(path):
            return False
        try:
            fd = os.open(
                path,
                os.O_RDWR
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            return None
        except OSError:
            # A Windows scanner may deny all sharing on its lease handle. Treat
            # that as active protection, just like a conflicting byte-range lock.
            return False
        try:
            if not self._lock_lease(fd, blocking=False):
                os.close(fd)
                return False
            return fd
        except OSError:
            os.close(fd)
            return False

    def _release_cleanup_lease(
        self, fd: int | None | bool, lease_path: Path, *, unlink: bool = True
    ) -> None:
        if type(fd) is int:
            self._unlock_lease(fd)
        if not unlink:
            return
        try:
            lease_path.unlink(missing_ok=True)
        except OSError:
            pass


@lru_cache(maxsize=8)
def get_private_evidence_storage(
    root: str | Path, expected_identity: UUID
) -> PrivateEvidenceStorage:
    """Reuse the permission-checked adapter for a verified database/storage pair."""
    return PrivateEvidenceStorage(root, expected_identity)
