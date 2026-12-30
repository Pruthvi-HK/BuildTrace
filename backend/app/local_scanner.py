"""Local clamd adapter for the existing contained evidence scanner child."""

import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from backend.app.models import EvidenceScanStatus
from backend.app.storage import ScannerUnavailable

_RESPONSE_LIMIT = 4096
_CHUNK_SIZE = 65536


def _response(connection: socket.socket, timeout: float) -> bytes:
    deadline = monotonic() + timeout
    result = bytearray()
    while len(result) < _RESPONSE_LIMIT:
        remaining = deadline - monotonic()
        if remaining <= 0:
            break
        connection.settimeout(remaining)
        chunk = connection.recv(min(1024, _RESPONSE_LIMIT - len(result)))
        if not chunk:
            break
        result.extend(chunk)
        if b"\x00" in result:
            message, _, trailing = result.partition(b"\x00")
            if not trailing:
                return bytes(message)
            break
    raise ScannerUnavailable("Invalid scanner response")


@dataclass(frozen=True, slots=True)
class LocalClamdScanner:
    socket_path: Path
    timeout: float

    def _connect(self) -> socket.socket:
        if not hasattr(socket, "AF_UNIX"):
            raise ScannerUnavailable("Local scanner transport is unavailable")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self.timeout)
            connection.connect(str(self.socket_path))
        except OSError:
            connection.close()
            raise ScannerUnavailable("Local scanner is unavailable") from None
        return connection

    def check_ready(self) -> None:
        try:
            with self._connect() as connection:
                connection.sendall(b"zPING\x00")
                if _response(connection, self.timeout) != b"PONG":
                    raise ScannerUnavailable("Local scanner readiness failed")
        except OSError:
            raise ScannerUnavailable("Local scanner readiness failed") from None

    def scan(self, path: Path) -> EvidenceScanStatus:
        try:
            with self._connect() as connection, path.open("rb") as evidence:
                connection.sendall(b"zINSTREAM\x00")
                while chunk := evidence.read(_CHUNK_SIZE):
                    connection.sendall(struct.pack("!I", len(chunk)))
                    connection.sendall(chunk)
                connection.sendall(b"\x00" * 4)
                verdict = _response(connection, self.timeout)
        except OSError:
            raise ScannerUnavailable("Local scanner failed") from None
        if verdict == b"stream: OK":
            return EvidenceScanStatus.CLEAN
        # The application rejects every result other than a definite clean verdict.
        raise ScannerUnavailable("Local scanner did not approve the attachment")
