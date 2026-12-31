"""Synthetic clamd protocol peer for isolated container acceptance."""

import os
import socketserver
import struct
from pathlib import Path


class Scanner(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        command = self.rfile.read(1)
        while command and not command.endswith(b"\0") and len(command) < 16:
            command += self.rfile.read(1)
        if command == b"zPING\0":
            self.wfile.write(b"PONG\0")
        elif command == b"zINSTREAM\0":
            remaining = 2 * 1024 * 1024
            while True:
                size = struct.unpack("!I", self.rfile.read(4))[0]
                if size == 0:
                    self.wfile.write(b"stream: OK\0")
                    break
                remaining -= size
                if remaining < 0 or len(self.rfile.read(size)) != size:
                    return


if __name__ == "__main__":
    path = Path("/scanner/clamd.sock")
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(path), Scanner) as server:
        os.chown(path, 10001, 10001)
        path.chmod(0o660)
        server.serve_forever()
