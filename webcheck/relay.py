"""Single-request Unix socket bridge; no TCP listener, DB access or web imports."""

import json
import os
import socket
import socketserver
import subprocess
from pathlib import Path

from .probe import target
from .supervisor import run

MAX = 1024 * 1024


def dispatch(path: str, url: str, allow_local: bool = False) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(27)
        client.connect(path)
        payload = target(url, allow_local=allow_local)
        if allow_local:
            payload = "local " + payload
        client.sendall(payload.encode("ascii") + b"\n")
        with client.makefile("rb") as stream:
            raw = stream.readline(MAX + 1)
    if raw == b"timeout\n":
        raise subprocess.TimeoutExpired("assessment", 22)
    if len(raw) > MAX:
        raise ValueError("Oversize result")
    data = json.loads(raw)
    if (
        not isinstance(data, dict)
        or data.get("url") != url
        or not isinstance(data.get("checks"), list)
        or "score" not in data
    ):
        raise ValueError("Invalid report")
    return data


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            line = self.rfile.readline(2056)
            if not line.endswith(b"\n"):
                return
            text = line[:-1].decode("ascii")
            allow_local = text.startswith("local ")
            if allow_local:
                text = text[len("local ") :]
            result = run(target(text, allow_local=allow_local), allow_local=allow_local)
            self.wfile.write(json.dumps(result).encode() + b"\n")
        except subprocess.TimeoutExpired:
            self.wfile.write(b"timeout\n")
        except (OSError, ValueError, subprocess.SubprocessError):
            return


if __name__ == "__main__":
    path = Path("/ipc/review.sock")
    os.umask(0o007)
    if path.is_socket():
        path.unlink()
    with socketserver.UnixStreamServer(str(path), Handler) as server:
        server.serve_forever()
