import json
import subprocess
import sys
from pathlib import Path

from .probe import target


def run(url: str) -> dict:
    """Invoke only the installed interpreter and fixed module; no shell or inherited secrets."""
    child = subprocess.run(
        [sys.executable, "-m", "webcheck.worker"],
        input=target(url),
        env={},
        cwd=Path(__file__).resolve().parent.parent,
        timeout=22,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=True,
    )
    return json.loads(child.stdout)
