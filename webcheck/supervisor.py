import json
import subprocess
import sys
from pathlib import Path

from .probe import target


def run(url: str, allow_local: bool = False) -> dict:
    """Invoke only the installed interpreter and fixed module; no shell or inherited secrets.

    ``allow_local`` is forwarded to the child as an explicit "local " prefix
    on the stdin line; without it the child applies the public-only policy.
    """
    payload = target(url, allow_local=allow_local)
    if allow_local:
        payload = "local " + payload
    child = subprocess.run(
        [sys.executable, "-m", "webcheck.worker"],
        input=payload,
        env={},
        cwd=Path(__file__).resolve().parent.parent,
        timeout=22,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=True,
    )
    return json.loads(child.stdout)
