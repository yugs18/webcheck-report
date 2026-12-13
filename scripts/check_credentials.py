"""Accept only two fingerprinted public TLS fixtures. Never print matched values."""

import hashlib
import json
import sys
from pathlib import Path

fixtures = {
    "tests/fixtures/server.key": "31538dc4d5c9b3fcd04e0a3e5152dc03041b3a1d8167467b64e140ec6ed8f922",  # pragma: allowlist secret -- public SHA256 checksum
    "tests/fixtures/wrong-server.key": "2d1362509de82219aea11e7a9bde86695d531d1ad163730e00026d8fc084b6fd",  # pragma: allowlist secret -- public SHA256 checksum
}
found = json.load(sys.stdin)["results"]
for name, expected in fixtures.items():
    if hashlib.sha256(Path(name).read_bytes()).hexdigest() != expected:
        sys.exit("Fixture changed: review required")
    found.pop(name, None)
if found:
    sys.exit(f"Unexpected potential secrets in {len(found)} file(s). Review locally.")
print("Secrets: two pinned public TLS fixtures verified; no unexpected matches.")
