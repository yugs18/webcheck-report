"""Accept fingerprinted public TLS fixtures and two reviewed synthetic test
literals. Never print matched values."""

import hashlib
import json
import sys
from pathlib import Path

fixtures = {
    "tests/fixtures/server.key": "31538dc4d5c9b3fcd04e0a3e5152dc03041b3a1d8167467b64e140ec6ed8f922",  # pragma: allowlist secret -- public SHA256 checksum
    "tests/fixtures/wrong-server.key": "2d1362509de82219aea11e7a9bde86695d531d1ad163730e00026d8fc084b6fd",  # pragma: allowlist secret -- public SHA256 checksum
    "tests/fixtures/local.key": "fd7bde4e01978c2b8888b3f9313b833d12c9e269aaa05705996824344ee7d352",  # pragma: allowlist secret -- public SHA256 checksum
    "tests/fixtures/expired.key": "9ed7d56a02d10c23edf27c2ba08568c9a40090a739e968fc27e7043a885a3b1f",  # pragma: allowlist secret -- public SHA256 checksum
}

# Synthetic test literals that deliberately look like credentials: they prove
# userinfo URLs are rejected, cookie values are redacted, and the SARIF schema
# checksum is stable. The workflow's uv archive checksum is also public
# supply-chain metadata, not a credential. Pin each exception by
# detect-secrets hashed_secret so any change — or any new match of these types
# — fails review.
synthetic = {
    (
        "tests/test_localhost.py",
        "Basic Auth Credentials",
    ): "9d4e1e23bd5b727046a9e3b4b7db57bd8d6ee684",  # pragma: allowlist secret -- reviewed synthetic test literal fingerprint
    (
        "tests/test_scanner.py",
        "Secret Keyword",
    ): "4601a27eee63bab414cef26a73e34353dc4fe796",  # pragma: allowlist secret -- reviewed synthetic test literal fingerprint
    (
        ".github/workflows/cl.yml",
        "Hex High Entropy String",
    ): "f8360c1df787c9cf4677055a9b92af017cefe23d",  # pragma: allowlist secret -- public uv release checksum fingerprint
    (
        "tests/test_sarif.py",
        "Hex High Entropy String",
    ): "44e7f87d245f44085986b890a0df0fdea0db3661",  # pragma: allowlist secret -- public SARIF schema checksum fingerprint
    (
        "tests/test_sarif.py",
        "Basic Auth Credentials",
    ): "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",  # pragma: allowlist secret -- reviewed synthetic userinfo test literal fingerprint
}

found = json.load(sys.stdin)["results"]
for name, expected in fixtures.items():
    if hashlib.sha256(Path(name).read_bytes()).hexdigest() != expected:
        sys.exit("Fixture changed: review required")
    found.pop(name, None)

for name, findings in list(found.items()):
    remaining = []
    for finding in findings:
        key = (name, finding.get("type", ""))
        if synthetic.get(key) and synthetic[key] == finding.get("hashed_secret"):
            continue  # reviewed synthetic test literal, value-pinned
        remaining.append(finding)
    if remaining:
        found[name] = remaining
    else:
        del found[name]

if found:
    sys.exit(f"Unexpected potential secrets in {len(found)} file(s). Review locally.")
print(
    "Secrets: pinned TLS fixtures verified; synthetic test literals matched; "
    "no unexpected matches."
)
