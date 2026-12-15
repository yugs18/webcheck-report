"""Child entry point: no web settings or session secrets required."""

import json
import resource
import sys

from .assessment import assess

if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    # Input protocol: a bare URL (public policy) or "local <url>" when the
    # supervisor explicitly opted into loopback targets. The prefix is the
    # only way allow_local can reach this process — it is never inferred.
    line = sys.stdin.readline(2060).removesuffix("\n")
    allow_local = line.startswith("local ")
    if allow_local:
        line = line[len("local ") :]
    print(json.dumps(assess(line, allow_local=allow_local)))
