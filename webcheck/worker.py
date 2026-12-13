"""Child entry point: no web settings or session secrets required."""

import json
import resource
import sys

from .assessment import assess

if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    print(json.dumps(assess(sys.stdin.readline(2049))))
