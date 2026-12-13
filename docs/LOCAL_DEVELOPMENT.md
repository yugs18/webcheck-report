# Local development

From the project root, with uv installed, Linux or macOS shell:

```bash
umask 077
uv python install 3.14
uv sync --frozen
export WEBCHECK_LOCAL=1
uv run --frozen python scripts/setup.py
uv run --frozen python manage.py runserver 127.0.0.1:8000
# Other terminal
export WEBCHECK_LOCAL=1
uv run --frozen python manage.py scanworker
```

`setup.py --no-input` skips the interactive account. `uv run --frozen python manage.py createagency studio` creates one later. Ctrl+C stops foreground commands. `make stop` and `make logs` are Compose operations. Setup creates an ignored, private .dev-key. Startup of an actual worker is separate: check `/ready/` after starting. Never substitute an exposed SQLite file. Ensure system CA roots and DNS are available.

Windows PowerShell: `uv python install 3.14`, `uv sync --frozen`, `$env:WEBCHECK_LOCAL='1'`, `uv run --frozen python scripts/setup.py`, `uv run --frozen python manage.py runserver 127.0.0.1:8000`. Use WSL2/Linux for actual workers, Unix sockets and integration tests. Native Windows and macOS startup not tested.

For http://localhost:3000/ save **page source** to page.html, not an online URL or full archive. `uv run --frozen python -m webcheck.local page.html` reads at most 128 KiB plus a sentinel. Prints tag presence and counts, never follows references. No web import, DNS, TLS or server availability claims. This does not change the hosted destination policy.
