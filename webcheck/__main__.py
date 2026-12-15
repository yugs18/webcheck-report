"""Module entry point: ``python -m webcheck`` behaves like the ``webcheck`` command."""

from webcheck.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
