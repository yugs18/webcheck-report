"""Interactive developer bootstrap, never loads deployed databases."""

import os
import secrets
import sys
from pathlib import Path

if __name__ == "__main__":
    if (
        sys.version_info[:2] != (3, 14)
        or os.getenv("PGDATABASE")
        or os.getenv("WEBCHECK_HOST")
    ):
        sys.exit("Use Python 3.14 and a clean local shell.")
    os.umask(0o077)
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    os.chdir(root)
    os.environ.update(WEBCHECK_LOCAL="1", DJANGO_SETTINGS_MODULE="agency.settings")
    key = root / ".dev-key"
    if not key.exists():
        with key.open("x") as f:
            f.write(secrets.token_urlsafe(64))
    import django
    from django.core.management import call_command

    django.setup()
    call_command("check")
    call_command("migrate", interactive=False)
    from agency.models import Agency

    if not Agency.objects.exists() and "--no-input" not in sys.argv:
        call_command("createagency", input("Agency username: ").strip())
    print(
        "Run make dev and make worker in separate terminals. Open http://127.0.0.1:8000/"
    )
