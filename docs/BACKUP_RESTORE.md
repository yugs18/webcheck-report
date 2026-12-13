# PostgreSQL disaster recovery

Use matching `pg_dump`, `pg_restore`, `createdb`, `sha256sum` and a private activated application environment. Set PGDATABASE and PostgreSQL connection settings explicitly. Use a trusted separate recovery account and isolated cluster.

```bash
make backup
# Substitute the actual printed path:
export ARCHIVE=private/backup-REPLACE.dump RESTORE_DB=restore_review
make restore
PGDATABASE="$RESTORE_DB" python manage.py check
```

Equivalent `bash scripts/db.sh backup` and `bash scripts/db.sh restore`. Verify SHA256 with an independently protected manifest. Restoration requires entering the new name, creates a fresh database, never cleans an existing one, and checks migrations. Validate agency, user, website and job counts, permissions, logo, report payload and usage against source. Disposable five-object fixture tested in PostgreSQL 17.12. No production data restored. Encrypt and restrict archives and configuration separately; PostgreSQL includes branding and reports, not service secrets or TLS state. Keep off-host copies on a reviewed retention schedule. Test quarterly and before destructive upgrades. Invalidate stale sessions and share links after recovery. Do not restore untrusted dumps.
