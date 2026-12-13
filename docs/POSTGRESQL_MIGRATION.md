# Transfer from SQLite

Stop writers. Take an offline SQLite backup including consistent WAL state via SQLite backup API. Use a new private copy and a trusted maintenance account with `createdb`, not the restricted application role. Ensure target cluster and environment are correct. Source must be trusted; never import the publicly tracked DB. Drain active jobs. Inject persistent WEBCHECK_SECRET. From an activated uv environment:

```bash
export WEBCHECK_LOCAL=1 WEBCHECK_DB=/secure/source-copy.sqlite3
unset PGDATABASE
python manage.py migrate --noinput
export PGDATABASE=transfer_review
bash scripts/transfer.sh --dry-run
bash scripts/transfer.sh --create
```

The script refuses existing targets via `createdb`. It exports users, groups and application rows except ephemeral pulse, cooldown, invitations and share links. Sessions are not copied. All exported values, IDs and relationships must compare equal after import. Review grants, custom permissions, usage, counts and a report manually. Do not direct live traffic until smoke checks pass. Roll back by returning to the stopped source and matching code. Tested with disposable fixture data, not an unknown real customer schema.
