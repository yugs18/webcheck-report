#!/usr/bin/env bash
# Stop writers and backup first. Source is an already migrated SQLite COPY.
set -euo pipefail
umask 077
: "${WEBCHECK_DB:?set SQLite source copy}" "${PGDATABASE:?new target}" "${WEBCHECK_SECRET:?required}"
[[ -f "$WEBCHECK_DB" && "$PGDATABASE" =~ ^transfer_[a-z0-9_]{1,40}$ ]]
export WEBCHECK_LOCAL=1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
objects=(auth.user auth.group agency --natural-foreign --exclude agency.pulse --exclude agency.cooldown --exclude agency.share --exclude agency.invite)
env -u PGDATABASE python manage.py migrate --check
env -u PGDATABASE python manage.py dumpdata "${objects[@]}" -o "$tmp/source.json"
python - "$tmp/source.json" <<'PY'
import json,sys,collections
rows=json.load(open(sys.argv[1]))
if any(r['model']=='agency.job' and r['fields']['state'] in ('queued','running') for r in rows):sys.exit('Drain jobs first')
print(dict(collections.Counter(r['model'] for r in rows)))
PY
if [[ ${1:-} == --dry-run ]]; then exit 0; fi
[[ ${1:-} == --create ]]
createdb "$PGDATABASE"
python manage.py migrate --noinput
python manage.py loaddata "$tmp/source.json"
python manage.py dumpdata "${objects[@]}" -o "$tmp/dest.json"
python - "$tmp/source.json" "$tmp/dest.json" <<'PY'
import json,sys
def rows(file):return {(x['model'],x['pk']):x['fields'] for x in json.load(open(file))}
if rows(sys.argv[1])!=rows(sys.argv[2]):sys.exit('Mismatch: do NOT switch over')
print('Transferred row values, identifiers and relationships match.')
PY
