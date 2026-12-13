#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${PGDATABASE:?set PGDATABASE explicitly}"
case "$1" in
backup)
  mkdir -p private
  file="private/backup-$(date -u +%Y%m%dT%H%M%SZ)-$$.dump"
  pg_dump --format=custom --no-owner --no-privileges --file="$file"
  pg_restore --list "$file" >/dev/null
  sha256sum "$file" > "$file.sha256"
  echo "$file";;
restore)
  : "${ARCHIVE:?set ARCHIVE}" "${RESTORE_DB:?new restore database required}"
  [[ "$RESTORE_DB" =~ ^restore_[a-z0-9_]{1,40}$ && "$RESTORE_DB" != "$PGDATABASE" ]]
  [[ $(sha256sum <"$ARCHIVE" | cut -d' ' -f1) == "$(cut -d' ' -f1 <"$ARCHIVE.sha256")" ]]
  read -rp "Type new database name $RESTORE_DB to confirm: " answer
  [[ "$answer" == "$RESTORE_DB" ]]
  createdb "$RESTORE_DB"
  pg_restore --single-transaction --exit-on-error --no-owner --no-privileges --dbname="$RESTORE_DB" "$ARCHIVE"
  PGDATABASE="$RESTORE_DB" python manage.py migrate --check;;
*) exit 2;;
esac
