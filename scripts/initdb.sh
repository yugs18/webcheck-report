#!/bin/sh
set -eu
psql --username postgres --dbname webcheck --set ON_ERROR_STOP=1 <<'SQL'
\getenv app_password APP_PASSWORD
CREATE ROLE webcheck LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
GRANT CONNECT ON DATABASE webcheck TO webcheck;
GRANT USAGE,CREATE ON SCHEMA public TO webcheck;
SQL
