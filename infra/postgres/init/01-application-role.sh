#!/bin/sh
# Runs once, when the database volume is created.
# The application gets its own account. It can change rows but does not own the
# tables, so it cannot disable the append-only triggers or alter the schema.
#
# The image may source this file instead of executing it, so shell options are
# not changed here: they would leak into the image's own start script.

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$(cat /run/secrets/db_password)" <<'SQL' || exit 1
CREATE ROLE taw_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
REVOKE ALL ON DATABASE taw_guardian FROM PUBLIC;
GRANT CONNECT ON DATABASE taw_guardian TO taw_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO taw_app;
ALTER DEFAULT PRIVILEGES FOR ROLE taw_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO taw_app;
ALTER DEFAULT PRIVILEGES FOR ROLE taw_owner IN SCHEMA public
  GRANT USAGE ON SEQUENCES TO taw_app;
SQL
