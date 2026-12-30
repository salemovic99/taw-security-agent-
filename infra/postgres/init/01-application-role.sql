-- Runs once, when the database volume is created.
-- The application gets its own account. It can change rows but does not own the
-- tables, so it cannot disable the append-only triggers or alter the schema.
--
-- This is SQL and not a shell script on purpose: Docker Desktop can refuse to
-- execute files from a shared folder, and PostgreSQL then starts without this account.

-- psql runs the command between the backquotes inside the container.
\set app_password `cat /run/secrets/db_password`

CREATE ROLE taw_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
REVOKE ALL ON DATABASE taw_guardian FROM PUBLIC;
GRANT CONNECT ON DATABASE taw_guardian TO taw_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO taw_app;
ALTER DEFAULT PRIVILEGES FOR ROLE taw_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO taw_app;
ALTER DEFAULT PRIVILEGES FOR ROLE taw_owner IN SCHEMA public
  GRANT USAGE ON SEQUENCES TO taw_app;
