#!/bin/sh
# Restores a backup into a temporary database and checks it. The real database is not touched.
# Needs only Docker and the backup file, so it also works on another machine:
#   sh scripts/restore-test.sh backups/FILE.dump
set -eu

if [ $# -ne 1 ] || [ ! -s "$1" ]; then
  echo "Usage: sh scripts/restore-test.sh backups/FILE.dump" >&2
  exit 2
fi
file=$1
name="taw-restore-test-$$"
trap 'docker rm -f -v "$name" > /dev/null 2>&1 || true' EXIT
trap 'exit 1' INT TERM

# No network and no published port: nobody can reach the copy, so it needs no password.
docker run -d --name "$name" --network none \
  -e POSTGRES_USER=taw_owner -e POSTGRES_DB=taw_guardian -e POSTGRES_HOST_AUTH_METHOD=trust \
  pgvector/pgvector:pg17 > /dev/null

tries=0
until docker exec "$name" pg_isready -q -h 127.0.0.1 -U taw_owner -d taw_guardian; do
  tries=$((tries + 1))
  if [ "$tries" -gt 60 ]; then
    echo "FAILED: the temporary database did not start" >&2
    exit 1
  fi
  sleep 1
done

sql() {
  docker exec "$name" psql -X -q -A -t -v ON_ERROR_STOP=1 -h 127.0.0.1 -U taw_owner -d taw_guardian -c "$1"
}
check() {
  if [ "$2" = "$3" ]; then
    echo "ok      $1: $2"
  else
    echo "FAILED  $1: $2 instead of $3"
    failed=1
  fi
}
failed=0

sql "CREATE ROLE taw_app LOGIN"
docker exec -i "$name" pg_restore -h 127.0.0.1 -U taw_owner -d taw_guardian --exit-on-error < "$file"
echo "ok      The backup was restored"

check "Tables" "$(sql "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'alembic_version'")" 46
check "Organizations" "$(sql "SELECT count(*) > 0 FROM organizations")" t
check "Built-in roles" "$(sql "SELECT count(*) >= 7 FROM roles WHERE is_system_role")" t
check "Protected tables" "$(sql "SELECT count(*) FROM pg_trigger WHERE tgname LIKE '%\_append\_only' AND tgenabled = 'O'")" 4

# The application account must be able to read, but not to change the audit log.
check "Application can read" "$(sql "SET ROLE taw_app; SELECT count(*) > 0 FROM audit_logs")" t
if sql "SET ROLE taw_app; UPDATE audit_logs SET action = action" > /dev/null 2>&1; then
  check "Audit log can be changed" yes no
else
  check "Audit log can be changed" no no
fi

echo
echo "Compare with the real system:"
echo "  Version of the database: $(sql "SELECT version_num FROM alembic_version")"
for table in users assets security_findings remediation_tasks evidence reports audit_logs; do
  echo "  $table: $(sql "SELECT count(*) FROM $table")"
done
echo "  Newest audit record: $(sql "SELECT max(occurred_at) FROM audit_logs")"

echo
if [ "$failed" -ne 0 ]; then
  echo "The backup is NOT usable as it is."
  exit 1
fi
echo "All checks passed. The temporary database is being removed."
