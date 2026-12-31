#!/bin/sh
# Writes a backup of the database to ./backups and checks that the file is readable.
# The file contains the whole inventory. Keep it on an encrypted disk, and copy it to another machine.
set -eu
cd "$(dirname "$0")/.."

mkdir -p backups
chmod 700 backups
umask 077
file="backups/taw-$(date +%Y%m%d-%H%M%S).dump"

# A file with the final name exists only after a complete backup.
trap 'rm -f "$file.partial"' EXIT
docker compose exec -T postgres pg_dump -U taw_owner -Fc taw_guardian > "$file.partial"
docker compose exec -T postgres pg_restore --list < "$file.partial" > /dev/null
mv "$file.partial" "$file"

echo "Created $file"
echo "Prove that it can be restored: sh scripts/restore-test.sh $file"
