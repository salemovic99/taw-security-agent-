#!/bin/sh
# Creates the generated passwords in ./secrets. Existing files are never replaced.
set -eu
cd "$(dirname "$0")/.."

mkdir -p secrets
# The directory is private to this user. The files must be readable by the
# unprivileged container users, because Compose mounts them with these modes.
chmod 700 secrets

for name in db_owner_password db_password redis_password; do
  if [ ! -s "secrets/$name" ]; then
    openssl rand -hex 32 > "secrets/$name"
    echo "Created secrets/$name"
  fi
done

if [ ! -e secrets/entra_client_secret ]; then
  : > secrets/entra_client_secret
  echo "Created an empty secrets/entra_client_secret. Production needs the real value in it."
fi

chmod 644 secrets/*
