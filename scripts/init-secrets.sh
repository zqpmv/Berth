#!/bin/sh
# Generates random secrets for Docker (run once): database passwords and the
# panel's encryption key. Back up secrets/panel_key together with the
# database — without it stored private keys cannot be decrypted.
set -e
cd "$(dirname "$0")/.."
# The directory is private to you (0700); the files are 0644 because
# docker compose bind-mounts file secrets with their host owner and mode,
# and the panel runs as uid 65532, not as you.
mkdir -p secrets
chmod 0700 secrets
for f in db_password db_root_password panel_key; do
  if [ ! -s "secrets/$f" ]; then
    head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40 > "secrets/$f"
    echo "created secrets/$f"
  fi
  chmod 0644 "secrets/$f"
done
