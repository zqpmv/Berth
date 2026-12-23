#!/bin/sh
# Offline acceptance test. Needs Docker; pulls images only before the test
# (the test network itself has no internet access).
#   test/offline/run.sh          build, run, clean up
#   KEEP=1 test/offline/run.sh   leave the stack running for inspection
set -eu
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

docker compose -f "$root/docker-compose.yml" -f "$root/docker-compose.build.yml" build caddy panel
docker compose pull --quiet mariadb docker-socket-proxy step-ca whoami check 2>/dev/null || true

mkdir -p .secrets
[ -s .secrets/db_password ] || head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40 > .secrets/db_password
[ -s .secrets/panel_key ] || head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40 > .secrets/panel_key
chmod 0644 .secrets/*   # read by uid 65532 / mysql inside the containers

cleanup() { [ "${KEEP:-}" = 1 ] || docker compose --profile check down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

docker compose up -d
status=0
docker compose --profile check run --rm check || status=$?
if [ $status -ne 0 ]; then
  echo "--- panel log"; docker compose logs --tail 40 panel
  echo "--- caddy log"; docker compose logs --tail 40 caddy | cut -c1-300
fi
exit $status
