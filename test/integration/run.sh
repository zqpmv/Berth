#!/bin/sh
# Integration scenarios against real third-party software in Docker.
#   test/integration/run.sh haproxy        one scenario
#   test/integration/run.sh light          the quick ones (also run in CI)
#   test/integration/run.sh all            everything
#   KEEP=1 test/integration/run.sh keycloak   leave the stack running
# Needs Docker and Go. Images are pulled before the test; the test network
# itself has no route to the internet.
set -eu
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

LIGHT="haproxy otlp ech pebble keycloak authelia"
HEAVY="dns01 authentik"
case "${1:-}" in
  "") echo "usage: $0 <scenario>... | light | all   (scenarios: $LIGHT $HEAVY)"; exit 2 ;;
  light) set -- $LIGHT ;;
  all) set -- $LIGHT $HEAVY ;;
esac

# Go test name of a scenario.
test_name() {
  case "$1" in
    haproxy) echo TestHAProxyProxyProtocol ;;
    otlp) echo TestOTLPMetrics ;;
    ech) echo TestECH ;;
    pebble) echo TestPebbleACME ;;
    dns01) echo TestDNS01 ;;
    keycloak) echo TestKeycloak ;;
    authelia) echo TestAuthelia ;;
    authentik) echo TestAuthentik ;;
    *) echo "unknown scenario: $1" >&2; exit 2 ;;
  esac
}
for s in "$@"; do test_name "$s" >/dev/null; done

mkdir -p .work/secrets
for f in db_password panel_key; do
  [ -s ".work/secrets/$f" ] || head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40 > ".work/secrets/$f"
done
chmod 0644 .work/secrets/*   # read by uid 65532 / mysql inside the containers

echo "== building the images and the checker"
docker compose -f "$root/docker-compose.yml" -f "$root/docker-compose.build.yml" build -q caddy panel
(cd "$root" && CGO_ENABLED=0 go test -c -tags integration -o test/integration/.work/it.test ./test/integration/)

failed=""
for s in "$@"; do
  echo "== $s"
  IT_TEST=$(test_name "$s"); export IT_TEST
  dc() { docker compose -p "berth-it-$s" -f compose/compose.base.yml -f "compose/compose.$s.yml" --profile check "$@"; }
  [ ! -x "compose/$s.prepare.sh" ] || "compose/$s.prepare.sh"
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  dc pull -q --ignore-buildable 2>/dev/null || true
  status=0
  dc up -d --quiet-pull $(dc config --services | grep -vx check) || status=$?
  [ $status -ne 0 ] || dc run --rm check || status=$?
  if [ $status -ne 0 ]; then
    failed="$failed $s"
    for svc in $(dc config --services | grep -vxE 'check|mariadb|whoami'); do
      echo "--- $svc log"; dc logs --no-log-prefix --tail 40 "$svc" 2>&1 | cut -c1-400
    done
  fi
  [ "${KEEP:-}" = 1 ] || dc down -v --remove-orphans >/dev/null 2>&1
done

if [ -n "$failed" ]; then echo "FAILED:$failed"; exit 1; fi
echo "ALL INTEGRATION SCENARIOS PASSED: $*"
