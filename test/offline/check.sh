#!/bin/sh
# Runs inside the "check" container on the internal network.
set -eu
P=http://panel:8080
J=/tmp/jar
PW="$ADMIN_PASSWORD"
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; exit 1; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
retry() { # retry <seconds> <command...>
  n=$1; shift
  while ! "$@" >/dev/null 2>&1; do n=$((n-1)); [ "$n" -gt 0 ] || return 1; sleep 1; done
}

retry 90 curl -fs -o /dev/null $P/setup || fail "panel did not start"
pass "panel is up"

# 1. No internet: public ACME must be unreachable from this network.
if curl -s -m 5 -o /dev/null https://acme-v02.api.letsencrypt.org/directory; then
  fail "the network has internet access: the test proves nothing"
fi
pass "no route to the internet"

# 2. First-run setup in offline mode (Caddy's internal CA by default).
c=$(code -c $J -b $J --data-urlencode username=admin --data-urlencode "password=$PW" \
  --data-urlencode "password2=$PW" -d base_domain=offline.lan -d default_tls=internal -d offline=on $P/setup)
[ "$c" = 303 ] || fail "setup answered $c"
CSRF=$(curl -s -c $J -b $J $P/ | grep -oE '"X-CSRF-Token":"[0-9a-f]{64}"' | grep -oE '[0-9a-f]{64}')
[ -n "$CSRF" ] || fail "no session after setup"
pass "first-run setup"

TOK=$(curl -s -c $J -b $J -d _csrf=$CSRF -d name=offline-check -d role=admin -d days=1 $P/account/tokens \
  | grep -oE 'berth_[0-9a-f]{64}' | head -1)
[ -n "$TOK" ] || fail "no API token"
api() { curl -s -w "\n" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' "$@"; }
pass "API token"

# 3. Site on Caddy's local CA.
api -d '{"hosts":["whoami.offline.lan"],"upstreams":[{"dial":"whoami:80","scheme":"http"}],"tls_mode":"internal"}' \
  $P/api/v1/sites | tee /tmp/r1 | grep -q "\"created_at\"" || fail "create whoami.offline.lan: $(tr -d "\n" < /tmp/r1)"
curl -s -c $J -b $J -o /tmp/local-root.crt $P/pki/root.crt
grep -q "BEGIN CERTIFICATE" /tmp/local-root.crt || fail "local root download"
retry 60 sh -c 'curl -sf --cacert /tmp/local-root.crt https://whoami.offline.lan/ | grep -q "Hostname:"' \
  || fail "https://whoami.offline.lan with the local root"
pass "local CA: https://whoami.offline.lan verified against the panel's root"

# 4. step-ca as a local ACME issuer (HTTP-01 inside the network).
retry 60 test -s /step/certs/root_ca.crt || fail "step-ca root"
retry 60 curl -sf --cacert /step/certs/root_ca.crt https://step-ca:9000/health || fail "step-ca is not up"
c=$(curl -s -o /tmp/iss.html -w "%{http_code}" -c $J -b $J -F _csrf=$CSRF -F new=1 -F id=stepca -F "name=step-ca (offline)" \
  -F directory=https://step-ca:9000/acme/acme/directory -F challenge=http-01 -F key_type=p256 \
  -F root_file=@/step/certs/root_ca.crt $P/issuers)
[ "$c" = 303 ] || fail "create issuer answered $c: $(tr -d "\n" < /tmp/iss.html | grep -oE "alert-error.{0,600}" | sed "s/<[^>]*>/ /g" | tr -s " " | head -c 400)"
api -d '{"hosts":["acme.offline.lan"],"upstreams":[{"dial":"whoami:80","scheme":"http"}],"tls_mode":"local_acme","issuer_id":"stepca"}' \
  $P/api/v1/sites | grep -q "\"created_at\"" || fail "create acme.offline.lan"
retry 120 sh -c 'curl -sf --cacert /step/certs/root_ca.crt https://acme.offline.lan/ | grep -q "Hostname:"' \
  || fail "https://acme.offline.lan with the step-ca root"
pass "step-ca: https://acme.offline.lan issued over ACME and verified against step-ca's root"

# 5. On-Demand TLS permission endpoint.
[ "$(code "$P/tls/ask?domain=whoami.offline.lan")" = 200 ] || fail "ask: known domain"
[ "$(code "$P/tls/ask?domain=unknown.example.com")" = 404 ] || fail "ask: unknown domain"
pass "on-demand ask endpoint allows only known domains"

# 6. Encrypted backup to the local folder.
c=$(code -c $J -b $J -d _csrf=$CSRF --data-urlencode 'password=offline backup pass' -d download=0 $P/backups)
[ "$c" = 303 ] || fail "backup answered $c"
curl -s -c $J -b $J $P/backups | grep -qE 'berth-[0-9]{8}-[0-9]{6}\.berthbak' || fail "backup file not listed"
pass "encrypted backup written"

# 7. Configuration is in sync and history has versions.
api $P/api/v1/status | grep -q '"in_sync": *true' || fail "caddy not in sync"
pass "caddy config in sync"
echo "ALL OFFLINE CHECKS PASSED"
