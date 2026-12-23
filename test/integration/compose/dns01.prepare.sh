#!/bin/sh
# Builds Caddy with the rfc2136 DNS module and fetches Pebble's API CA.
set -eu
cd "$(dirname "$0")"
./pebble.prepare.sh
docker build -q --build-arg DNS_MODULES=github.com/caddy-dns/rfc2136 -t berth/caddy:it-dns ../../../deploy/caddy >/dev/null
