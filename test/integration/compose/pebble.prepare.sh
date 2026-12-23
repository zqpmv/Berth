#!/bin/sh
# Copies the CA of Pebble's API certificate out of the image.
set -eu
cd "$(dirname "$0")/.."
img=$(sed -n 's/^ *image: *\(ghcr.io\/letsencrypt\/pebble:.*\)$/\1/p' compose/compose.pebble.yml | head -1)
docker pull -q "$img" >/dev/null
id=$(docker create "$img")
trap 'docker rm "$id" >/dev/null' EXIT
docker cp "$id:/test/certs/pebble.minica.pem" .work/pebble-minica.pem
chmod 0644 .work/pebble-minica.pem
