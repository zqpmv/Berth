#!/bin/sh
# Makes the RSA key Authelia signs ID tokens with (kept out of the repository).
set -eu
cd "$(dirname "$0")/.."
[ -s .work/authelia-oidc.pem ] || openssl genrsa -out .work/authelia-oidc.pem 2048 2>/dev/null
chmod 0644 .work/authelia-oidc.pem
