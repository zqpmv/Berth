#!/bin/sh
# Publishes version and module list for the panel, then starts Caddy with
# the last config it saved (--resume) or the minimal initial config. The
# panel pushes the real config through the admin socket.
set -e
caddy version > /run/caddy/version.tmp && mv /run/caddy/version.tmp /run/caddy/version
caddy list-modules > /run/caddy/modules.tmp && mv /run/caddy/modules.tmp /run/caddy/modules
rm -f /run/caddy/admin.sock
exec caddy run --config /etc/caddy/initial.json --resume
