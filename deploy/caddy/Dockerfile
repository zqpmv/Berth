# syntax=docker/dockerfile:1
# Caddy built with xcaddy. Add DNS providers for DNS-01 via DNS_MODULES,
# e.g. --build-arg DNS_MODULES="github.com/caddy-dns/cloudflare".
# The Caddy version is written out in both FROM lines (keep them equal):
# Dependabot updates it here, and CI builds its test binaries from the same
# version, read from the last FROM line.
FROM caddy:2.11.9-builder AS builder
ARG DNS_MODULES=""
RUN set -e; args=""; for m in $DNS_MODULES; do args="$args --with $m"; done; \
    xcaddy build $args --output /usr/bin/caddy

FROM caddy:2.11.9-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY initial.json /etc/caddy/initial.json
COPY entrypoint.sh /entrypoint.sh
# Runs as 65532 (same uid as the panel, so the admin socket is shared by
# file permissions only). Ports 80/443 are opened via the
# net.ipv4.ip_unprivileged_port_start sysctl set in docker-compose.yml.
# The builder sets cap_net_bind_service on the binary; with cap_drop: ALL and
# no-new-privileges the kernel then refuses to exec it ("Operation not
# permitted"). Ports are opened by the sysctl instead, so drop the file caps.
# The legacy (non-BuildKit) builder loses them in COPY already, and setcap -r
# fails on a file without capabilities: that is fine.
RUN { setcap -r /usr/bin/caddy 2>/dev/null || true; } \
 && ! getcap /usr/bin/caddy | grep -q . \
 && chmod 0755 /entrypoint.sh \
 && mkdir -p /data /config /run/caddy /var/lib/caddy-panel/files /var/log/caddy \
 && chown -R 65532:65532 /data /config /run/caddy /var/lib/caddy-panel/files /var/log/caddy
USER 65532:65532
# Healthy while the admin API answers on its socket: that is what the panel
# needs from Caddy. Ports 80/443 are not checked: a fresh install serves
# nothing until the panel sends the first config.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS -o /dev/null --max-time 4 --unix-socket /run/caddy/admin.sock http://localhost/config/admin/listen || exit 1
ENTRYPOINT ["/entrypoint.sh"]
