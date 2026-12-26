<p align="center"><img src="web/static/favicon.svg" width="88" alt="Berth"></p>

<h1 align="center">Berth</h1>

<p align="center">A web UI for Caddy v2 — a "berth" for your containers<br><a href="README.md">Русская версия</a></p>

Berth detects Docker containers, publishes them in a couple of clicks, issues certificates from a built-in CA without internet access, and keeps a history of configurations with rollback. Users with roles and 2FA, SSO sign-in, encrypted backups and a REST API.

![Containers](docs/screenshots/03-containers.png)

| Site: TLS | Client certificates | Server |
|---|---|---|
| [![The TLS tab of a site](docs/screenshots/10-site-tls.png)](docs/screenshots/10-site-tls.png) | [![Client certificates](docs/screenshots/42-client-cert-issued.png)](docs/screenshots/42-client-cert-issued.png) | [![The "Server" page](docs/screenshots/43-server-sections.png)](docs/screenshots/43-server-sections.png) |

The other screens are in [docs/screenshots](docs/screenshots).

## Quick start

```sh
git clone https://github.com/zqpmv/Berth.git && cd Berth
./scripts/init-secrets.sh        # MariaDB passwords and the panel encryption key in ./secrets (Docker secrets)
docker compose up -d             # prebuilt images from GHCR, linux/amd64 and linux/arm64
```

Building from source is needed for your own changes and for DNS-01: the prebuilt Caddy image has no DNS provider modules. List the ones you need in `DNS_MODULES` in `docker-compose.build.yml` and run:

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

1. Open `http://127.0.0.1:8080` on the host. The first-run wizard creates the administrator account and sets the base domain (for example, `home.lan`) and the certificate mode.
2. Point `*.home.lan` at the host's IP address in the DNS of your router or Pi-hole.
3. Start the test application: `docker compose -f examples/whoami/docker-compose.yml up -d`.
4. Open the "Containers" section, click "Publish" next to `whoami`, then "Apply".
5. Download the root certificate in the "Certificate authorities" section and install it on your devices. Instructions for Windows, macOS, Linux, Android, iOS and Firefox are right on the page.

The panel also opens at `https://panel.home.lan`, but only from the local network. Port `127.0.0.1:8080` is the emergency way in, for when the Caddy configuration is broken.

Documentation: [security and roles](docs/en/security.md) · [SSO: Authentik, Keycloak, Authelia](docs/en/sso.md) · [backups and migration](docs/en/backups.md) · [REST API](docs/en/api.md) · [development, tests, CI](docs/en/development.md) · [decisions and deviations from the Caddy documentation](docs/en/design-notes.md) · [directive coverage and limitations](docs/en/limitations.md) · [how to report a vulnerability](SECURITY.md) · [changelog](CHANGELOG.md).

## Architecture

```
             ┌──────────── caddy network ─────────┐
 :80/:443 ──▶│ caddy (xcaddy, uid 65532)           │──▶ your containers
             │   admin API: unix socket /run/caddy │
             └────────▲───────────────────────────┘
                      │ shared volume caddy_run (0660)
             ┌────────┴──────────┐   backend network (internal)
             │ panel (distroless)│──▶ mariadb:12.3 (Docker secrets)
             │  Go + HTMX        │──▶ docker-socket-proxy (read-only)
             └───────────────────┘
```

- **The database is the source of truth.** The generator (`internal/caddycfg`) is a pure "model → JSON" function. Golden tests run every golden file through `caddy validate`.
- **Applying** (`internal/apply`): build → send to Caddy → write to the database only on success. Every apply is saved as a version: JSON, a model snapshot, SHA-256, a diff. A rollback restores the model snapshot, not just the JSON.
- **Optimistic locking:** `POST /config/` with `If-Match`; on 412, retry.
- **The reconciler** compares the live Caddy config with the last applied version once a minute and restores it after manual edits or a restart without `--resume`.
- **Auto-discovery** (`internal/discovery`): the Docker API through the socket proxy. Ports are taken from labels, EXPOSE, published ports, active probing (TLS → HTTP) and, when write mode is enabled, from `/proc/net/tcp`. Events arrive live and reach the browser over SSE.

## Permissions

| Component | What it can do |
|---|---|
| docker-socket-proxy | By default `CONTAINERS`, `NETWORKS`, `EVENTS`, `INFO`, without `POST`, i.e. read-only. |
| `docker-compose.write.yml` | Adds `POST` and `EXEC`: the "Attach to “caddy”" button and reading ports from inside the container. **Write access to Docker is equivalent to root on the host**, so enable it only if you mean to. |
| caddy, panel | Not root (65532), `cap_drop: ALL`, `no-new-privileges`, a read-only root file system (writes go to volumes and tmpfs). Ports 80/443 are opened through the sysctl `ip_unprivileged_port_start`, without `CAP_NET_BIND_SERVICE`. |
| admin API | A unix socket only, with mode 0660, in a volume that is mounted only into caddy and panel. There is no TCP port 2019. |

## Tests

```sh
make test CADDY_BIN=$(which caddy) PANEL_TEST_DSN='root:pw@tcp(127.0.0.1:3306)/'
# browser E2E (playwright-go, no Node project):
go run github.com/mxschmitt/playwright-go/cmd/playwright install chromium
SCREENSHOTS_DIR=docs/screenshots go test -tags browser -run Browser ./internal/web/
```

An offline test of the whole stack in an `internal: true` Docker network with step-ca: `test/offline/run.sh`. Scenarios with real HAProxy, an OTLP collector, Pebble, BIND, Keycloak, Authelia and Authentik: `test/integration/run.sh all`. Details are in [docs/en/development.md](docs/en/development.md).

Without `CADDY_BIN` and `PANEL_TEST_DSN` the integration tests are skipped and the unit tests run. `CADDY_DNS_BIN` is a Caddy binary built by xcaddy with `github.com/caddy-dns/cloudflare`; with it the DNS-01 golden tests also go through `caddy validate`.

Issuing a certificate end to end over ACME (HTTP-01) from Caddy's own `acme_server` requires ports 80/443, so that test runs in a throwaway user+net namespace without root:

```sh
go test -c -o /tmp/web.test ./internal/web/
printf '127.0.0.1 localhost acme.test issued.test\n' > /tmp/hosts.test
cd internal/web && unshare -rnm sh -c 'mount --bind /tmp/hosts.test /etc/hosts && ip link set lo up &&
  PANEL_TEST_STD_PORTS=1 PANEL_TEST_DSN=... CADDY_BIN=... /tmp/web.test -test.run TestLocalACMEIssuance -test.v'
```

## License

[Apache License 2.0](LICENSE). © 2026 zqpmv.
