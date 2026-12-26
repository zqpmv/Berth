# Decisions and deviations

*Translated from the [Russian original](../design-notes.md), which is the source of truth.*

This page collects the places where Berth behaves differently from what you might expect, and why. Everything has been checked on Caddy 2.11.9.

## Differences from the Caddy documentation

- **`If-Match` on `POST /load` is ignored**: a request with a deliberately wrong Etag goes through. Optimistic locking is done through `POST /config/` with `If-Match`, the documented path, which returns 412.
- **`auto_https prefer_wildcard` does not exist in Caddy 2.11.9**, although the documentation mentions it: the Caddyfile adapter rejects it, and the binary has no such module. A wildcard is set up like this: the name `*.domain` is automated separately, and the hosts under it are not added to automation. Caddy 2.10+ uses a matching wildcard certificate for subdomains on its own.
- **`ask` for On-Demand TLS is deprecated**: the documented `on_demand.permission` with the `http` module is used. Caddy appends `?domain=`, treats only a 200 response as permission and does not follow redirects.
- **`events` is read-only.** Caddy has the `events` app, but the standard build has no handlers (`events.handlers.*`): `on cert_obtained exec ...` requires a plugin. If you build Caddy with a plugin, the page shows it, and the block can be set through "Raw JSON".

## Configuration and applying it

- **The escape hatch at the site level is a Caddyfile fragment, not raw JSON.** Caddy itself adapts it, so the semantics of the directives and the order of execution are exactly as in the documentation. Raw JSON is available for the global `apps`.
- **Order of execution:**
  - inside a fragment the standard Caddyfile directive order applies, so `redir`/`header` from a fragment run before `basic_auth`, as in Caddy;
  - the panel's rules form a single `route` block, in list order, after authentication;
  - the site's fallback `reverse_proxy` comes last.
- **`order`** applies to Caddyfile fragments (JSON has no directive order). When it changes, the panel recompiles all sites and reports any error before applying.
- **Placeholders:** the Caddyfile shorthands (`{remote_host}`, `{host}`…) in form fields are expanded by the generator the same way the Caddyfile adapter expands them.
- **Arguments with `/`:** in `redir`/`rewrite`/`respond`/`error` the panel always writes an explicit `*`, because Caddy treats an argument that starts with `/` as a matcher.
- **There is no "HTTP → HTTPS for a port" template:** Caddy redirects to HTTPS on its own (automatic HTTPS).
- **Caddyfile import: what is not recognized becomes a Caddyfile fragment, not "raw" JSON.** Caddy itself adapts the fragment again, so the behaviour matches the original file, and the text stays editable.
- **`admin`, `persist_config` and `storage` are read-only**: the panel controls Caddy through this socket and this storage; changing them would cut it off from Caddy.

## Security

- **`templates` is forbidden in fragments**, and so is a custom template for `file_server browse`. A template can read the Caddy environment (`{{env}}`) and any of its files, including the root CA key (`{{placeholder "file.…"}}`), and checking the fragment text cannot detect this. Sites saved with `templates` earlier keep working until they are next changed.
- **`{env.…}`, `{file.…}`, `{$…}` and `cp-secret:`** are not accepted in proxy settings, log settings, rules, snippets and fragments. Only the basic auth hashes of the site itself are substituted into the configuration.
- **Signing in through SSO does not ask for local 2FA**: the provider is responsible for it (in the Authelia example, `two_factor`).
- **An unfinished sign-in is kept in process memory:** a sign-in waiting for its second (2FA) step, the cache of used TOTP codes and the OIDC state. When the panel restarts, the sign-in has to be started again.
- **`metrics` does not expose the admin API**: it is available only over the unix socket. Prometheus reads the metrics through a site template.

## Certificates

- **Certificates from the built-in CA are valid for 12 hours**, so the "expires in 7 days" threshold does not work here. The warning is shown when less than 1/6 of the lifetime is left (Caddy renews when 1/3 is left), that is, only when renewal is actually broken.
- **The ECH public name gets a certificate from the default source.** Caddy itself issues a certificate for every public name; without a dedicated policy it would contact the public ACME authorities even in offline mode.
- **ECH is published through the DNS provider of a certificate source.** On the "Server" page you select a source with DNS-01 validation; its module and credentials go into `tls.dns`. There are no separate credentials for ECH, so that one token is not stored twice. What testing against a real Caddy and BIND showed:
  - Caddy publishes the record only for names that already have records in the zone (A, AAAA and so on); it skips the rest with a warning in the log.
  - Caddy looks up the zone of a name through the system DNS of the container. The `tls_resolvers` setting does not affect this.
  - Besides updates, the `rfc2136` module needs zone transfer (AXFR): it reads the existing records.
- **The site-level TLS settings are a connection policy selected by SNI.** The versions, cipher suites, curves and client certificates of a site apply to handshakes with the name of that site. The certificates of trusted authorities are stored in the site settings and passed to Caddy inside the configuration (`inline`): they are not secret and do not require files.
- **With client certificates `strict_sni_host` cannot be turned off.** The policy is selected by SNI, the site by the Host header. Without the strict check a visitor could connect with the name of a neighbouring open site and then request the protected one. Caddy turns the check on by itself when `client_auth` is present; the panel refuses to apply a configuration with `insecure_off`. Such a request gets 421; this is verified by a test against a real Caddy.
- **The panel's client certificates: a separate authority and `leaf` verification.** The authority is separate so that a site certificate cannot be presented as a client certificate and vice versa. Caddy has no revocation lists, so the site trusts the authority and additionally compares the certificate with the list of valid ones (`verifiers` → `leaf`, the `pem` loader); an empty list is passed as an empty list rather than omitted; otherwise, once the last certificate is revoked, the site would let in everyone the authority has signed. The list is stored outside the model versions: a rollback must not bring back what was revoked.
- **A form without TLS fields does not reset the settings.** The "Publish container" form and old API clients send the site form without them; client certificate protection must not disappear because of such a save.
- **`cert_lifetime` and `preferred_chains`** apply only to ACME sources, as in Caddy.
- **Deleted keys and certificates stay in the database (in encrypted form) as long as at least one version in the history refers to them.** Otherwise a rollback to such a version would not apply. They are deleted together with the last such version when it falls outside the history retention limit (**Settings → Config history**; by default the last 500 versions are kept).

## SSO

- **The issuer URL is stored as entered.** It must match the provider identifier character for character, and providers differ in the trailing slash: Authentik has one, Keycloak does not. If only the slash does not match, the panel corrects the address itself.

## Discovery, logs, backups

- **The port probing order is TLS → HTTP**, not the other way round. HTTPS servers often answer plain HTTP with a `400`, so the port would be wrongly detected as HTTP.
- **Site log**: the Caddyfile uses `skip_hosts`, the panel uses the equivalent `skip_unmapped_hosts` (the logger is bound to the hosts of the site). There is one filter per field: Caddy has no combined filter; the exception is several `query_delete`/`cookie_delete` filters, which are merged.
- **Log file permissions**: Caddy creates files with mode 0600, so the panel has to run under the same UID (65532 in both images). The panel reads the last 8 MiB of a file.
- **The database dump is logical and made with Go** (JSON Lines inside the archive), not with `mariadb-dump`: the panel image is distroless and has no MariaDB client, and the format does not depend on the server version.
- On restore **the local address of the admin API is kept**; the other settings, including the ports, are taken from the backup.

## Operation

- **History cleanup runs after every successful apply, when the panel starts and once an hour.** The hourly pass is needed for the limit in days: without it, on an installation where nothing changes for months, old versions would remain. A version is deleted if it is beyond the version limit or beyond the day limit; the currently applied version is always kept. A value of 0 removes the limit.
- **The health check is built into the binary** (`/panel healthcheck`): the image has neither a shell nor curl. It is declared in the Dockerfile and not in compose, so that it always matches the image version. The panel is considered healthy as long as it responds and the database is reachable. Docker shows the status in `docker ps`, but it does not restart an unhealthy container by itself; that requires an orchestrator or a separate watchdog.
- **A password reset is done with a command in the container** (`panel reset-password`), not through the web: whoever has access to the container already has the database and the panel key, so the new capability gives no one more access than they already have. The password is generated rather than passed as an argument, so that it does not end up in the shell history. 2FA and the account lockout are removed only with explicit flags.
- **An unknown command-line argument is an error**, not a reason to start the panel: an accidental `docker exec … /panel something` will not bring up a second panel in a running container.

## Names

- The templates are `html/template`, not templ: the build does not need a code generator.
- The project used to be called Caddy Panel. The session cookie is `berth_session`, the container labels are `berth.*` (the old `caddy-panel.*` work as synonyms), and new installations create the CA "Berth Local CA".
- The `PANEL_*` variables and the compose project name `caddy-panel` (and therefore the volume names) were not changed, for compatibility with old installations.
