# Changelog

*Translated from the Russian original: [CHANGELOG.md](CHANGELOG.md).*

User-visible changes by version. The "Unreleased" section grows together with the changes in `main`; `scripts/release.sh` turns it into the section of the new version and into the release notes on GitHub.

## Unreleased

## 1.6.0 — 2026-12-26

### Added

- **Warning about expiring client certificates:** an "expires soon" mark in the list, a line on "Overview" and `expires_soon` in the REST API. The warning period is the one set on the "Certificates" page.
- **Reissuing a client certificate with one button** (in the REST API, `POST /client-certs/{id}/reissue`): a new one for the same name and term, and the previous one is revoked at once.

### Changed

- **Documentation:** the changelog is translated into English (`CHANGELOG.en.md`), the English documents are proofread against the originals, and the steps for installing a `.p12` on devices are checked against the Microsoft, Apple, Android and Firefox documentation and corrected in both languages.

### For developers

- `scripts/release.sh` maintains `CHANGELOG.en.md` too: its "Unreleased" section must be filled in together with "Не выпущено".

## 1.5.0 — 2026-12-26

### Added

- **Planned replacement of the client certificate authority:** with the "Keep the issued certificates working" box ticked (in the REST API, `"keep_issued": true`) the new authority is created without revocation: the issued certificates stay valid until they expire or are revoked, and the sites trust the previous authority for as long as it is needed.

### Changed

- README header: the logo is centred above the title.

## 1.4.0 — 2026-12-25

### Added

- **A list of sections on the right of the "Settings" page**, as on "Server".
- **Documentation in English:** `README.en.md` and `docs/en/`.
- **A health check for the Caddy container:** `docker compose ps` shows `healthy` as long as the admin API responds on the socket.

### Changed

- **The limit on history by days works even without configuration changes:** the panel cleans the history at startup and once an hour, not only after an apply.

### Fixed

- List of sections: clicking a section at the bottom of a short page highlighted the last item instead of the selected one.

### For developers

- `TestDocsTranslationsInStep` checks that the translations do not lag behind the Russian documents and that the links are not broken.
- The heavy scenarios `dns01` and `authentik` run in CI once a week and on demand (`heavy.yml`).

## 1.3.0 — 2026-12-25

### Added

- **Client certificates through the REST API:** listing, issuing, revoking, removing and replacing the authority (`/api/v1/client-certs`, administrator only). The response to an issue request contains the key, the password and the `.p12` files.
- **Replacing the client certificate authority** on the "Client certificates" page: a new authority, and all issued certificates are revoked at once. It is needed when the authority's key may have leaked and before the authority expires; a year before the expiry the page shows a warning.
- **A second `.p12` file "for older systems"** (3DES, SHA-1) with the same password, for macOS and iOS, which reject the main file or refuse the right password.

### Fixed

- **Narrow screen (phone):** the "Containers", "Sites", "Certificates" and "Settings" pages, the new snippet page and the TLS tab of a site scrolled sideways: long cipher names, paths, buttons and hidden table labels went past the edge. Now everything fits the width.
- In the form for adding a base domain, the "default" checkbox no longer collapses into a column.

### For developers

- Both `.p12` files are checked by reading them with OpenSSL (`TestP12OpenSSL`).
- The browser test walks through all pages at four widths (1360, 1024, 820, 390), opening tabs, collapsed blocks and row menus, and fails if anything goes beyond the screen or its own block or is clipped. `LAYOUT_SHOTS=1` together with `SCREENSHOTS_DIR` saves a screenshot of every page.

## 1.2.0 — 2026-12-24

### Added

- **Issuing client certificates.** A new "Client certificates" page: the panel issues certificates for signing in to sites with mTLS from a separate authority of its own, gives out a `.p12` file and PEM, and can revoke certificates. The TLS tab of a site has a new "Certificates issued by the panel" checkbox. A revocation takes effect at once and is not undone by a configuration rollback.

### Fixed

- **The "Manage" menu on the "Users" page was clipped by the table:** the buttons for changing the password, disabling and removing were not visible or ended up below the scroll area. Now the menu opens on top of the page.

### For developers

- Four e2e tests wait for the first HTTPS response by time rather than by the number of attempts: on a loaded CI they sometimes failed.
- The `TestFormsSendWhatHandlersRead` test compares the fields of all forms with what their handlers read: a field that the handler expects but the page does not send now breaks the build.

## 1.1.1 — 2026-12-24

### Changed

- **The "Server" page: a list of sections on the right.** On a wide screen the list of sections is a column to the right of the form, stays in view while scrolling and highlights the section that is currently on the screen. On a narrow screen it remains a row above the form.

### Fixed

- **Changing your own password on the "My account" page did not work:** the form had no field for repeating the password, and the panel always answered "Passwords do not match." The field has been added.

## 1.1.0 — 2026-12-23

### Added

- **Client certificates and TLS versions for an individual site.** The TLS tab of a site sets the minimum and maximum version, the TLS 1.2 cipher suites, the curves and the client certificate (mTLS) mode with trusted authorities. Only the `require_and_verify` mode protects the site.
- **Publishing ECH in DNS.** On the "Server" page you select a certificate source with DNS-01 validation; through its DNS provider Caddy creates the HTTPS records by which browsers find the ECH configuration. A record is created only for names that already have records in the zone.
- **Resetting a password from the command line:** `docker compose exec panel /panel reset-password <user>`, with the flags `--disable-2fa` and `--enable`.

### Fixed

- `docs/security.md` mentioned bcrypt; passwords are stored as argon2id.

### For developers

- The Caddy version is written in full in `deploy/caddy/Dockerfile`, and CI builds the test binaries from the same file: Dependabot now proposes Caddy updates.
- Once a month Dependabot proposes to update the third-party software of the integration scenarios; the scenario files have been renamed to `compose.<scenario>.yml`.
- A release is made with a single command: `scripts/release.sh <version>`.
- `TestPKIFlow` waits for the certificate by time rather than by the number of attempts: under load the test sometimes failed.

## 1.0.2 — 2026-12-23

**Important before updating.** The configuration history is now limited: by default the newest 500 versions are kept, on existing installations too. Versions beyond the limit are deleted on the first configuration apply after the update, and you cannot roll back to them; together with a version, the certificates, keys and secrets that only it referred to are deleted. To keep the whole history, set 0 in **Settings → Config history → Versions to keep** right after the update.

### Added

- History retention: a number of versions and a number of days, 0 means no limit. The currently applied version is always kept. The "Config history" page shows how many versions are stored and which limit is in effect.
- A health check for the panel container: `docker ps` shows `healthy` as long as the panel responds and the database is reachable.
- The `panel healthcheck` and `panel version` commands.
- `SECURITY.md`: report vulnerabilities through Security → Report a vulnerability.

### Fixed

- An unknown command-line argument no longer starts a second panel in a running container; it exits with an error.

## 1.0.1 — 2026-12-23

### Fixed

- Sign-in through Authentik could not be configured: the panel cut off the trailing slash in the Issuer address, and Authentik requires it. The address is stored as entered; if only the slash differs, the panel corrects it by itself.
- ECH in offline mode contacted the public ACME authorities for a certificate for the public name. Now the name gets a certificate from the default source.
- Building Caddy with DNS modules failed on the old Docker builder (the `setcap` step).

### Changed

- `docker compose up -d` installs ready-made images from GHCR. Building from source (your own changes, DNS modules for DNS-01) is done through `docker-compose.build.yml`.
- The Go module has been renamed to `github.com/zqpmv/Berth`.
- License: Apache-2.0.
- The stage reports have been removed from the README; the decisions and limitations are in `docs/design-notes.md` and `docs/limitations.md`.

### Tested with real systems

- The `test/integration` suite brings the stack up next to HAProxy, OpenTelemetry Collector, Pebble, BIND, Keycloak, Authelia and Authentik: PROXY protocol, OTLP, ECH, ACME with External Account Binding (HTTP-01, TLS-ALPN-01, DNS-01 with a wildcard), sign-in through SSO with roles from groups.

## 1.0.0 — 2026-12-22

The first stable release.

- Containers: the panel sees Docker containers through docker-socket-proxy and publishes them in a couple of clicks; there is automatic publishing by labels.
- Certificates: the built-in Caddy CA without internet access, your own certificates, ACME with DNS validation, a page for installing the root certificate.
- Sites: proxying, headers, basic auth, rules, snippets and Caddyfile fragments with a policy check.
- History: every configuration apply is saved as a version, with a diff view and rollback.
- Access: users with roles, 2FA, sign-in through OIDC (Authentik, Keycloak, Authelia), an audit log, a limit on sign-in attempts.
- Encrypted backups and restore.
- REST API, an interface in Russian and English.
