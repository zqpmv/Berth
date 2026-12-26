# Development

*Translated from the [Russian original](../development.md), which is the source of truth.*

## Tests

```sh
# MariaDB for the integration tests
docker run -d --name berth-test-db -e MARIADB_ROOT_PASSWORD=root -p 13306:3306 mariadb:12.3
# Caddy: the plain build and one with a DNS provider (for the DNS-01 golden tests)
xcaddy build v2.11.9 --output ~/bin/caddy
xcaddy build v2.11.9 --with github.com/caddy-dns/cloudflare --output ~/bin/caddy-dns

PANEL_TEST_DSN='root:root@tcp(127.0.0.1:13306)/' CADDY_BIN=~/bin/caddy CADDY_DNS_BIN=~/bin/caddy-dns \
  go test -count=1 ./...
```

`PANEL_TEST_LOG=1` prints the panel log from the e2e tests to stderr.

| Test | What it checks |
|---|---|
| `internal/caddycfg` golden | generator → reference JSON → `caddy validate` |
| `internal/web` e2e | real Caddy + MariaDB: publishing, HTTPS, PKI, rules, server, import |
| `TestUsersRolesTOTPAndTokens` | roles, 2FA, code replay, recovery codes, API tokens and their restriction by role |
| `TestOIDCLogin` | SSO with a test provider: PKCE, nonce, groups → roles, UserInfo, protection against account takeover |
| `TestBackupRestoreOnAnotherMachine` | a backup from machine 1 is restored on machine 2 (a different key, database and storage); the certificates verify against the root of machine 1 |
| `TestOnDemandTLS` | the ask endpoint and issuance on the first request |
| `-tags browser TestBrowserFlow` | headless Chromium: the whole interface, with no console or CSP errors; screenshots in `SCREENSHOTS_DIR` |
| `test/offline/run.sh` | the whole stack in a Docker network with `internal: true` + step-ca + whoami |
| `test/integration/run.sh` | the stack next to real HAProxy, an OTLP collector, Pebble, BIND, Keycloak, Authelia and Authentik |

## Offline test

```sh
test/offline/run.sh          # build the images, run the checks, remove the stack
KEEP=1 test/offline/run.sh   # keep the stack for inspection
```

It checks that the network has no route to the internet, completes the setup wizard in offline mode, issues a certificate with the built-in CA, connects step-ca as an ACME source (HTTP-01 inside the network) and obtains a certificate from it, checks the ask endpoint, and creates an encrypted backup.

## Integration scenarios

Checks with real third-party software: HAProxy, OpenTelemetry Collector, Pebble, BIND, Keycloak, Authelia, Authentik. Docker and Go are required. The images are downloaded before the run; the test network itself is `internal: true`.

```sh
test/integration/run.sh haproxy            # one scenario
test/integration/run.sh light              # the fast ones: haproxy otlp ech pebble keycloak authelia (the same set as in CI)
test/integration/run.sh all                # all eight, with dns01 and authentik: about 10 minutes and 2 GB of images
KEEP=1 test/integration/run.sh keycloak    # keep the stack for inspection
```

How it works:

- `compose/compose.base.yml` is Caddy, the panel and MariaDB built from the current sources; `compose/compose.<scenario>.yml` adds the third-party software.
- The checker is a set of Go tests in `test/integration` with the `integration` build tag. `run.sh` builds them into a single binary and runs it in a container inside the scenario network.
- `compose/<scenario>.prepare.sh`, if present, prepares what cannot be kept in the repository: the signing key for Authelia, the Caddy image with the DNS module.
- All passwords and keys in `compose/` are one-off test values.

The image versions in `compose/compose.*.yml` are pinned; once a month Dependabot proposes updating them in a single PR, and the scenarios in CI show whether the panel works with the new versions. The heavy scenarios (`dns01`, `authentik`) run separately: once a week on a schedule (`.github/workflows/heavy.yml`) and on manual dispatch. Before merging such a PR, run them on its branch: `gh workflow run heavy.yml --ref <branch>`, or locally. The file names start with `compose.`; otherwise Dependabot does not read them.

## Code editor

`web/static/vendor/berth-editor.js` is a prebuilt CodeMirror 6 bundle (it is kept in the repository; Node is not needed to run the panel). The source is `web/editor/editor.js`: Caddyfile highlighting (StreamLanguage), autocompletion of directives and matchers from the Caddy documentation, and a JSON mode. It attaches to `<textarea data-editor="caddyfile|json">`; the textarea remains the source of the form value.

```sh
cd web/editor && npm ci && npm run build
```

CI rebuilds the bundle and checks that it matches the committed one.

## CI

`.github/workflows/ci.yml`: golangci-lint (`.golangci.yml`), gofmt + go vet, all tests with a MariaDB service and Caddy from xcaddy (`-race`), the editor bundle check, the offline test, the integration scenarios of the `light` set, and multi-architecture images for `linux/amd64` + `linux/arm64` (buildx + QEMU) pushed to GHCR on a push to main and on `v*` tags.

## Making a release

1. As you work, record user-visible changes in the "Не выпущено" ("Unreleased") section of `CHANGELOG.md` and in the "Unreleased" section of its translation, `CHANGELOG.en.md`: the release script will not proceed if either of them is empty.
2. See what the description will look like: `scripts/release.sh 1.2.3 --dry-run`.
3. Release: `scripts/release.sh 1.2.3` (or `make release VERSION=1.2.3`).

The script works only on a clean `main` branch that matches `origin/main`, and only if CI for the current commit is green. It moves "Unreleased" into the section of the new version, sets that version for the images in `docker-compose.yml`, commits and pushes, and creates a release on GitHub. CI builds the images from the tag; for a few minutes after the release `docker-compose.yml` refers to images that do not exist yet.

The Caddy version is set in the two `FROM` lines of `deploy/caddy/Dockerfile`. Dependabot updates it; CI takes the version from the same place and checks that the lines match.

## Documentation in two languages

The source text is Russian (`README.md`, `docs/*.md`). The English translation is in `README.en.md`, `CHANGELOG.en.md` and `docs/en/`. When you change a document, update its translation too; take the names of buttons and fields from `internal/web/i18n*.go`. The `TestDocsTranslationsInStep` test checks that every document has a translation with the same headings, tables and commands, and that the links in both languages lead to files that exist. `SECURITY.md` holds both languages in one file.
