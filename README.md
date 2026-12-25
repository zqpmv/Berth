# Berth

<img src="web/static/favicon.svg" width="48" align="right" alt="">

Веб-интерфейс для Caddy v2 («причал» для ваших контейнеров): видит Docker-контейнеры, публикует их в пару кликов, выпускает сертификаты встроенным CA без интернета, хранит историю конфигураций с откатом. Пользователи с ролями и 2FA, вход через SSO, зашифрованные резервные копии и REST API.

*English summary below.*

![Контейнеры](docs/screenshots/03-containers.png)

| Сайт: TLS | Клиентские сертификаты | Сервер |
|---|---|---|
| [![Вкладка TLS сайта](docs/screenshots/10-site-tls.png)](docs/screenshots/10-site-tls.png) | [![Клиентские сертификаты](docs/screenshots/42-client-cert-issued.png)](docs/screenshots/42-client-cert-issued.png) | [![Страница «Сервер»](docs/screenshots/43-server-sections.png)](docs/screenshots/43-server-sections.png) |

Остальные экраны — в [docs/screenshots](docs/screenshots).

## Быстрый старт

```sh
git clone https://github.com/zqpmv/Berth.git && cd Berth
./scripts/init-secrets.sh        # пароли MariaDB и ключ шифрования панели в ./secrets (Docker secrets)
docker compose up -d             # готовые образы из GHCR, linux/amd64 и linux/arm64
```

Сборка из исходников нужна для своих изменений и для DNS-01: в готовом образе Caddy нет модулей DNS-провайдеров. Укажите нужные в `DNS_MODULES` в `docker-compose.build.yml` и запустите:

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

1. Откройте `http://127.0.0.1:8080` на хосте. Мастер первого запуска создаст администратора, базовый домен (например, `home.lan`) и режим сертификатов.
2. Направьте `*.home.lan` на IP хоста в DNS роутера или Pi-hole.
3. Запустите тестовое приложение: `docker compose -f examples/whoami/docker-compose.yml up -d`.
4. Откройте раздел «Контейнеры», нажмите «Опубликовать» рядом с `whoami`, затем «Применить».
5. Скачайте корневой сертификат в разделе «Центр сертификации» и установите его на устройства. Инструкции для Windows, macOS, Linux, Android, iOS и Firefox есть прямо на странице.

Панель также открывается по адресу `https://panel.home.lan`, но только из локальной сети. Порт `127.0.0.1:8080` — аварийный доступ на случай, если конфигурация Caddy сломана.

Документация: [безопасность и роли](docs/security.md) · [SSO: Authentik, Keycloak, Authelia](docs/sso.md) · [резервные копии и перенос](docs/backups.md) · [REST API](docs/api.md) · [разработка, тесты, CI](docs/development.md) · [решения и отклонения от документации Caddy](docs/design-notes.md) · [покрытие директив и ограничения](docs/limitations.md) · [как сообщить об уязвимости](SECURITY.md) · [история изменений](CHANGELOG.md).

## Архитектура

```
             ┌──────────── сеть caddy ────────────┐
 :80/:443 ──▶│ caddy (xcaddy, uid 65532)           │──▶ ваши контейнеры
             │   admin API: unix-сокет /run/caddy  │
             └────────▲───────────────────────────┘
                      │ общий том caddy_run (0660)
             ┌────────┴──────────┐   сеть backend (internal)
             │ panel (distroless)│──▶ mariadb:12.3 (секреты Docker)
             │  Go + HTMX        │──▶ docker-socket-proxy (только чтение)
             └───────────────────┘
```

- **Источник истины — база данных.** Генератор (`internal/caddycfg`) — чистая функция «модель → JSON». Golden-тесты гоняют каждый эталон через `caddy validate`.
- **Применение** (`internal/apply`): сборка → отправка в Caddy → запись в БД только при успехе. Каждое применение сохраняется как версия: JSON, снимок модели, SHA-256, diff. Откат восстанавливает снимок модели, а не только JSON.
- **Оптимистическая блокировка:** `POST /config/` с `If-Match`; при 412 — повтор.
- **Reconciler** раз в минуту сравнивает живой конфиг Caddy с последней применённой версией и восстанавливает его после ручных правок или рестарта без `--resume`.
- **Автообнаружение** (`internal/discovery`): Docker API через socket-proxy. Порты берутся из меток, EXPOSE, опубликованных портов, активного зондирования (TLS → HTTP) и, при включённом write-режиме, из `/proc/net/tcp`. События приходят живьём и доходят до браузера через SSE.

## Права доступа

| Компонент | Что может |
|---|---|
| docker-socket-proxy | По умолчанию `CONTAINERS`, `NETWORKS`, `EVENTS`, `INFO`, без `POST`, то есть только чтение. |
| `docker-compose.write.yml` | Добавляет `POST` и `EXEC`: кнопку «Подключить к сети caddy» и чтение портов изнутри контейнера. **Запись в Docker равна root на хосте**, поэтому включайте её осознанно. |
| caddy, panel | Не root (65532), `cap_drop: ALL`, `no-new-privileges`, корневая файловая система только для чтения (запись — в тома и tmpfs). Порты 80/443 открываются через sysctl `ip_unprivileged_port_start`, без `CAP_NET_BIND_SERVICE`. |
| admin API | Только unix-сокет с правами 0660 в томе, который смонтирован лишь в caddy и panel. TCP-порта 2019 нет. |

## Тесты

```sh
make test CADDY_BIN=$(which caddy) PANEL_TEST_DSN='root:pw@tcp(127.0.0.1:3306)/'
# браузерный E2E (playwright-go, без Node-проекта):
go run github.com/mxschmitt/playwright-go/cmd/playwright install chromium
SCREENSHOTS_DIR=docs/screenshots go test -tags browser -run Browser ./internal/web/
```

Offline-тест всего стека в Docker-сети `internal: true` со step-ca: `test/offline/run.sh`. Сценарии с настоящими HAProxy, OTLP-коллектором, Pebble, BIND, Keycloak, Authelia и Authentik: `test/integration/run.sh all`. Подробно — [docs/development.md](docs/development.md).

Без `CADDY_BIN` и `PANEL_TEST_DSN` интеграционные тесты пропускаются, юнит-тесты выполняются. `CADDY_DNS_BIN` — Caddy, собранный xcaddy с `github.com/caddy-dns/cloudflare`; с ним golden-тесты DNS-01 тоже проходят через `caddy validate`.

Полный выпуск сертификата по ACME (HTTP-01) от собственного `acme_server` требует портов 80/443, поэтому идёт в одноразовом user+net namespace без root:

```sh
go test -c -o /tmp/web.test ./internal/web/
printf '127.0.0.1 localhost acme.test issued.test\n' > /tmp/hosts.test
cd internal/web && unshare -rnm sh -c 'mount --bind /tmp/hosts.test /etc/hosts && ip link set lo up &&
  PANEL_TEST_STD_PORTS=1 PANEL_TEST_DSN=... CADDY_BIN=... /tmp/web.test -test.run TestLocalACMEIssuance -test.v'
```

## Лицензия

[Apache License 2.0](LICENSE). © 2026 zqpmv.

## English summary

Berth (formerly Caddy Panel) is a Go + HTMX web UI for Caddy v2. It discovers Docker containers, publishes them in two clicks, issues certificates from Caddy's internal CA (works fully offline) or Let's Encrypt, and versions every config with diff and rollback.

Quick start: `./scripts/init-secrets.sh && docker compose up -d` (released images from GHCR; add `-f docker-compose.build.yml --build` to build from source), then open `http://127.0.0.1:8080`.

The database is the source of truth. The generator is a pure function golden-tested against `caddy validate`. The admin API is reachable only over a 0660 unix socket. The Docker socket is accessed through a read-only proxy.

Full PKI: several CAs with root/intermediate import, Caddy as an ACME server for the LAN, a directory of external ACME sources (step-ca, another Caddy, Let's Encrypt, ZeroSSL; EAB, DNS-01, trusted roots, fallback to the internal CA), uploaded certificates with expiry warnings, wildcard certificates, offline mode and a read-only certificate inventory. Private keys and credentials are encrypted with AES-256-GCM (`PANEL_SECRET_KEY_FILE`) and handed to Caddy as 0600 files.

Rules and directives: ordered handle/route/handle_path rules with 12 matcher types and named matchers, load balancing with active/passive health checks and transport options (JSON checked against Caddy's own adaptation), basic_auth (encrypted bcrypt hashes) and forward_auth presets (Authelia, authentik, tinyauth, oauth2-proxy), headers/encode/request_body, error pages, snippets (`import` and `invoke`), one-click templates and a per-site Caddyfile escape hatch. Fragments are adapted by Caddy itself (`POST /adapt`) and checked against a policy that keeps editors away from Caddy's admin socket and data. Global raw JSON apps and a modules page complete it.

Server operations: a Server page with Caddy's documented global options (logging, metrics incl. OTLP, TLS automation, per-port server options, global error pages; JSON checked against `caddy adapt`), per-site access logs with field filters, a live log viewer (SSE) with certificate events, a metrics dashboard and a LAN-only Prometheus template, Caddyfile import through `POST /adapt`, and opt-in auto-publishing by `berth.enable=true` labels (`caddy-panel.*` still accepted).

Security and polish: Admin/Editor/Viewer roles, TOTP 2FA with recovery codes, OIDC single sign-on (Authentik, Keycloak, Authelia; PKCE, group→role mapping on every login, UserInfo fallback, no takeover of password accounts), strict session cookies with CSRF and rate limiting, sign-out everywhere, an audit log linked to config versions, password-encrypted backups (Argon2id + AES-256-GCM) of the whole database plus the CA keys with scheduled backups and version-checked restore — a backup restored on another machine brings back the sites and the same root CA — a REST API with scoped tokens and an OpenAPI 3.1 spec, a CodeMirror 6 editor under a strict CSP, On-Demand TLS gated by the panel's permission endpoint, `tls.certificates.automate`, read-only non-root containers, GitHub Actions CI (golangci-lint, tests, offline test, amd64/arm64 images) and an offline test on an `internal: true` network with step-ca.

Everything is tested against real Caddy 2.11.9 (including a full ACME issuance from its own `acme_server`), MariaDB 12.3 LTS and headless Chromium. The Docker stack was brought up from scratch and checked end to end (publish, HTTPS, custom certificates, Caddy restart). `auto_https prefer_wildcard` is documented but missing in Caddy 2.11.9, so wildcards are done without it.

Licensed under the [Apache License 2.0](LICENSE).
