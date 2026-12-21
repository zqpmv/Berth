# Разработка

## Тесты

```sh
# MariaDB для интеграционных тестов
docker run -d --name berth-test-db -e MARIADB_ROOT_PASSWORD=root -p 13306:3306 mariadb:11.8
# Caddy: обычный и с DNS-провайдером (для golden-тестов DNS-01)
xcaddy build v2.11.9 --output ~/bin/caddy
xcaddy build v2.11.9 --with github.com/caddy-dns/cloudflare --output ~/bin/caddy-dns

PANEL_TEST_DSN='root:root@tcp(127.0.0.1:13306)/' CADDY_BIN=~/bin/caddy CADDY_DNS_BIN=~/bin/caddy-dns \
  go test -count=1 ./...
```

`PANEL_TEST_LOG=1` выводит лог панели из e2e-тестов в stderr.

| Тест | Что проверяет |
|---|---|
| `internal/caddycfg` golden | генератор → эталонный JSON → `caddy validate` |
| `internal/web` e2e | реальные Caddy + MariaDB: публикация, HTTPS, PKI, правила, сервер, импорт |
| `TestUsersRolesTOTPAndTokens` | роли, 2FA, повтор кода, коды восстановления, API-токены и их ограничение ролью |
| `TestOIDCLogin` | SSO с тестовым провайдером: PKCE, nonce, группы → роли, UserInfo, защита от захвата аккаунта |
| `TestBackupRestoreOnAnotherMachine` | копия с машины 1 восстановлена на машине 2 (другой ключ, БД, хранилище) — сертификаты проверяются корнем машины 1 |
| `TestOnDemandTLS` | ask-эндпоинт и выпуск по первому запросу |
| `-tags browser TestBrowserFlow` | headless Chromium: весь интерфейс, без ошибок консоли и CSP; скриншоты в `SCREENSHOTS_DIR` |
| `test/offline/run.sh` | весь стек в Docker-сети `internal: true` + step-ca + whoami |

## Offline-тест

```sh
test/offline/run.sh          # собрать образы, прогнать проверки, удалить стек
KEEP=1 test/offline/run.sh   # оставить стек для разбора
```

Проверяет, что из сети нет выхода в интернет, проходит мастер в офлайн-режиме, выпускает сертификат встроенным CA, подключает step-ca как ACME-источник (HTTP-01 внутри сети) и получает от него сертификат, проверяет ask-эндпоинт, создаёт зашифрованную копию.

## Редактор кода

`web/static/vendor/berth-editor.js` — собранный CodeMirror 6 (лежит в репозитории, Node для работы панели не нужен). Исходник — `web/editor/editor.js`: подсветка Caddyfile (StreamLanguage), автодополнение директив и матчеров из документации Caddy, JSON-режим. Подключается к `<textarea data-editor="caddyfile|json">`; textarea остаётся источником значения формы.

```sh
cd web/editor && npm ci && npm run build
```

CI пересобирает бандл и проверяет, что он совпадает с закоммиченным.

## CI

`.github/workflows/ci.yml`: golangci-lint (`.golangci.yml`), gofmt + go vet, все тесты с MariaDB-сервисом и Caddy из xcaddy (`-race`), сверка бандла редактора, offline-тест, мультиархитектурные образы `linux/amd64` + `linux/arm64` (buildx + QEMU) в GHCR при push в main и по тегам `v*`.
