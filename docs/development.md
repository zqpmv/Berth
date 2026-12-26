# Разработка

## Тесты

```sh
# MariaDB для интеграционных тестов
docker run -d --name berth-test-db -e MARIADB_ROOT_PASSWORD=root -p 13306:3306 mariadb:12.3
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
| `test/integration/run.sh` | стек рядом с настоящими HAProxy, OTLP-коллектором, Pebble, BIND, Keycloak, Authelia, Authentik |

## Offline-тест

```sh
test/offline/run.sh          # собрать образы, прогнать проверки, удалить стек
KEEP=1 test/offline/run.sh   # оставить стек для разбора
```

Проверяет, что из сети нет выхода в интернет, проходит мастер в офлайн-режиме, выпускает сертификат встроенным CA, подключает step-ca как ACME-источник (HTTP-01 внутри сети) и получает от него сертификат, проверяет ask-эндпоинт, создаёт зашифрованную копию.

## Интеграционные сценарии

Проверки с настоящим сторонним ПО: HAProxy, OpenTelemetry Collector, Pebble, BIND, Keycloak, Authelia, Authentik. Нужны Docker и Go. Образы скачиваются перед запуском; сама тестовая сеть — `internal: true`.

```sh
test/integration/run.sh haproxy            # один сценарий
test/integration/run.sh light              # быстрые: haproxy otlp ech pebble keycloak authelia (они же в CI)
test/integration/run.sh all                # все восемь, с dns01 и authentik — около 10 минут и 2 ГБ образов
KEEP=1 test/integration/run.sh keycloak    # оставить стек для разбора
```

Устройство:

- `compose/compose.base.yml` — Caddy, панель и MariaDB, собранные из текущих исходников; `compose/compose.<сценарий>.yml` добавляет стороннее ПО.
- Проверяющая программа — тесты Go из `test/integration` с тегом `integration`. `run.sh` собирает их в один бинарник и запускает его в контейнере внутри сети сценария.
- `compose/<сценарий>.prepare.sh`, если есть, готовит то, чего нельзя держать в репозитории: ключ подписи для Authelia, образ Caddy с DNS-модулем.
- Все пароли и ключи в `compose/` — одноразовые тестовые значения.

Версии образов в `compose/compose.*.yml` закреплены; Dependabot раз в месяц предлагает обновить их одним PR, а сами сценарии в CI показывают, работает ли панель с новыми версиями. Тяжёлые сценарии (`dns01`, `authentik`) идут отдельно: раз в неделю по расписанию (`.github/workflows/heavy.yml`) и вручную. Перед слиянием такого PR запустите их на его ветке: `gh workflow run heavy.yml --ref <ветка>` — или локально. Имена файлов начинаются с `compose.`, иначе Dependabot их не читает.

## Редактор кода

`web/static/vendor/berth-editor.js` — собранный CodeMirror 6 (лежит в репозитории, Node для работы панели не нужен). Исходник — `web/editor/editor.js`: подсветка Caddyfile (StreamLanguage), автодополнение директив и матчеров из документации Caddy, JSON-режим. Подключается к `<textarea data-editor="caddyfile|json">`; textarea остаётся источником значения формы.

```sh
cd web/editor && npm ci && npm run build
```

CI пересобирает бандл и проверяет, что он совпадает с закоммиченным.

## CI

`.github/workflows/ci.yml`: golangci-lint (`.golangci.yml`), gofmt + go vet, все тесты с MariaDB-сервисом и Caddy из xcaddy (`-race`), сверка бандла редактора, offline-тест, интеграционные сценарии набора `light`, мультиархитектурные образы `linux/amd64` + `linux/arm64` (buildx + QEMU) в GHCR при push в main и по тегам `v*`.

## Выпуск релиза

1. По ходу работы записывайте заметные пользователю изменения в раздел «Не выпущено» файла `CHANGELOG.md` и в раздел «Unreleased» его перевода `CHANGELOG.en.md` — скрипт релиза не пойдёт дальше, если один из них пуст.
2. Посмотрите, каким получится описание: `scripts/release.sh 1.2.3 --dry-run`.
3. Выпустите: `scripts/release.sh 1.2.3` (или `make release VERSION=1.2.3`).

Скрипт работает только на чистой ветке `main`, совпадающей с `origin/main`, и только если CI для текущего коммита зелёный. Он переносит «Не выпущено» в раздел новой версии, ставит эту версию образам в `docker-compose.yml`, делает коммит и push, создаёт релиз на GitHub. Образы собирает CI по тегу; несколько минут после выпуска `docker-compose.yml` ссылается на образы, которых ещё нет.

Версия Caddy записана в двух строках `FROM` файла `deploy/caddy/Dockerfile`. Обновляет её Dependabot; CI берёт версию оттуда же и проверяет, что строки совпадают.

## Документация на двух языках

Исходный текст — русский (`README.md`, `docs/*.md`). Английский перевод лежит в `README.en.md`, `CHANGELOG.en.md` и `docs/en/`. Меняя документ, поправьте и его перевод; названия кнопок и полей берите из `internal/web/i18n*.go`. Тест `TestDocsTranslationsInStep` следит, чтобы у каждого документа был перевод с теми же заголовками, таблицами и командами, а ссылки в обоих языках вели на существующие файлы. `SECURITY.md` содержит оба языка в одном файле.
