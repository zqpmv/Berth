# Berth

<img src="web/static/favicon.svg" width="48" align="right" alt="">

Веб-интерфейс для Caddy v2 («причал» для ваших контейнеров): видит Docker-контейнеры, публикует их в пару кликов, выпускает сертификаты встроенным CA без интернета, хранит историю конфигураций с откатом. Пользователи с ролями и 2FA, вход через SSO, зашифрованные резервные копии и REST API.

*English summary below.*

![Контейнеры](docs/screenshots/03-containers.png)

## Быстрый старт

```sh
./scripts/init-secrets.sh        # пароли MariaDB и ключ шифрования панели в ./secrets (Docker secrets)
docker compose up -d --build
```

1. Откройте `http://127.0.0.1:8080` на хосте. Мастер первого запуска создаст администратора, базовый домен (например, `home.lan`) и режим сертификатов.
2. Направьте `*.home.lan` на IP хоста в DNS роутера или Pi-hole.
3. Запустите тестовое приложение: `docker compose -f examples/whoami/docker-compose.yml up -d`.
4. Откройте раздел «Контейнеры», нажмите «Опубликовать» рядом с `whoami`, затем «Применить».
5. Скачайте корневой сертификат в разделе «Центр сертификации» и установите его на устройства. Инструкции для Windows, macOS, Linux, Android, iOS и Firefox есть прямо на странице.

Панель также открывается по адресу `https://panel.home.lan`, но только из локальной сети. Порт `127.0.0.1:8080` — аварийный доступ на случай, если конфигурация Caddy сломана.

Документация: [безопасность и роли](docs/security.md) · [SSO: Authentik, Keycloak, Authelia](docs/sso.md) · [резервные копии и перенос](docs/backups.md) · [REST API](docs/api.md) · [разработка, тесты, CI](docs/development.md).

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

Offline-тест всего стека в Docker-сети `internal: true` со step-ca: `test/offline/run.sh`. Подробно — [docs/development.md](docs/development.md).

Без `CADDY_BIN` и `PANEL_TEST_DSN` интеграционные тесты пропускаются, юнит-тесты выполняются. `CADDY_DNS_BIN` — Caddy, собранный xcaddy с `github.com/caddy-dns/cloudflare`; с ним golden-тесты DNS-01 тоже проходят через `caddy validate`.

Полный выпуск сертификата по ACME (HTTP-01) от собственного `acme_server` требует портов 80/443, поэтому идёт в одноразовом user+net namespace без root:

```sh
go test -c -o /tmp/web.test ./internal/web/
printf '127.0.0.1 localhost acme.test issued.test\n' > /tmp/hosts.test
cd internal/web && unshare -rnm sh -c 'mount --bind /tmp/hosts.test /etc/hosts && ip link set lo up &&
  PANEL_TEST_STD_PORTS=1 PANEL_TEST_DSN=... CADDY_BIN=... /tmp/web.test -test.run TestLocalACMEIssuance -test.v'
```

## Отчёт по этапам 1–2

### Сделано

**Этап 1 — каркас.** Сделаны:
- docker-compose из четырёх сервисов;
- мастер первого запуска и вход (argon2id, ограничение попыток, сессии в БД, «выйти на всех устройствах»);
- CSRF и строгий CSP без `unsafe-inline` и `unsafe-eval` (используется CSP-сборка Alpine);
- модель данных и миграции goose;
- генератор JSON с golden-тестами;
- загрузка конфигурации через admin API;
- история версий с diff и откатом;
- reconciler;
- журнал аудита.

**Этап 2 — MVP.** Сделаны:
- сайты с `reverse_proxy`: несколько апстримов, схемы http, https и h2c, флаги «только LAN» и «страница обслуживания»;
- обнаружение контейнеров с живым обновлением;
- кнопка «Опубликовать» с предзаполнением и предпросмотром «что произойдёт»;
- режимы TLS «встроенный CA» и «Let's Encrypt HTTP-01»;
- офлайн-режим, который не даёт включить ACME;
- скачивание корня в PEM, DER и `.mobileconfig`, публичная страница раздачи корня;
- инструкции по установке корня для семи платформ;
- статус бэкенда и сертификата для каждого сайта;
- показ конфигурации сайта в виде Caddyfile;
- ru/en, светлая и тёмная тема, адаптивная вёрстка.

### Проверено

- `caddy validate` (v2.11.9) — все 9 golden-конфигов.
- Интеграция с настоящим Caddy:
  - публикация, затем HTTPS-запрос; цепочка сертификата проверяется против корня из `/pki/ca/local`;
  - Caddy отвергает неверный конфиг, при этом старый остаётся рабочим;
  - устаревший Etag даёт 412.
- MariaDB 11.8: миграции, конфликт хостов, каскадное удаление.
- HTTP-сценарий целиком:
  - мастер первого запуска;
  - CSRF, cross-origin и защита от повторного запуска мастера;
  - публикация с конфликтом имён;
  - живой HTTPS через Caddy;
  - удаление и откат;
  - офлайн-блокировка ACME;
  - ограничение попыток входа.
- Браузер (Chromium, playwright-go):
  - сценарий «Опубликовать → Применить» укладывается в два клика;
  - в консоли нет ошибок;
  - снимки экрана лежат в `docs/screenshots/`.

### Проверено в Docker (29.1, compose 2.40)

`docker compose up -d --build` с нуля: все четыре сервиса поднимаются, MariaDB healthy, панель подключается к Caddy через unix-сокет `0660`. Мастер первого запуска → публикация `examples/whoami` → `https://whoami.home.lan` и `https://panel.home.lan` отвечают с сертификатом встроенного CA, HTTP перенаправляется на HTTPS, после `docker restart` Caddy всё продолжает работать. Панель — uid 65532, read-only rootfs, `cap_drop: ALL`.

При первой проверке нашлись и исправлены две ошибки поставки:
1. Бинарник из `caddy:builder` несёт file capability `cap_net_bind_service`; с `cap_drop: ALL` и `no-new-privileges` ядро отказывалось его запускать («Operation not permitted»). Capability снимается в Dockerfile (`setcap -r`), порты открывает sysctl.
2. Docker compose монтирует файловые секреты с правами хоста, и панель (uid 65532) не могла прочитать файлы 0600. Теперь `init-secrets.sh` делает каталог `secrets/` 0700, а файлы — 0644. Если секреты уже созданы, просто запустите скрипт ещё раз.

### Отклонения от ТЗ (по документации Caddy)

1. **`If-Match` на `POST /load` игнорируется.** Это проверено на Caddy 2.11.9: запрос с заведомо неверным Etag проходит. Поэтому оптимистическая блокировка делается через `POST /config/` с `If-Match` (документированный путь, возвращает 412).
2. **Порядок зондирования TLS → HTTP**, а не HTTP → TLS. HTTPS-серверы часто отвечают на обычный HTTP кодом `400`, и порт ошибочно определялся бы как HTTP.
3. **Шаблоны — `html/template`**, а не templ. ТЗ допускает оба варианта; так в сборке не нужен генератор кода.
4. **Сертификаты встроенного CA живут 12 часов.** Поэтому порог «истекает через 7 дней» здесь не работает. Предупреждение показывается, когда осталось меньше 1/6 срока жизни (Caddy продлевает на 1/3), то есть только когда продление действительно сломано.

## Отчёт по этапу 3 — PKI

![ACME-сервер](docs/screenshots/18-acme-server.png)

### Сделано

- **Центры сертификации** (`/pki`): сколько угодно CA в блоке `pki` — имя, `root_common_name`, `intermediate_common_name`, `intermediate_lifetime`, `maintenance_interval`, `renewal_window_ratio`; `install_trust` всегда `false`. Импорт своего корня (и промежуточного) с ключами: проверяется, что корень — самоподписанный CA, промежуточный подписан этим корнем, ключи подходят к сертификатам. Для каждого CA — скачивание PEM/DER/`.mobileconfig` в панели и на публичной странице. CA, который используется сайтом или ACME-сервером, удалить нельзя.
- **Caddy как ACME-сервер**: `acme_server` на отдельном хосте с `ca`, `lifetime`, `resolvers`, `challenges`, `allow_wildcard_names`, `allow`/`deny` (домены и IP-диапазоны), защита «только LAN» включена по умолчанию. Directory URL с кнопкой копирования и примеры для Caddy, certbot, acme.sh, Traefik и Proxmox.
- **Источники сертификатов** (`/issuers`): каталог ACME-серверов — directory URL, доверенный корень (файл или корень нашего CA), email, EAB `key_id`/`mac_key`, challenge http-01 / tls-alpn-01 / dns-01, `preferred_chains`, `key_type`. Шаблоны step-ca, Caddy, Let's Encrypt (+staging), ZeroSSL. Кнопка «Проверить» запрашивает directory, доверяя только указанному корню, и показывает, нужен ли EAB.
- **Режимы TLS сайта**: встроенный CA (выбор CA), свой ACME, публичный ACME, загруженный сертификат, без TLS. Для ACME — резерв «встроенный CA» (цепочка issuers: сначала ACME, затем internal).
- **DNS-01**: список провайдеров берётся из собранных в Caddy модулей `dns.providers.*` (`caddy list-modules` в entrypoint). Учётные данные вводятся как `key=value`, хранятся зашифрованными и не попадают в сохранённые версии конфигурации.
- **Wildcard** (`/certs`): один сертификат `*.домен` на все субдомены — через встроенный CA, свой ACME или публичный ACME с DNS-01.
- **Свои сертификаты**: загрузка сертификата с цепочкой и ключа, проверка пары, выбор в режиме «Свои файлы» (`load_files` + `tls_connection_policies` по SNI, имена исключаются из автоматизации через `skip_certificates`). Предупреждение за N дней до истечения (по умолчанию 14) — на странице сертификатов и в обзоре.
- **Офлайн-режим**: публичные источники и публичный ACME запрещены, `disable_ocsp_stapling` включён, сайты с «интернет-режимом» переводятся на встроенный CA.
- **Инвентарь**: чтение `certificates/` из тома Caddy (только чтение) — имена, издатель, папка источника, срок, статус «действует / в окне продления / истёк», привязка к сайту.
- **Хранение секретов**: ключи и учётные данные — в таблице `blobs`, AES-256-GCM, ключ в Docker secret `panel_key` (`PANEL_SECRET_KEY_FILE`). Caddy получает их файлами 0600 в томе `caddy_files` (у Caddy он только для чтения). Без ключа шифрования импорт и загрузка отключены с понятным сообщением.

### Проверено

- `caddy validate` (2.11.9) — 17 golden-конфигов, включая импортированный CA, свой ACME, свой сертификат, DNS-01 (сборка xcaddy + cloudflare), `acme_server`, wildcard и офлайн.
- Интеграция с настоящим Caddy и MariaDB (`TestPKIFlow`):
  - импорт корня и промежуточного; сайт с этим CA проверяется против импортированного корня, издатель — наш промежуточный; чужой промежуточный отклоняется;
  - файлы ключей лежат с правами 0600, в сохранённой версии конфигурации нет `PRIVATE KEY`;
  - загруженный сертификат отдаётся как есть, неподходящий ключ отклоняется, соседние сайты не ломаются;
  - wildcard-сайт получает сертификат с SAN `*.wild.lan`;
  - ACME directory отвечает; «Проверить» проходит с правильным корнем и предупреждает с чужим;
  - офлайн-режим отклоняет публичный источник; инвентарь показывает сертификаты; откат проходит.
- **Полный выпуск по ACME** (`TestLocalACMEIssuance`, в namespace на портах 80/443): Caddy получает сертификат от собственного `acme_server` через HTTP-01 и отдаёт его.
- Браузер: новые страницы без ошибок в консоли, снимки 18–22 в `docs/screenshots/`.

### Не проверено

- В Docker проверено: импорт CA и загрузка сертификата пишут ключи в том `caddy_files` (0600, у Caddy только чтение), сайт со своим сертификатом отдаёт его с проверкой цепочки, инвентарь читает `caddy_data`.
- Публичный ACME (Let's Encrypt, ZeroSSL, DNS-01 у реального провайдера) — нужен интернет и домен.
- step-ca как внешний источник — проверен только сценарий «другой Caddy».

### Отклонения от ТЗ

1. **`auto_https prefer_wildcard` в Caddy 2.11.9 нет**, хотя документация его упоминает: Caddyfile его отвергает, модуля в бинарнике нет. Поэтому wildcard делается так: имя `*.домен` автоматизируется отдельно, а хосты под ним не добавляются в автоматизацию. Caddy 2.10+ сам использует подходящий wildcard-сертификат для субдоменов.
2. **Откат не восстанавливает удалённые ключи.** Версии хранят ссылки на blob'ы; когда CA или сертификат удаляют, их ключи стираются из базы. Откат к версии до удаления не применится и сообщит, что файл нужно загрузить заново (для DNS/EAB-секретов — «stored secret is missing»); текущая конфигурация при этом остаётся рабочей. Так удалённый ключ действительно перестаёт существовать.

### Отложено

On-Demand TLS с ask-эндпоинтом, `tls_automate_names`, глобальные и сайтовые опции TLS (protocols, ciphers, client_auth), журнал событий сертификатов (`cert_obtained`/`cert_failed`).

## Отчёт по этапу 4 — правила и директивы

![Правила сайта](docs/screenshots/25-rules.png)

### Сделано

- **Вкладки сайта:** «Основное» (прежняя форма), «Балансировка», «Правила», «Доступ и заголовки», «Дополнительно».
- **Балансировка и проверки здоровья** (`reverse_proxy`): все 12 политик `lb_policy` с параметром, `lb_retries`/`lb_try_*`; активные и пассивные health checks; `header_up`/`header_down`; `trusted_proxies`; транспорт (таймауты, keepalive, версии HTTP, compression off, `tls_trust_pool` из загруженного PEM); буферы и потоки. JSON генерируется напрямую. Тест `TestProxyMatchesCaddyfile` сравнивает его с тем, что даёт сам `caddy adapt` для эквивалентного Caddyfile: 14 комбинаций, совпадение полное.
- **Правила:** упорядоченный список с группами `handle` (первое совпадение), `route` (по порядку) и `handle_path` (с отрезанием префикса). Есть кнопки «выше/ниже», «выключить» и комментарии.
  - Условия: `path`, `path_regexp`, `host`, `method`, `header`, `header_regexp`, `query`, `protocol`, `remote_ip`, `client_ip`, `expression`, `file`, каждое можно инвертировать (NOT). Строки объединяются через И, значения в одной строке — через ИЛИ. Есть именованные `@matchers`.
  - Действия: proxy, redir, respond, file_server (+SPA), php_fastcgi, rewrite, uri, abort, error и свой Caddyfile.
- **Доступ и заголовки:**
  - разрешённые CIDR;
  - `basic_auth`: пароль хешируется bcrypt, хеш шифруется ключом панели, в истории скрыт;
  - `forward_auth` с пресетами Authelia, authentik, tinyauth и oauth2-proxy, конфиги взяты из документации каждого проекта;
  - заголовки безопасности, CSP, `header`, `request_header`, `encode`, `request_body`.
- **Аварийный выход:** фрагмент Caddyfile на сайт, снипеты (`import` с аргументами и именованные маршруты для `invoke`), страницы ошибок (`handle_errors`).
  - Всё это собирается в один фрагмент и отправляется в **Caddy `POST /adapt`**, поэтому ошибки показывает сам Caddy, с номером строки.
  - Результат хранится в сайте (`options.compiled` + SHA-256 текста), генератор остаётся чистой функцией. Если снипет изменился, а сайт не перепроверен, Build отказывает с понятной ошибкой.
  - Изменение снипета перепроверяет все сайты; если хоть один не проходит, ничего не сохраняется.
- **Политика для фрагментов** (их редактирует роль editor). Запрещены:
  - `import` файлов, `{$ENV}`, `{env.*}`, `{file.*}`;
  - `bind`/`log`/`tls`/`acme_server`;
  - выход за свой блок и несбалансированные скобки;
  - `root` и unix-апстримы в `/data`, `/config`, `/run/caddy`, `/etc`… а также пути с плейсхолдерами;
  - обработчик `acme_server`.
  
  Проверяется уже адаптированный JSON, а не только текст.
- **Шаблоны в один клик:** только LAN, режим обслуживания, www → без www, статический сайт, SPA, заголовки безопасности, 4 пресета forward_auth. Для статики в compose смонтирована `./srv` → `/srv:ro`.
- **Глобальные приложения в сыром JSON** (Настройки → «Глобальные приложения»): с предпросмотром diff; `http`/`tls`/`pki` запрещены.
- **Страница «Модули Caddy»:** список из `caddy list-modules` по пространствам имён, со ссылками на документацию.
- **Откат** восстанавливает и снипеты (они входят в снимок версии). Миграция `00003` добавляет `sites.options`.

### Покрытие директив Caddyfile (41 из документации 2.11)

| Где | Директивы |
|---|---|
| Формы | `reverse_proxy` (+ все подопции LB/health/transport), `handle`, `handle_path`, `route`, `redir`, `respond`, `rewrite`, `uri`, `abort`, `error`, `file_server`, `root`, `try_files` (SPA), `php_fastcgi`, `basic_auth`, `forward_auth`, `header`, `request_header`, `encode`, `request_body`, `handle_errors`, `import`, `invoke`, `tls` (этап 3) |
| Страница CA | `acme_server` (этап 3) |
| Фрагмент Caddyfile | `fs`, `intercept`, `map`, `method`, `metrics`, `push`, `timeouts`, `tracing`, `vars`, `log_append`, `log_skip`, `log_name`, `log_level` |
| Не на уровне сайта | `bind`, `log` — настройки сервера; во фрагментах запрещены, формы на этапе 5 |

`TestDirectiveCoverage` прогоняет пример каждой директивы через `caddy adapt` → извлечение → Build → `caddy validate`.

### Проверено

- `gofmt`, `go vet` (и с `-tags browser`).
- `go test ./...` с настоящими Caddy 2.11.9, Caddy+cloudflare (DNS-01) и MariaDB 11.8: все пакеты зелёные. Новые тесты:
  - `TestProxyMatchesCaddyfile`, `TestDirectiveCoverage`, `TestFullSiteCompiles` (все формы сразу), `TestForwardAuthPresets`;
  - `TestFragmentPolicy` (14 попыток обхода), `TestCheckBraces`, модельные тесты;
  - e2e `TestRulesFlow`, через настоящий Caddy:
    - балансировка: нездоровый бэкенд исключается;
    - handle/handle_path/matcher/redir, выключение правила;
    - basic_auth 401/200, хеш скрыт в истории;
    - снипеты и `invoke`; изменение снипета применяется к сайту, сломанный снипет отклоняется;
    - страница ошибки 404, отказ политики не трогает работающий конфиг;
    - сырые приложения, откат снипетов.
- Браузерный тест со скриншотами 23–29 (`docs/screenshots`).
- Docker: стек пересобран и поднят поверх данных этапа 3.
  - Миграция 00003 применилась, все страницы отвечают 200, на странице модулей 136 модулей.
  - На сайте `files.home.lan` (свой сертификат) правило `/ping`, шаблон заголовков безопасности и basic_auth работают (401 без пароля, 200 с HSTS), фрагмент с `/data` отклонён (422).
  - Шаблон «Статический сайт» отдал `./srv/files/index.html`. Ошибок в логах Caddy нет.

### Проверить вручную

1. Сайт → «Балансировка»: добавьте второй бэкенд, включите `health_uri` и остановите один контейнер. Запросы должны идти только на живой.
2. «Правила»: добавьте `handle_path /api/*` → другой контейнер и `redir`. Проверьте порядок кнопками ↑↓.
3. «Доступ»: создайте пользователя basic_auth. В «Истории» в diff вместо хеша должно стоять `[redacted]`.
4. «Снипеты»: создайте снипет, подключите его к двум сайтам, затем сломайте его. Сохранение должно быть отклонено, сайты продолжат работать.
5. «Дополнительно»: попробуйте `root * /data` или `reverse_proxy unix//run/caddy/admin.sock`. Должен быть отказ.

### Отклонения и решения

- **Аварийный выход на уровне сайта — Caddyfile, а не сырой JSON.** Его адаптирует сам Caddy, поэтому семантика директив и порядок выполнения точно как в документации. Сырой JSON есть на уровне глобальных `apps`.
- **Порядок выполнения:**
  - внутри фрагмента действует стандартный порядок директив Caddyfile, то есть `redir`/`header` из фрагмента выполняются раньше `basic_auth`, как в Caddy;
  - правила панели идут одним блоком `route` в порядке списка, после авторизации;
  - запасной `reverse_proxy` сайта стоит в самом конце.
- **Плейсхолдеры:** сокращения Caddyfile (`{remote_host}`, `{host}`…) в полях форм раскрываются генератором так же, как это делает адаптер Caddyfile.
- **Аргументы с `/`:** в `redir`/`rewrite`/`respond`/`error` панель всегда пишет явный `*`, потому что аргумент, начинающийся с `/`, Caddy считает matcher'ом.
- **CodeMirror не встроен.** Вместо него textarea с моноширинным шрифтом и вставкой табуляции (Esc, затем Tab — выход из поля). Ошибки с номером строки приходят от Caddy. Сборку CodeMirror через esbuild переношу на этап 6.
- Шаблон «HTTP → HTTPS для порта» не сделан: Caddy перенаправляет на HTTPS сам (automatic HTTPS).
- `templates` во фрагментах запрещена (как и свой шаблон для `file_server browse`): шаблон может прочитать окружение Caddy (`{{env}}`) и любой его файл, включая ключ корневого CA (`{{placeholder "file.…"}}`), и проверка текста фрагмента этого не видит. Сайты, сохранённые с `templates` раньше, работают до первого изменения.

### Отложено

Формы для `log`/`log_*` и серверных `bind`/`timeouts` (этап 5); сайтовые опции TLS (protocols, ciphers, client_auth); импорт готового Caddyfile; CodeMirror.

## Отчёт по этапу 5 — сервер и эксплуатация

Глобальные опции, логи, метрики, импорт Caddyfile и автопубликация по меткам.

### Сделано

- **Страница «Сервер»** (только admin). Каждое поле — опция из документации Caddy 2.11; пустое поле — значение Caddy по умолчанию.
  - Общие: `debug`, `default_bind`, `grace_period`, `shutdown_delay`, `order`, `auto_https` с пояснением каждого режима.
  - Логи: лог по умолчанию и именованные логи (`output` stderr/stdout/file/discard, ротация, `format`, `level`, `include`/`exclude`).
  - Метрики: `per_host`, `observe_catchall_hosts`, `otlp`.
  - TLS: `renew_interval`, `renewal_window_ratio`, `storage_clean_interval`, `ocsp_interval`, `ocsp_stapling off`, `default_sni`, `fallback_sni`, `key_type`, `cert_lifetime`, `tls_resolvers`, `preferred_chains`, `ech`.
  - Блок `servers` отдельно для HTTPS- и HTTP-порта: `proxy_protocol` (timeout/allow/deny/fallback_policy), все `timeouts`, `keepalive_*`, `trusted_proxies` (+strict, +unix), `client_ip_headers`, `max_header_size`, `protocols`, `strict_sni_host`, `0rtt`, `log_credentials`, `enable_full_duplex`, `trace`.
  - Общие страницы ошибок для всех сайтов (`handle_errors` на уровне сервера).
  - Только для чтения: `admin`, `persist_config`, `storage`, `events` (с пояснением, почему).
  - Есть предпросмотр diff и «Показать как Caddyfile».
- **Вкладка «Логи» у сайта**: access-лог в файл (json/console, ротация), «не записывать пути» (`log_skip`), фильтры полей (delete, replace, hash, ip_mask, query_delete, cookie_delete), последние 30 запросов.
- **Страница «Логи»**, три вкладки:
  - «Доступ»: все access-логи вместе, фильтры по сайту, статусу (2xx…5xx, err), IP (префикс или CIDR) и тексту;
  - «Caddy»: собственный лог Caddy с фильтром по уровню;
  - «Сертификаты»: события выпуска, продления и ошибок из логгеров `tls.obtain`/`tls.renew`.
  - Новые строки приходят в реальном времени (SSE, `/logs/stream`); есть пауза.
- **Страница «Метрики»**: запросы в секунду, всего, по хостам (2xx/3xx/4xx/5xx, среднее время) и здоровье бэкендов. Обновляется каждые 5 секунд; данные из `/metrics` админ-API.
- **Шаблон «Prometheus /metrics»** на вкладке «Правила»: эндпоинт метрик на сайте, доступный только из частных сетей. Админ-API наружу не открывается.
- **Обзор**: трафик, недоступные бэкенды по health checks, события сертификатов, последние ошибки Caddy.
- **Импорт Caddyfile** (`/import`, admin):
  1. Сначала текст проверяет сам Caddy (`POST /adapt`), затем показывается план: сайты, снипеты, глобальные опции и замечания (что пропущено и почему).
  2. Простые сайты (`reverse_proxy` + `tls`) становятся обычными сайтами панели; остальное переносится во фрагмент Caddyfile сайта.
  3. Каждый сайт проходит ту же политику фрагментов, что и ручной ввод.
  4. Пропускаются: адреса с нестандартным портом или путём, catch-all, хосты, которые уже заняты.
  5. Импорт — одна версия в «Истории», её можно откатить.
- **Автопубликация по меткам** (Настройки, по умолчанию выключена). Работает по `berth.enable=true` (с этапа 6; старые `caddy-panel.*` принимаются как синонимы) (плюс `host`, `subdomain`, `port`, `scheme`, `tls`, `lan_only`).
  - Сайт по умолчанию доступен только из LAN и помечен «из меток».
  - При смене порта обновляется. Когда метку снимают, сайт выключается, а не удаляется.
  - Сайты, опубликованные вручную, не трогаются.
  - Проход запускается при событиях Docker (с задержкой 2 с) и раз в минуту; есть кнопка «Проверить сейчас» и журнал последнего прохода.
- **Docker**:
  - новый том `caddy_logs`: Caddy пишет в `/var/log/caddy`, панель монтирует его только для чтения (`CADDY_LOG_DIR`);
  - Caddy пишет свой лог в `caddy.log` (JSON, 10 МБ × 5) и параллельно в stderr для `docker logs`.

### Проверено

- `gofmt`, `go vet` (и с `-tags browser`); `go test ./...` с Caddy 2.11.9, Caddy+cloudflare и MariaDB 11.8: все пакеты зелёные.
- `TestServerMatchesCaddyfile`, 6 наборов опций: JSON панели совпадает с тем, что даёт `caddy adapt` для эквивалентного Caddyfile (http-приложение, серверы, логи, TLS), и проходит `caddy validate`.
- Разбор логов, фильтры, `Tail`/`Follow` с ротацией, сводка метрик, импорт, метки (`internal/obs`, `importer`, `autopub`).
- e2e `TestServerFlow` через настоящий Caddy:
  - access-лог пишется; `/health` пропущен; `Authorization` и `?token=` вычищены;
  - два фильтра на одно поле отклоняются;
  - страницы логов и фильтр статуса работают, SSE доставляет новую строку;
  - неверные опции сервера дают 422; сохранённые опции видны в конфиге Caddy;
  - страница метрик и шаблон `/metrics` работают;
  - импорт: синтаксическая ошибка → 422; снипет, `respond` и заголовок работают; занятый хост пропущен;
  - автопубликация: при выключенной ничего не происходит; включение создаёт LAN-сайт, который отвечает; снятие метки выключает сайт;
  - неизвестная директива в `order` отклоняется.
- Браузерный тест: скриншоты 30–34 (`docs/screenshots`).
- **Docker**: стек пересобран и поднят поверх данных этапа 4.
  - На `files.home.lan` включён access-лог: `/health` не записан, остальные запросы видны на странице «Логи».
  - Метрики показывают хост, лог Caddy виден на вкладке «Caddy», предпросмотр импорта работает.
  - Ошибок в логе Caddy нет.

### Проверить вручную

1. Сайт → «Логи»: включите лог, откройте сайт в браузере, затем страницу «Логи». Новые строки должны появляться без перезагрузки.
2. «Сервер» → «Метрики»: включите `metrics` + `per_host`, откройте «Метрики». Для Prometheus добавьте шаблон «Prometheus /metrics» на сайт.
3. «Импорт Caddyfile»: вставьте свой Caddyfile, нажмите «Разобрать» и прочитайте замечания, затем «Импортировать». Проверьте сайты; при необходимости откатите в «Истории».
4. «Настройки» → «Автопубликация»: включите, затем запустите контейнер с `labels: berth.enable: "true"`. Через несколько секунд появится сайт «из меток».
5. За HAProxy или облачным балансировщиком: включите `proxy_protocol` для HTTPS и `trusted_proxies`, проверьте IP клиента в логе.

### Не проверено

- Отправка метрик по OTLP в настоящий коллектор: проверено только, что Caddy принимает опцию.
- ECH: для публикации конфигурации Caddy нужен DNS-модуль.
- `proxy_protocol` с настоящим HAProxy: проверено совпадение JSON с Caddyfile и `caddy validate`.

### Отклонения и решения

- **`events` только для чтения.** Приложение `events` в Caddy есть, но в стандартной сборке нет ни одного обработчика (`events.handlers.*`): `on cert_obtained exec ...` требует плагин. Если собрать Caddy с плагином, страница его покажет, а блок можно задать через «Сырой JSON».
- **`admin`, `persist_config`, `storage` только для чтения**: панель управляет Caddy через этот сокет и это хранилище; изменение отрезало бы её от Caddy.
- **Импорт: нераспознанное — фрагмент Caddyfile, а не «сырой» JSON.** Фрагмент снова адаптирует сам Caddy, поэтому поведение совпадает с исходным файлом, а текст остаётся редактируемым.
- **`order`** действует на фрагменты Caddyfile (в JSON порядка директив нет). При изменении панель заново компилирует все сайты, а ошибку показывает до применения.
- **`cert_lifetime` и `preferred_chains`** действуют только на ACME-источники, как в Caddy.
- **Лог сайта**: Caddyfile использует `skip_hosts`, панель — эквивалентный `skip_unmapped_hosts` (логгер привязан к хостам сайта). Фильтр на одно поле — один: в Caddy нет комбинированного фильтра, исключение — несколько `query_delete`/`cookie_delete`, они сливаются.
- **`metrics` не открывает админ-API**: он доступен только по unix-сокету. Prometheus читает метрики через шаблон сайта.
- **Права файлов логов**: Caddy создаёт файлы с режимом 0600, поэтому панель должна работать с тем же UID (в образах обоих — 65532). Панель читает последние 8 МиБ файла.
- **Трассировка (`tracing`)** — обычная директива фрагмента; отдельной формы нет.

### Отложено (этап 6)

TOTP, OIDC и роли кроме admin; бэкапы; REST API; CodeMirror; сайтовые опции TLS (protocols, ciphers, client_auth) и On-Demand TLS; интеграционный тест со step-ca; офлайн-тест в сети `internal: true`; golangci-lint и мультиархитектурная сборка в CI. *Всё, кроме сайтовых protocols/ciphers/client_auth, сделано на этапе 6.*

## Отчёт по этапу 6 — безопасность и полировка

Приложение переименовано в **Berth**: логотип (швартовая тумба с замочной скважиной), favicon, cookie `berth_session`, токены `berth_…`, метки `berth.*`.

![Пользователи](docs/screenshots/35-users.png)

### Сделано

- **Роли** Администратор / Редактор / Наблюдатель на всех маршрутах. Страница «Пользователи»: создание (с паролем или «только SSO»), роль, отключение, новый пароль, сброс 2FA, выход на всех устройствах, удаление; последнего администратора защищает панель.
- **2FA (TOTP)** с QR-кодом, 10 кодами восстановления и защитой от повтора кода. Страница «Мой аккаунт»: 2FA, пароль, сеансы с завершением любого, API-токены.
- **OIDC** (Authentik, Keycloak, Authelia, любой провайдер с discovery): PKCE S256, nonce, state, привязанный к cookie; роль берётся из групп при каждом входе, при необходимости группы и имя читаются из UserInfo; автосоздание или только заранее созданные аккаунты; захват аккаунта с паролем через SSO невозможен; доверие к локальному CA провайдера. Инструкции — [docs/sso.md](docs/sso.md).
- **Сеансы**: cookie `HttpOnly` + `Secure` + `SameSite=Strict`, хеш токена в БД, CSRF, лимит попыток с IP (5 за 15 минут, общий для пароля, 2FA и SSO), «выйти на всех устройствах».
- **Аудит** со ссылкой на созданную версию конфигурации; REST-доступ к аудиту.
- **Резервные копии**: один файл (`.berthbak`) — вся БД + ключи и сертификаты CA из хранилища Caddy. Шифрование Argon2id + AES-256-GCM паролем, скачивание или сохранение на сервере, автокопии по расписанию с ротацией, восстановление с проверкой версии схемы. После восстановления ключи CA импортируются, поэтому **на другой машине остаётся тот же корень**. Подробно — [docs/backups.md](docs/backups.md).
- **REST API** `/api/v1` по Bearer-токенам (роль токена ≤ роли владельца, хранится хеш, срок, отзыв), спецификация OpenAPI 3.1 `/api/openapi.json` + страница `/api/docs`. Подробно — [docs/api.md](docs/api.md).
- **Редактор CodeMirror 6** (собранный файл в репозитории) для фрагментов Caddyfile, сниппетов, импорта и raw JSON: подсветка, автодополнение директив и матчеров из документации Caddy 2.11, поиск, отступы табами. Работает при строгом CSP (nonce только для его таблицы стилей).
- **On-Demand TLS**: флажок на сайте; Caddy спрашивает панель `GET /tls/ask?domain=`, ответ 200 — только для известных доменов. **`tls_automate_names`** → `tls.certificates.automate` в «Настройках».
- **Контейнеры**: caddy теперь тоже с `read_only: true`; оба — uid 65532, `cap_drop: ALL`, `no-new-privileges`. Том `panel_backups` для копий.
- **CI** (GitHub Actions): golangci-lint v2, gofmt/vet, все тесты с MariaDB и Caddy (`-race`), сверка бандла редактора, offline-тест, образы `amd64` + `arm64` в GHCR.
- **Offline-тест** `test/offline/run.sh`: стек в сети `internal: true` + step-ca (ACME-источник, HTTP-01 внутри сети) + whoami.
- Документация: `docs/security.md`, `docs/sso.md`, `docs/backups.md`, `docs/api.md`, `docs/development.md`.

### Критерий приёмки

> Бэкап, восстановленный на другой машине, восстанавливает сайты и тот же корневой CA.

Выполнен и проверен двумя способами:

1. `TestBackupRestoreOnAnotherMachine`: панель 1 (свой ключ шифрования, своя БД, своё хранилище Caddy) создаёт копию; панель 2 с другим ключом, пустой БД и пустым хранилищем её восстанавливает. Сайты на месте, пользователь машины 1 входит своим паролем, а TLS-рукопожатие с сайтами панели 2 проходит проверку **корнем панели 1**.
2. В Docker: копия через интерфейс → восстановление → отпечаток корня в хранилище не изменился (`98:1A:3A:…:CF:B9`), `whoami.home.lan` проверяется этим корнем (`Verify return code: 0`).

### Проверено

- Полный набор тестов зелёный (Caddy 2.11.9, MariaDB 11.8): `apply`, `auth`, `autopub`, `backup`, `caddyapi`, `caddycfg`, `discovery`, `importer`, `model`, `obs`, `secret`, `store`, `web`. Новые e2e-тесты: роли, TOTP, токены, OIDC (включая провайдера, который отдаёт claims только через UserInfo, как Authelia), бэкап/восстановление на «другую машину», On-Demand TLS. Golden `on_demand_automate` проходит `caddy validate`.
- Браузерный тест (headless Chromium) — 41 экран без ошибок консоли и CSP, новые: пользователи, 2FA, созданный токен, SSO, резервные копии, API, автодополнение в редакторе (`docs/screenshots/35…41`).
- Docker (стек пересобран): все контейнеры `ReadonlyRootfs=true`, `User=65532:65532`, `no-new-privileges`, `CapDrop=ALL`; страницы этапа работают; API с токеном наблюдателя читает и получает 403 на запись; копия ложится в том с правами 0600; `/tls/ask` — 200 для известного домена и 404 для чужого.
- Offline-тест: **ALL OFFLINE CHECKS PASSED** — сети нет выхода наружу, сертификат от встроенного CA и от step-ca по ACME проверяются соответствующими корнями.

### Проверить вручную

1. «Мой аккаунт» → включите 2FA приложением-аутентификатором, выйдите, войдите с кодом; затем с кодом восстановления.
2. Создайте редактора и наблюдателя, войдите ими: наблюдатель не видит кнопок изменения, редактору недоступны «Пользователи», PKI и «Сервер».
3. Подключите ваш Authentik/Keycloak/Authelia по [docs/sso.md](docs/sso.md), проверьте вход и роль из группы.
4. «Резервные копии» → скачайте копию, поднимите стек на другой машине (или в другой папке с `name:` другого проекта) и восстановите — сайты и корень CA те же, устройства не нужно перенастраивать.
5. «Мой аккаунт» → API-токен → `curl -H "Authorization: Bearer …" http://127.0.0.1:8080/api/v1/sites`.
6. Сайт с хостом `*.apps.home.lan` и флажком On-Demand: откройте `https://test.apps.home.lan` — сертификат выпускается при первом запросе.

### Не проверено

- golangci-lint локально не запускался: установка бинарника была заблокирована правами окружения. Конфиг v2 и workflow написаны по документации, линтер отработает в CI.
- GitHub Actions целиком (нет репозитория на GitHub); multi-arch сборка arm64 локально не собиралась — Dockerfile панели кросс-компилирует через `$BUILDPLATFORM`, образ Caddy собирается под QEMU.
- Живые Authentik/Keycloak/Authelia: протокол проверен тестовым провайдером в двух вариантах (claims в ID-токене и только в UserInfo); настройки провайдеров сверены с их документацией.

### Отклонения и решения

- **`ask` устарел** в Caddy: используется документированный `on_demand.permission` с модулем `http` (Caddy добавляет `?domain=`, разрешает только ответ 200, редиректы не выполняет).
- **Дамп БД — логический, средствами Go** (JSON Lines внутри архива), а не `mariadb-dump`: образ панели distroless без клиента MariaDB, а формат не зависит от версии сервера.
- При восстановлении **сохраняется локальный адрес admin API**; остальные настройки, включая порты, берутся из копии.
- **Вход через SSO не запрашивает локальную 2FA** — её обеспечивает провайдер (в примере Authelia — `two_factor`).
- Ожидающий второй шаг 2FA, кэш использованных TOTP-кодов и состояние OIDC-входа хранятся **в памяти** процесса: при перезапуске панели незавершённый вход нужно начать заново.
- Cookie сеанса переименован в `berth_session` — после обновления все войдут заново. Метки контейнеров — `berth.*`, старые `caddy-panel.*` работают как синонимы. Новые установки создают CA «Berth Local CA»; существующие сохраняют своё имя. Имя модуля Go, переменные `PANEL_*` и имя compose-проекта (а значит, и томов) не менялись ради совместимости.
- Сайтовые `protocols`/`ciphers`/`client_auth` не сделаны — остаются глобальные TLS-опции сервера (этап 5).

---

## Лицензия

[Apache License 2.0](LICENSE). © 2026 zqpmv.

## English summary

Berth (formerly Caddy Panel) is a Go + HTMX web UI for Caddy v2. It discovers Docker containers, publishes them in two clicks, issues certificates from Caddy's internal CA (works fully offline) or Let's Encrypt, and versions every config with diff and rollback.

Quick start: `./scripts/init-secrets.sh && docker compose up -d --build`, then open `http://127.0.0.1:8080`.

The database is the source of truth. The generator is a pure function golden-tested against `caddy validate`. The admin API is reachable only over a 0660 unix socket. The Docker socket is accessed through a read-only proxy.

Stage 3 adds full PKI: several CAs with root/intermediate import, Caddy as an ACME server for the LAN, a directory of external ACME sources (step-ca, another Caddy, Let's Encrypt, ZeroSSL; EAB, DNS-01, trusted roots, fallback to the internal CA), uploaded certificates with expiry warnings, wildcard certificates, offline mode and a read-only certificate inventory. Private keys and credentials are encrypted with AES-256-GCM (`PANEL_SECRET_KEY_FILE`) and handed to Caddy as 0600 files.

Stage 4 adds rules and directives: ordered handle/route/handle_path rules with 12 matcher types and named matchers, load balancing with active/passive health checks and transport options (JSON checked against Caddy's own adaptation), basic_auth (encrypted bcrypt hashes) and forward_auth presets (Authelia, authentik, tinyauth, oauth2-proxy), headers/encode/request_body, error pages, snippets (`import` and `invoke`), one-click templates and a per-site Caddyfile escape hatch. Fragments are adapted by Caddy itself (`POST /adapt`) and checked against a policy that keeps editors away from Caddy's admin socket and data. Global raw JSON apps and a modules page complete it.

Stage 5 adds server operations: a Server page with Caddy's documented global options (logging, metrics incl. OTLP, TLS automation, per-port server options, global error pages; JSON checked against `caddy adapt`), per-site access logs with field filters, a live log viewer (SSE) with certificate events, a metrics dashboard and a LAN-only Prometheus template, Caddyfile import through `POST /adapt`, and opt-in auto-publishing by `berth.enable=true` labels (`caddy-panel.*` still accepted).

Stage 6 adds security and polish: Admin/Editor/Viewer roles, TOTP 2FA with recovery codes, OIDC single sign-on (Authentik, Keycloak, Authelia; PKCE, group→role mapping on every login, UserInfo fallback, no takeover of password accounts), strict session cookies with CSRF and rate limiting, sign-out everywhere, an audit log linked to config versions, password-encrypted backups (Argon2id + AES-256-GCM) of the whole database plus the CA keys with scheduled backups and version-checked restore — a backup restored on another machine brings back the sites and the same root CA — a REST API with scoped tokens and an OpenAPI 3.1 spec, a CodeMirror 6 editor under a strict CSP, On-Demand TLS gated by the panel's permission endpoint, `tls.certificates.automate`, read-only non-root containers, GitHub Actions CI (golangci-lint, tests, offline test, amd64/arm64 images) and an offline test on an `internal: true` network with step-ca.

Stages 1–6 are implemented and tested against real Caddy 2.11.9 (including a full ACME issuance from its own `acme_server`), MariaDB 12.3 LTS (earlier stages: 11.8) and headless Chromium. The Docker stack was brought up from scratch and checked end to end (publish, HTTPS, custom certificates, Caddy restart). `auto_https prefer_wildcard` is documented but missing in Caddy 2.11.9, so wildcards are done without it.

Licensed under the [Apache License 2.0](LICENSE).
