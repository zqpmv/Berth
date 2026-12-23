# Безопасность / Security

*English below.*

## Как сообщить об уязвимости

Не создавайте публичный issue. Откройте вкладку **Security** этого репозитория и нажмите **Report a vulnerability** ([прямая ссылка](https://github.com/zqpmv/Berth/security/advisories/new)) — сообщение увидит только владелец репозитория.

Напишите, пожалуйста:

- версию Berth (тег образа в `docker compose images`) и версию Caddy;
- что именно удаётся сделать и с какими правами: без входа, наблюдателем, редактором или администратором;
- шаги воспроизведения, по возможности с минимальной конфигурацией.

Проект ведёт один человек в свободное время: ответ и исправление будут настолько быстрыми, насколько получится, без гарантированных сроков. После исправления выходит новый релиз, а в его описании указывается, кто сообщил о проблеме, если вы не против.

## Что считается уязвимостью

Berth управляет сертификатами, ключами центра сертификации и доступом к сервисам, поэтому особенно важны:

- обход входа, 2FA, ролей или ограничений API-токена;
- чтение секретов: ключей CA, паролей, токенов DNS-провайдеров, хешей, переменных окружения и файлов Caddy;
- действия редактора или наблюдателя, которые по [описанию ролей](docs/security.md) доступны только администратору;
- выполнение кода или запись файлов в контейнерах панели и Caddy;
- подделка запросов (CSRF), внедрение скриптов (XSS), обход CSP.

Не считается уязвимостью то, что может администратор панели: он по замыслу управляет конфигурацией Caddy целиком. Режим `docker-compose.write.yml` даёт панели запись в Docker, что равно root на хосте, — это описано в документации и включается осознанно.

## Поддерживаемые версии

Исправления выходят только для последнего релиза.

---

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** in this repository ([direct link](https://github.com/zqpmv/Berth/security/advisories/new)); only the repository owner sees the report.

Include the Berth and Caddy versions, what can be done and with which role (anonymous, viewer, editor, admin), and steps to reproduce.

The project is maintained by one person in spare time: reports are handled on a best-effort basis, with no guaranteed response time. A fix ships as a new release, and its notes credit the reporter unless asked otherwise.

In scope: bypass of sign-in, 2FA, roles or API token limits; disclosure of secrets (CA keys, passwords, DNS provider tokens, hashes, Caddy's environment and files); editor or viewer actions that [docs/security.md](docs/security.md) reserves for administrators; code execution or file writes in the panel or Caddy containers; CSRF, XSS, CSP bypass.

Out of scope: anything a panel administrator can do — an administrator controls the whole Caddy configuration by design — and the documented `docker-compose.write.yml` mode, which gives the panel write access to Docker.

Only the latest release receives fixes.
