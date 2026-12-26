# REST API

- Спецификация OpenAPI 3.1: `GET /api/openapi.json`; страница с описанием — `/api/docs` (ссылка «Документация API» на странице «Мой аккаунт»).
- Базовый путь `/api/v1`. Формат — JSON; неизвестные поля в теле отклоняются (400), размер тела — до 1 МиБ.
- Аутентификация — только токен: `Authorization: Bearer berth_…`. Cookie сеанса к API не подходит, поэтому CSRF для API не нужен.

## Токены

Создаются в **Мой аккаунт → API-токены**. Токен показывается один раз; в базе хранится только SHA-256.

- Роль токена не выше роли владельца. Если владельца понизили или отключили, токен автоматически ограничивается его текущей ролью (или перестаёт работать).
- Срок жизни — от 1 дня до бессрочного; время последнего использования видно в списке.
- Администратор видит и отзывает все токены на странице «Пользователи».
- Действия через API пишутся в аудит с пометкой токена.

## Примеры

```sh
T=berth_...                         # токен
P=https://panel.home.lan

curl -H "Authorization: Bearer $T" $P/api/v1/status
curl -H "Authorization: Bearer $T" $P/api/v1/sites

# сайт с сертификатом от встроенного CA
curl -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"hosts":["wiki.home.lan"],"upstreams":[{"dial":"wiki:8080","scheme":"http"}],"tls_mode":"internal"}' \
  $P/api/v1/sites

# опубликовать обнаруженный контейнер (id — из GET /api/v1/containers)
curl -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"port":3000,"subdomain":"grafana","base":"home.lan"}' $P/api/v1/containers/<id>/publish

# откат к версии 12 (только администратор)
curl -X POST -H "Authorization: Bearer $T" $P/api/v1/versions/12/rollback
```

| Метод и путь | Роль |
|---|---|
| `GET /status`, `GET /me` | наблюдатель |
| `GET /sites`, `GET /sites/{id}` | наблюдатель |
| `POST /sites`, `PUT /sites/{id}`, `DELETE /sites/{id}`, `POST /sites/{id}/enable`, `/disable` | редактор |
| `GET /containers` | наблюдатель |
| `POST /containers/{id}/publish` | редактор |
| `GET /versions` | наблюдатель |
| `POST /versions/{id}/rollback` | администратор |
| `GET /audit` | администратор |
| `GET /backups`, `POST /backups` (пароль из расписания) | администратор |
| `GET /client-certs`, `POST /client-certs`, `POST /client-certs/{id}/reissue`, `POST /client-certs/{id}/revoke`, `DELETE /client-certs/{id}`, `POST /client-certs/ca/rotate` | администратор |

### Клиентские сертификаты

```sh
# выпустить на 90 дней; ответ содержит ключ, пароль и оба файла .p12 (base64) — только один раз
curl -sX POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"name":"anna-laptop","days":90}' $P/api/v1/client-certs > anna.json
jq -r .p12 anna.json | base64 -d > anna.p12; jq -r .p12_password anna.json

curl -X POST   -H "Authorization: Bearer $T" $P/api/v1/client-certs/7/revoke   # отозвать, действует сразу
curl -sX POST  -H "Authorization: Bearer $T" $P/api/v1/client-certs/7/reissue > anna.json   # новый на то же имя и срок, старый отзывается
curl -X DELETE -H "Authorization: Bearer $T" $P/api/v1/client-certs/7          # убрать из списка (409, пока действует)
```

`POST /client-certs/ca/rotate` с телом `{"confirm":"ROTATE"}` заменяет центр и отзывает все сертификаты; с `"keep_issued": true` выпущенные сертификаты продолжают работать до конца срока или отзыва. В списке у сертификата, который скоро истечёт, стоит `"expires_soon": true` — по нему удобно перевыпускать заранее. Файл с ответом на выпуск содержит закрытый ключ — храните и удаляйте его соответственно.

Полный список путей, ролей и схем тел — в `/api/openapi.json`. Изменения через API проходят тот же путь, что и через интерфейс: проверка, компиляция, применение к Caddy, новая версия в истории; при ошибке Caddy база не меняется (ответ 422 с текстом ошибки).

| Код | Когда |
|---|---|
| 401 | нет токена, токен неверный, отозван или истёк |
| 403 | роли токена не хватает |
| 404 | объект не найден |
| 409 | конфликт: имя хоста уже занято другим сайтом |
| 422 | Caddy или валидация отвергли изменение |
