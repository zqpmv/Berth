# REST API

*Translated from the [Russian original](../api.md), which is the source of truth.*

- The OpenAPI 3.1 specification: `GET /api/openapi.json`; the page with the description is `/api/docs` (the "API documentation" link on the "My account" page).
- The base path is `/api/v1`. The format is JSON; unknown fields in the body are rejected (400), and the body size is limited to 1 MiB.
- Authentication is by token only: `Authorization: Bearer berth_…`. The session cookie does not work for the API, so the API does not need CSRF protection.

## Tokens

Tokens are created in **My account → API tokens**. A token is shown once; the database stores only its SHA-256.

- A token's role is not higher than its owner's role. If the owner is demoted or disabled, the token is automatically limited to the owner's current role (or stops working).
- The lifetime ranges from 1 day to unlimited; the time of last use is shown in the list.
- An administrator sees and revokes all tokens on the "Users" page.
- Actions made through the API are written to the audit log and marked with the token.

## Examples

```sh
T=berth_...                         # token
P=https://panel.home.lan

curl -H "Authorization: Bearer $T" $P/api/v1/status
curl -H "Authorization: Bearer $T" $P/api/v1/sites

# a site with a certificate from the built-in CA
curl -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"hosts":["wiki.home.lan"],"upstreams":[{"dial":"wiki:8080","scheme":"http"}],"tls_mode":"internal"}' \
  $P/api/v1/sites

# publish a discovered container (the id comes from GET /api/v1/containers)
curl -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"port":3000,"subdomain":"grafana","base":"home.lan"}' $P/api/v1/containers/<id>/publish

# roll back to version 12 (administrator only)
curl -X POST -H "Authorization: Bearer $T" $P/api/v1/versions/12/rollback
```

| Method and path | Role |
|---|---|
| `GET /status`, `GET /me` | viewer |
| `GET /sites`, `GET /sites/{id}` | viewer |
| `POST /sites`, `PUT /sites/{id}`, `DELETE /sites/{id}`, `POST /sites/{id}/enable`, `/disable` | editor |
| `GET /containers` | viewer |
| `POST /containers/{id}/publish` | editor |
| `GET /versions` | viewer |
| `POST /versions/{id}/rollback` | admin |
| `GET /audit` | admin |
| `GET /backups`, `POST /backups` (password from the schedule) | admin |
| `GET /client-certs`, `POST /client-certs`, `POST /client-certs/{id}/revoke`, `DELETE /client-certs/{id}`, `POST /client-certs/ca/rotate` | admin |

### Client certificates

```sh
# issue for 90 days; the response contains the key, the password and both .p12 files (base64), only once
curl -sX POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"name":"anna-laptop","days":90}' $P/api/v1/client-certs > anna.json
jq -r .p12 anna.json | base64 -d > anna.p12; jq -r .p12_password anna.json

curl -X POST   -H "Authorization: Bearer $T" $P/api/v1/client-certs/7/revoke   # revoke, takes effect immediately
curl -X DELETE -H "Authorization: Bearer $T" $P/api/v1/client-certs/7          # remove from the list (409 while it is valid)
```

`POST /client-certs/ca/rotate` with the body `{"confirm":"ROTATE"}` replaces the authority and revokes all certificates; with `"keep_issued": true` the issued certificates keep working until they expire or are revoked. The file with the response to an issue request contains the private key, so store and delete it accordingly.

The full list of paths, roles and body schemas is in `/api/openapi.json`. Changes made through the API follow the same path as changes made through the UI: validation, compilation, applying to Caddy, a new version in the history; on a Caddy error the database does not change (a 422 response with the error text).

| Code | When |
|---|---|
| 401 | no token, or the token is invalid, revoked or expired |
| 403 | the token's role is not sufficient |
| 404 | the object was not found |
| 409 | conflict: the host name is already taken by another site |
| 422 | Caddy or validation rejected the change |
