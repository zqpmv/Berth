# Вход через SSO (OpenID Connect)

Berth работает как OIDC-клиент (authorization code + PKCE S256, проверка `nonce`, `state` привязан к cookie). Провайдер — любой с discovery-документом `/.well-known/openid-configuration`: Authentik, Keycloak, Authelia, Zitadel, Kanidm, Dex и т. п.

Настройка: **Настройки → Вход через SSO**.

| Поле | Значение |
|---|---|
| Issuer URL | адрес провайдера, по которому отдаётся discovery (см. ниже) |
| Client ID / secret | из настроек клиента у провайдера; секрет хранится зашифрованным |
| Redirect URI | показан на странице: `https://<панель>/auth/oidc/callback`. Укажите его у провайдера **точно** |
| Адрес панели | нужен, если панель открывают через прокси под другим именем |
| Scopes | `openid profile email` + scope с группами, если провайдер требует (`groups` у Authelia) |
| Claim с группами | обычно `groups` |
| Группы администраторов, редакторов, наблюдателей | имена групп для каждой роли. Совпадение без учёта регистра; при нескольких — берётся старшая роль |
| Роль, если группы не совпали | для пользователя без нужных групп. Пусто — вход запрещён |
| Создавать пользователей при первом входе | заводит учётную запись сам. Иначе войти могут только аккаунты, которые администратор заранее создал как «только SSO» |
| Дополнительные корневые сертификаты (PEM) | PEM для провайдера с сертификатом локального CA (CA самой панели доверены автоматически) |

**Роль пересчитывается при каждом входе** из групп — убрали человека из группы у провайдера, и при следующем входе он теряет права.

Безопасность:

- Совпадение по имени **никогда** не привязывает SSO к аккаунту с паролем — только к аккаунту «только SSO» без привязки. Дальше пользователь опознаётся по паре `iss`+`sub`, а не по имени.
- Если в ID-токене нет групп или имени, панель берёт их из UserInfo (с проверкой, что `sub` совпадает).
- Неудачные входы через SSO учитываются в общем лимите попыток с IP и пишутся в аудит (`login.oidc_failed`).
- Локальная 2FA при входе через SSO не запрашивается: многофакторность — задача провайдера.

## Authentik

1. *Applications → Create with provider* → **OAuth2/OpenID Provider**.
2. Client type: **Confidential**. Redirect URIs: `strict` + адрес из панели.
3. Scopes по умолчанию (`openid`, `email`, `profile`) подходят: стандартный mapping `profile` уже отдаёт claim `groups` с именами групп.
4. Issuer URL в панели: `https://authentik.home.lan/application/o/<slug приложения>/` (со слешем в конце; режим issuer по умолчанию — «per provider»). Если слеш забыть, панель добавит его сама.
5. Создайте группы, например `berth-admins`, `berth-editors`, и впишите их в панель.

## Keycloak

1. *Clients → Create client*, тип **OpenID Connect**, Client authentication **On**, Standard flow **On**.
2. Valid redirect URIs: адрес из панели.
3. Группы по умолчанию в токен не попадают. *Client scopes → `<client>-dedicated` → Add mapper → By configuration → Group Membership*: Token Claim Name `groups`, **Add to ID token** и **Add to userinfo** включены. **Full group path** выключен — тогда в панель пишите просто `berth-admins`; если включён — полный путь `/berth-admins`.
4. Issuer URL: `https://keycloak.home.lan/realms/<realm>`.

## Authelia

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: 'berth'
        client_name: 'Berth'
        client_secret: '$pbkdf2-sha512$...'   # authelia crypto hash generate pbkdf2
        public: false
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://panel.home.lan/auth/oidc/callback'
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        token_endpoint_auth_method: 'client_secret_basic'
```

Issuer URL: адрес портала Authelia, например `https://auth.home.lan`. Scopes в панели: `openid profile email groups`. Authelia по умолчанию не кладёт `groups` и `preferred_username` в ID-токен — панель возьмёт их из UserInfo, `claims_policy` не нужен.

## Локальный IdP с сертификатом от панели

Если провайдер сам опубликован через Berth с сертификатом локального CA, ничего дополнительно делать не нужно: корни всех CA панели в доверенных. Для другого частного CA вставьте его корень в «Дополнительные корневые сертификаты (PEM)».
