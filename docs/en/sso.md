# SSO sign-in (OpenID Connect)

*Translated from the [Russian original](../sso.md), which is the source of truth.*

Berth works as an OIDC client (authorization code + PKCE S256, `nonce` verification, `state` bound to a cookie). Any provider with a discovery document at `/.well-known/openid-configuration` will do: Authentik, Keycloak, Authelia, Zitadel, Kanidm, Dex and so on.

Configuration: **Settings → SSO sign-in**.

| Field | Value |
|---|---|
| Issuer URL | the provider address that serves the discovery document (see below) |
| Client ID / secret | from the client settings at the provider; the secret is stored encrypted |
| Redirect URI | shown on the page: `https://<panel>/auth/oidc/callback`. Enter it at the provider **exactly as shown** |
| Panel address | needed if the panel is opened through a proxy under a different name |
| Scopes | `openid profile email` plus a scope with groups if the provider requires one (`groups` for Authelia) |
| Groups claim | usually `groups` |
| Admin groups, Editor groups, Viewer groups | group names for each role. Matching is case-insensitive; if several match, the highest role wins |
| Role when no group matches | for a user without any of the required groups. Empty means sign-in is denied |
| Create users on first sign-in | the panel creates the account itself. Otherwise only accounts that an administrator created beforehand as "SSO sign-in only" can sign in |
| Extra root certificates (PEM) | PEM for a provider with a certificate from a local CA (the panel's own CAs are trusted automatically) |

**The role is recalculated at every sign-in** from the groups: once a person is removed from a group at the provider, they lose their rights at the next sign-in.

Security:

- A matching name **never** links SSO to an account that has a password, only to an "SSO sign-in only" account that is not linked yet. After that the user is identified by the `iss`+`sub` pair, not by name.
- If the ID token has no groups or no name, the panel takes them from UserInfo (checking that `sub` matches).
- Failed SSO sign-ins count toward the shared per-IP attempt limit and are written to the audit log (`login.oidc_failed`).
- Local 2FA is not requested when signing in through SSO: multi-factor authentication is the provider's job.

## Authentik

1. *Applications → Create with provider* → **OAuth2/OpenID Provider**.
2. Client type: **Confidential**. Redirect URIs: `strict` + the address from the panel.
3. The default scopes (`openid`, `email`, `profile`) are sufficient: the standard `profile` mapping already returns the `groups` claim with group names.
4. Issuer URL in the panel: `https://authentik.home.lan/application/o/<application slug>/` (with a trailing slash; the default issuer mode is "per provider"). If you forget the slash, the panel adds it itself.
5. Create groups, for example `berth-admins` and `berth-editors`, and enter them in the panel.

## Keycloak

1. *Clients → Create client*, type **OpenID Connect**, Client authentication **On**, Standard flow **On**.
2. Valid redirect URIs: the address from the panel.
3. By default, groups are not included in the token. *Client scopes → `<client>-dedicated` → Add mapper → By configuration → Group Membership*: Token Claim Name `groups`, **Add to ID token** and **Add to userinfo** enabled. With **Full group path** disabled, enter just `berth-admins` in the panel; with it enabled, enter the full path `/berth-admins`.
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

Issuer URL: the address of the Authelia portal, for example `https://auth.home.lan`. Scopes in the panel: `openid profile email groups`. By default Authelia does not put `groups` and `preferred_username` into the ID token; the panel takes them from UserInfo, and `claims_policy` is not needed.

## A local IdP with a certificate from the panel

If the provider itself is published through Berth with a certificate from a local CA, nothing else needs to be done: the roots of all the panel's CAs are trusted. For another private CA, paste its root into "Extra root certificates (PEM)".
