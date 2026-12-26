# Security

*Translated from the [Russian original](../security.md), which is the source of truth.*

## Users and roles

| Role | Can do |
|---|---|
| Admin | everything: users, SSO, backups, CAs and certificate sources, global settings and the server, version rollback, the audit log |
| Editor | sites, rules, snippets, publishing containers, uploading certificates for their own sites. Caddyfile fragments go through a policy (no access to the admin API, Caddy's storage or the panel's files) |
| Viewer | read-only |

The last active administrator cannot be demoted, disabled or deleted.

## Sign-in

- Passwords are hashed with argon2id; the minimum is 12 characters.
- **A forgotten administrator password** is reset with a command in the panel container:

  ```sh
  docker compose exec panel /panel reset-password            # list of users
  docker compose exec panel /panel reset-password admin      # new random password
  docker compose exec panel /panel reset-password admin --disable-2fa --enable
  ```

  The command prints the new password, ends all of the user's sessions and writes an entry to the audit log. `--disable-2fa` removes the second factor, `--enable` enables a disabled account.
- **2FA (TOTP, RFC 6238)**: a QR code or a key, confirmed with a code; 10 one-time recovery codes (stored as hashes). A code cannot be used twice. Disabling 2FA and changing the password require the current password. An administrator can reset a user's 2FA.
- **Sign-in attempt limit**: after 5 failed attempts (password, 2FA code or SSO) from one IP, sign-in is blocked for 15 minutes. The same limit applies to the current-password check in "My account". The client IP is taken from `X-Forwarded-For` only when the request comes from a trusted proxy (`PANEL_TRUSTED_PROXIES`: addresses, subnets or host names, comma-separated). The default is `caddy,127.0.0.1/32,::1/128`: only the Caddy container is trusted, by name, so other containers on the `caddy` network cannot forge the address. If your Caddy has a different name or sits behind another proxy, set the variable explicitly.
- **SSO**: see [sso.md](sso.md).

## Sessions

- The `berth_session` cookie: `HttpOnly`, `Secure`, `SameSite=Strict`; the database stores only the SHA-256 of the token. The lifetime is 12 hours.
- **My account → Sessions**: a list of devices (IP, browser, time), and any of them can be ended. "Sign out everywhere" is at the bottom of the menu. Changing your own password ends the other sessions. When an administrator disables a user, sets a new password or resets 2FA, all of that user's sessions end. A new role takes effect immediately: the user and the role are read from the database on every request.
- `PANEL_INSECURE_COOKIES=true` removes `Secure`. It is **only** for tests over http on a host other than localhost.

## CSRF and headers

- Every state-changing request made with a session requires a CSRF token (a form field or `X-CSRF-Token` for HTMX). The API works only with a Bearer token; cookies are not accepted there.
- CSP: `default-src 'self'; script-src 'self'`, with no inline scripts or handlers. Styles are `'self'` plus a one-time nonce that the CodeMirror editor uses to mark its style sheet. `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `COOP: same-origin`.

## Audit

Every change (sign-ins, users, tokens, sites, PKI, settings, backups, restores) is recorded with the user, the IP, the object and a **link to the configuration version** that it created. The page is "Audit log"; the API is `GET /api/v1/audit`.

## Client certificates (mTLS)

The **TLS** tab of a site → "TLS versions and client certificates". Paste the certificate of the authority that signed the client certificates and choose a mode:

| Mode | What it does |
|---|---|
| `require_and_verify` | lets in only clients with a valid certificate from a trusted authority. This is **the only mode that protects the site** |
| `verify_if_given` | verifies the certificate if one is presented, but also lets clients in without one |
| `require` | requires a certificate but does not verify it |
| `request` | requests a certificate and requires nothing |

Client certificates can be issued in the panel, or you can bring your own.

**Panel certificates.** The **Client certificates** page (the "Certificates" section, administrators only): specify who the certificate is issued to and its lifetime. The panel shows the password once and lets you download a `.p12` file (for browsers and operating systems) and a PEM file (for `curl` and programs). On the site, choose the `require_and_verify` mode and tick "Certificates issued by the panel".

- The panel has a separate certificate authority for this, unrelated to the authorities that issue site certificates. It is created when the first certificate is issued; its key is stored encrypted with the panel key (`PANEL_SECRET_KEY_FILE`).
- The panel does not store the private key of a client certificate. If the file is lost, issue a new certificate and revoke the old one.
- **Revocation takes effect immediately.** Caddy does not support revocation lists, so the panel passes it a list of the valid certificates (the `leaf` check); a revoked certificate is not on it. The list is not part of the configuration history: rolling back to an old version does not bring a revoked certificate back.
- **Two `.p12` files with the same password.** The main one is encrypted with AES-256 (the OpenSSL 3 format). The "for older systems" variant uses 3DES and SHA-1: it gives the key weaker protection, but it is accepted by systems that reject the main file or report a wrong password when the password is correct, which is how the keychain behaves on many versions of macOS and iOS. Start with the main file; delete the legacy variant after installation.
- **What has been tested.** Both files are read by OpenSSL 3, the Firefox store (NSS), Java and `certutil` on Windows. Import on macOS, iOS and Android has not been tested; the procedure for checking it is below.
- **Term and reissuing.** Client certificates cannot be renewed. Once a certificate has fewer days left than the number set on the "Certificates" page (14 by default), it is marked "expires soon" in the list and appears in the summary on "Overview". "Reissue" issues a new certificate for the same name and the same term and immediately revokes the previous one; a revoked certificate cannot be reissued.
- **Replacing the authority.** The authority is valid for 10 years. "Replace the certificate authority" on the same page creates a new authority. If the "Keep the issued certificates working" box is not ticked, all issued certificates are revoked: the old ones stop working immediately and every holder needs a new one, which is what you want if the authority's key may have leaked (for example, a backup leaked together with the panel key). With the box ticked, it is a planned replacement before the authority expires (the page shows a warning one year before that): the issued certificates work until they expire or are revoked, the sites trust the previous authority as long as at least one of its certificates is valid, and new certificates are issued by the new authority. The previous authority's key is deleted in either case.
- **REST API.** Issuing, reissuing, listing, revoking and deleting certificates and replacing the authority are available to an administrator token; see [api.md](api.md). The response to an issue or reissue request is the only place that contains the private key and the password.

**How to test on your own device.** Issue a certificate, enable `require_and_verify` with "Certificates issued by the panel" on a test site, and open the site:

| System | Installation | Expected result |
|---|---|---|
| Windows | double-click the `.p12` → the Certificate Import Wizard opens → store location "Current User" → password | Chrome and Edge prompt you to choose a certificate |
| macOS | Keychain Access → "File" > "Import Items" → select the `.p12`, destination keychain "login" → password | Safari and Chrome prompt you to choose a certificate |
| iOS, iPadOS | open the file → "Settings" → "Profile Downloaded" → "Install", then follow the on-screen instructions | Safari opens the site |
| Android | "Settings" → "Security & privacy" → "More security settings" → "Encryption & credentials" → "Install a certificate" → "VPN & app user certificate" (Pixel, Android 14 or later; the path differs on other devices) | Chrome prompts you to choose a certificate |
| Firefox (any system) | "Settings" → "Privacy and security" → "Certificates" → "Manage certificates" → "Your Certificates" → "Import" | Firefox prompts you to choose a certificate |

Without a certificate, the site should refuse the connection. If the main file is not accepted, try again with the variant for older systems.

**Your own certificates.** On the TLS tab, paste the certificate of the authority that signed them (`openssl`, `step`). The panel does not track revocation of such certificates. Your own authority and panel certificates cannot be combined on one site.

As long as at least one site requests client certificates, `strict_sni_host` on the "Server" page cannot be set to `insecure_off`; the reason is in [design-notes.md](design-notes.md).

## On-Demand TLS

The "Issue the certificate at the first connection (On-Demand TLS)" checkbox on a site (with a `*.` host) enables On-Demand TLS. Before issuing, Caddy asks the panel with `GET http://panel:8080/tls/ask?domain=…` (the `permission` → `http` module, the documented replacement for the deprecated `ask`). The response is 200 only for the exact host of an enabled site or for one level under the `*.` host of a site with On-Demand; otherwise it is 404. Requests that arrive through a proxy (`X-Forwarded-For`) get 403: the endpoint is available only to Caddy from inside the network. This prevents certificates from being issued for arbitrary names (CA rate limits, storage filling up).

"Extra certificate names" (`tls.certificates.automate`) in "Settings" is for names that are needed by other Caddy apps (for example, layer4) rather than by HTTP sites.

## Containers

| | caddy | panel |
|---|---|---|
| user | 65532 | 65532 (distroless nonroot) |
| file system | read-only (`read_only`); writes only to volumes and the `/tmp` tmpfs | the same |
| capabilities | `cap_drop: ALL` | `cap_drop: ALL` |
| `no-new-privileges` | yes | yes |
| ports 80/443 | sysctl `ip_unprivileged_port_start=0` | — |
| admin API | a 0660 unix socket in the `caddy_run` volume, shared only with the panel | |

Access to Docker goes through `docker-socket-proxy` and is read-only; write access (`docker-compose.write.yml`) is equivalent to root on the host.

## Secrets

- `secrets/db_password`, `secrets/db_root_password`, `secrets/panel_key` are Docker secrets. `panel_key` encrypts (AES-256-GCM) the CA keys, basic_auth passwords, DNS/EAB credentials, the SSO secret, TOTP secrets and the scheduled-backup password. **Back it up** together with your volume backups, or use the panel's encrypted backups (they do not need the key).
