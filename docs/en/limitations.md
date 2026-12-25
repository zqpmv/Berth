# Coverage and limitations

*Translated from the [Russian original](../limitations.md), which is the source of truth.*

## Caddyfile directives

41 directives from the Caddy 2.11 documentation are supported.

| Where | Directives |
|---|---|
| Forms | `reverse_proxy` (with all LB/health/transport suboptions), `handle`, `handle_path`, `route`, `redir`, `respond`, `rewrite`, `uri`, `abort`, `error`, `file_server`, `root`, `try_files` (SPA), `php_fastcgi`, `basic_auth`, `forward_auth`, `header`, `request_header`, `encode`, `request_body`, `handle_errors`, `import`, `invoke`, `tls` |
| CA page | `acme_server` |
| Caddyfile fragment | `fs`, `intercept`, `map`, `method`, `metrics`, `push`, `timeouts`, `tracing`, `vars`, `log_append`, `log_skip`, `log_name`, `log_level` |
| Server settings | `bind`, `log` — forbidden in fragments |
| Forbidden | `templates` — the reason is in [design-notes.md](design-notes.md#security) |

`TestDirectiveCoverage` runs an example of every allowed directive through `caddy adapt` → extraction → building the configuration → `caddy validate`.

## Not done

- Reissuing client certificates when the authority is replaced: the replacement revokes all certificates, and new ones are issued manually or through the REST API. There is no gradual replacement with a period during which both authorities are valid.
- Importing a client `.p12` on macOS, iOS and Android has not been tested on real devices (see [security.md](security.md)).
- The site-level TLS options `alpn` and `insecure_secrets_log`, and a custom configuration of client certificate verification with the `verifier` module (the panel uses `leaf` itself, for the certificates it has issued).
- A separate form for `tracing`: it is an ordinary fragment directive.
- A health check for the Caddy container: only the panel and MariaDB have one.

## Tested on real systems

The scenarios in `test/integration` bring the stack up next to real third-party software in a Docker network without internet access. How to run them is described in [development.md](development.md#integration-scenarios).

| Scenario | Tested with | What is proven |
|---|---|---|
| `haproxy` | HAProxy 3.5 | PROXY protocol v2: the backend sees the address of the client, not of the load balancer; without the option the request does not go through |
| `otlp` | OpenTelemetry Collector 0.167 | Caddy metrics reach the collector over OTLP; with the option turned off they do not |
| `ech` | ECH client from Go | Caddy accepts ECH; a client with an outdated key receives the current configuration and connects |
| `pebble` | Pebble 2.10 (the Let's Encrypt test ACME server) | registration with External Account Binding, as with ZeroSSL; issuance over HTTP-01 and over TLS-ALPN-01 |
| `dns01` | Pebble + BIND 9.21, the `rfc2136` module | a wildcard certificate over DNS-01; the challenge record appears in the zone and is removed; the ECH configuration is published in the HTTPS record of the site |
| `keycloak` | Keycloak 26.8 | sign-in, roles from groups, denial without a group, a local account with the same name is not taken over |
| `authelia` | Authelia 4.39 | the same; the groups and the name come only from UserInfo |
| `authentik` | Authentik 2026.11 | the same; an issuer with a trailing slash |

## Not tested

- **The real Let's Encrypt and ZeroSSL.** Pebble speaks the same protocol, but it is not their production servers. A domain and internet access are needed.
- **The Cloudflare module with the real API.** The DNS-01 mechanism is tested through `rfc2136`; Cloudflare needs a domain and a token. A configuration with `cloudflare` passes `caddy validate`.
- **ECH in a browser.** Publishing HTTPS records is tested on BIND, accepting ECH is tested with a client from Go. A real browser with DNS-over-HTTPS and a public DNS provider has not been tested.
- **Authelia with `two_factor`.** In the test the client policy is `one_factor`.

## Manual check after installation

1. **Load balancing.** Site → "Load balancing": add a second backend, turn on `health_uri` and stop one container. Requests must go only to the live one.
2. **Rules.** Add `handle_path /api/*` → another container, and a `redir`. Check the order with the ↑↓ buttons.
3. **Access.** Create a basic_auth user. In "Config history" the diff must show `[redacted]` instead of the hash.
4. **Snippets.** Create a snippet, attach it to two sites, then break it. The save must be rejected, and the sites keep working.
5. **Fragment.** In "Advanced" try `root * /data` or `reverse_proxy unix//run/caddy/admin.sock`. It must be refused.
6. **Logs.** Site → "Logs": turn the log on, open the site in a browser, then open the "Logs" page. New lines must appear without a reload.
7. **Metrics.** "Server" → "Metrics": turn on `metrics` + `per_host`, open "Metrics". For Prometheus add the "Prometheus /metrics" template to a site.
8. **Caddyfile import.** Paste your Caddyfile, click "Analyse" and read the notes, then click "Import". Check the sites; if necessary, roll back in "Config history".
9. **Auto-publish.** "Settings" → "Auto-publish": turn it on, then start a container with `labels: berth.enable: "true"`. In a few seconds a site marked "from labels" appears.
10. **Load balancer in front of Caddy.** Behind HAProxy or a cloud load balancer turn on `proxy_protocol` for HTTPS and `trusted_proxies`, and check the client IP in the log.
11. **2FA.** "My account" → turn on 2FA with an authenticator app, sign out, sign in with a code; then with a recovery code.
12. **Roles.** Create an editor and a viewer and sign in as each: the viewer does not see the buttons that change anything, and "Users", PKI and "Server" are not available to the editor.
13. **SSO.** Connect Authentik, Keycloak or Authelia following [sso.md](sso.md), and check the sign-in and the role from the group.
14. **Backups.** Download a backup, bring the stack up on another machine (or in another folder with a different project `name:`) and restore it. The sites and the CA root must stay the same, and devices do not need to be reconfigured.
15. **API.** "My account" → API token → `curl -H "Authorization: Bearer …" http://127.0.0.1:8080/api/v1/sites`.
16. **On-Demand TLS.** A site with the host `*.apps.home.lan` and the On-Demand checkbox: open `https://test.apps.home.lan`; the certificate is issued at the first request.
