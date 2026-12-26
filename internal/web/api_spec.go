package web

import (
	"net/http"
	"regexp"
	"strings"
)

// OpenAPI 3.1 document, built from apiTable.

type obj = map[string]any

func ref(name string) obj { return obj{"$ref": "#/components/schemas/" + name} }
func arr(item obj) obj    { return obj{"type": "array", "items": item} }
func str(desc string) obj { return obj{"type": "string", "description": desc} }

var apiSchemas = obj{
	"Error": obj{"type": "object", "required": []string{"error"}, "properties": obj{"error": str("What went wrong")}},
	"Status": obj{"type": "object", "properties": obj{
		"caddy": obj{"type": "object", "properties": obj{
			"reachable": obj{"type": "boolean"}, "in_sync": obj{"type": "boolean"}, "version": str("Caddy version"),
			"last_apply": obj{"type": "string", "format": "date-time"}, "last_error": str("Last apply error")}},
		"sites": obj{"type": "integer"}, "sites_enabled": obj{"type": "integer"}, "containers": obj{"type": "integer"}}},
	"Me": obj{"type": "object", "properties": obj{"username": str(""), "role": obj{"enum": []string{"admin", "editor", "viewer"}},
		"token": obj{"type": "object"}}},
	"Upstream": obj{"type": "object", "required": []string{"dial", "scheme"}, "properties": obj{
		"dial": str("host:port, e.g. grafana:3000"), "scheme": obj{"enum": []string{"http", "https", "h2c"}},
		"insecure_skip_verify": obj{"type": "boolean"}, "tls_server_name": str("")}},
	"TLSMode": obj{"type": "string", "enum": []string{"", "inherit", "internal", "local_acme", "public_acme", "custom", "none"},
		"description": "Empty or inherit = the default TLS mode from Settings"},
	"SiteInput": obj{"type": "object", "required": []string{"hosts"}, "additionalProperties": false, "properties": obj{
		"name": str("Display name; defaults to the first host"), "hosts": arr(str("Full host name, e.g. grafana.home.lan")),
		"upstreams": arr(ref("Upstream")), "tls_mode": ref("TLSMode"),
		"ca_id": str("CA for internal TLS (empty = local)"), "issuer_id": str("Certificate source for ACME modes"),
		"cert_id": str("Uploaded certificate for custom TLS"), "fallback_internal": obj{"type": "boolean"},
		"lan_only": obj{"type": "boolean"}, "enabled": obj{"type": "boolean", "default": true},
		"maintenance_page": obj{"type": "boolean"},
		"opts":             obj{"type": "object", "description": "Rules, access, headers, proxy tuning, log and Caddyfile fragment (as returned in Site.opts). Fragments are compiled by Caddy and checked by the same policy as in the UI."}}},
	"Site": obj{"type": "object", "properties": obj{
		"id": str("UUID"), "name": str(""), "hosts": arr(str("")), "enabled": obj{"type": "boolean"}, "tls_mode": ref("TLSMode"),
		"lan_only": obj{"type": "boolean"}, "upstreams": arr(ref("Upstream")), "container_name": str(""),
		"from_labels": obj{"type": "boolean"}, "maintenance_page": obj{"type": "boolean"}, "opts": obj{"type": "object"},
		"created_at": obj{"type": "string", "format": "date-time"}, "updated_at": obj{"type": "string", "format": "date-time"}}},
	"SiteList": arr(ref("Site")),
	"Change":   obj{"type": "object", "properties": obj{"ok": obj{"type": "boolean"}, "version": obj{"type": "integer", "description": "New config version"}}},
	"ContainerList": arr(obj{"type": "object", "properties": obj{
		"id": str(""), "name": str(""), "image": str(""), "state": str(""), "project": str(""), "service": str(""),
		"networks":  obj{"type": "object", "additionalProperties": obj{"type": "string"}},
		"web_ports": arr(obj{"type": "integer"}), "shares_caddy_network": obj{"type": "boolean"}, "site_id": str("Published site, if any")}}),
	"PublishInput": obj{"type": "object", "additionalProperties": false, "properties": obj{
		"port": obj{"type": "integer", "description": "Defaults to the best HTTP port"}, "subdomain": str("Defaults to the service name"),
		"base": str("Base domain; defaults to the default one"), "scheme": obj{"enum": []string{"http", "https", "h2c"}},
		"tls_mode": ref("TLSMode"), "ca_id": str(""), "issuer_id": str(""), "lan_only": obj{"type": "boolean", "default": true},
		"insecure_skip_verify": obj{"type": "boolean"}}},
	"VersionList": arr(obj{"type": "object", "properties": obj{
		"id": obj{"type": "integer"}, "created_at": obj{"type": "string", "format": "date-time"}, "username": str(""),
		"comment": str(""), "status": obj{"enum": []string{"applied", "failed"}}, "error": str(""), "sha256": str("")}}),
	"AuditList": arr(obj{"type": "object", "properties": obj{
		"id": obj{"type": "integer"}, "ts": obj{"type": "string", "format": "date-time"}, "username": str(""), "ip": str(""),
		"action": str(""), "target": str(""), "details": str(""), "version_id": obj{"type": "integer"}}}),
	"Backup":     obj{"type": "object", "properties": obj{"name": str("File name"), "size": obj{"type": "integer"}, "created": obj{"type": "string", "format": "date-time"}}},
	"BackupList": arr(ref("Backup")),
	"ClientCert": obj{"type": "object", "properties": obj{
		"id": obj{"type": "integer"}, "name": str("Who it was issued to (the certificate's CN)"), "serial": str("Hex serial number"),
		"status":       obj{"enum": []string{"valid", "revoked", "expired"}},
		"expires_soon": obj{"type": "boolean", "description": "Valid, but expires within the warning period set on the Certificates page"},
		"not_before":   obj{"type": "string", "format": "date-time"}, "not_after": obj{"type": "string", "format": "date-time"},
		"created_by": str(""), "created_at": obj{"type": "string", "format": "date-time"}, "revoked_at": obj{"type": "string", "format": "date-time"}}},
	"ClientCertList": arr(ref("ClientCert")),
	"ClientCertInput": obj{"type": "object", "required": []string{"name"}, "additionalProperties": false, "properties": obj{
		"name": str("1-64 letters, digits, spaces and . _ @ -"), "days": obj{"type": "integer", "minimum": 1, "maximum": 3650, "default": 365}}},
	"ClientCertIssued": obj{"type": "object", "description": "The private key, the password and the files are returned only here; the panel does not keep them.", "properties": obj{
		"certificate": ref("ClientCert"), "cert_pem": str("The certificate"), "key_pem": str("Its private key, PKCS #8, not encrypted"),
		"ca_pem": str("The client authority"), "p12_password": str("Password of both .p12 files"),
		"p12": str("PKCS #12, base64 (AES-256)"), "p12_legacy": str("PKCS #12, base64, old format (3DES, SHA-1) for systems that reject the modern one")}},
	"ClientCARotateInput": obj{"type": "object", "required": []string{"confirm"}, "additionalProperties": false, "properties": obj{
		"confirm":     obj{"const": "ROTATE"},
		"keep_issued": obj{"type": "boolean", "default": false, "description": "Leave the issued certificates working until they expire or are revoked; the old authority stays trusted for them. Do not use it when the authority's key may have leaked."}}},
	"ClientCARotated": obj{"type": "object", "properties": obj{
		"ok": obj{"type": "boolean"}, "revoked": obj{"type": "integer", "description": "Certificates that stopped working"}, "ca_pem": str("The new authority")}},
}

var pathParam = regexp.MustCompile(`\{([a-z]+)\}`)

func (s *Server) openAPI() obj {
	paths := obj{}
	for _, rt := range s.apiTable() {
		op := obj{
			"summary":  rt.Summary,
			"tags":     []string{rt.Tag},
			"x-role":   rt.Role,
			"security": []obj{{"bearer": []string{}}},
			"responses": obj{
				"200": obj{"description": "OK", "content": obj{"application/json": obj{"schema": ref(rt.Resp)}}},
				"401": obj{"description": "Missing or invalid token", "content": obj{"application/json": obj{"schema": ref("Error")}}},
				"403": obj{"description": "The token's role is too low (needs " + rt.Role + ")", "content": obj{"application/json": obj{"schema": ref("Error")}}},
			},
		}
		resp := op["responses"].(obj)
		if rt.Method == "POST" && (strings.HasSuffix(rt.Path, "/sites") || strings.HasSuffix(rt.Path, "/publish") || strings.HasSuffix(rt.Path, "/backups") || strings.HasSuffix(rt.Path, "/client-certs") || strings.HasSuffix(rt.Path, "/reissue")) {
			resp["201"], resp["200"] = resp["200"], nil
			delete(resp, "200")
		}
		if rt.Method != "GET" {
			resp["422"] = obj{"description": "Refused: validation or Caddy rejected the config (the running config is unchanged)",
				"content": obj{"application/json": obj{"schema": ref("Error")}}}
		}
		if strings.Contains(rt.Path, "{") {
			resp["404"] = obj{"description": "Not found", "content": obj{"application/json": obj{"schema": ref("Error")}}}
			var params []obj
			for _, m := range pathParam.FindAllStringSubmatch(rt.Path, -1) {
				params = append(params, obj{"name": m[1], "in": "path", "required": true, "schema": obj{"type": "string"}})
			}
			op["parameters"] = params
		}
		if strings.HasSuffix(rt.Path, "/versions") || strings.HasSuffix(rt.Path, "/audit") {
			op["parameters"] = []obj{{"name": "limit", "in": "query", "schema": obj{"type": "integer"}}}
		}
		if rt.Body != "" {
			op["requestBody"] = obj{"required": true, "content": obj{"application/json": obj{"schema": ref(rt.Body)}}}
		}
		item, _ := paths[rt.Path].(obj)
		if item == nil {
			item = obj{}
			paths[rt.Path] = item
		}
		item[strings.ToLower(rt.Method)] = op
	}
	return obj{
		"openapi": "3.1.0",
		"info": obj{"title": "Berth API", "version": "1",
			"description": "Automation API of Berth, a web UI for Caddy. Create a token on the Account page and send it as `Authorization: Bearer berth_…`. A token's role never exceeds its owner's. Every change is validated like in the UI, applied to Caddy and recorded as a config version and in the audit log."},
		"servers":    []obj{{"url": "/"}},
		"paths":      paths,
		"components": obj{"schemas": apiSchemas, "securitySchemes": obj{"bearer": obj{"type": "http", "scheme": "bearer"}}},
	}
}

func (s *Server) apiSpec(w http.ResponseWriter, r *http.Request) {
	apiJSON(w, http.StatusOK, s.openAPI())
}

type apiDocsData struct {
	Routes []apiRoute
}

// apiDocs is a readable endpoint list (no Swagger UI: nothing from a CDN).
func (s *Server) apiDocs(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "api_docs", s.page(r, "api", apiDocsData{Routes: s.apiTable()}))
}
