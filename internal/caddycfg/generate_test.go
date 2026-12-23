package caddycfg

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/testpki"
)

var update = flag.Bool("update", false, "rewrite golden files")

func site(id string, hosts ...string) model.Site {
	return model.Site{
		ID: id, Name: id, Hosts: hosts, Enabled: true,
		Upstreams: []model.Upstream{{Dial: id + ":3000", Scheme: model.SchemeHTTP}},
	}
}

func cases() map[string]model.Desired {
	base := model.DefaultSettings()

	internal := site("grafana", "grafana.home.lan")
	internal.TLSMode = model.TLSInternal

	acme := site("blog", "blog.example.com", "www.blog.example.com")
	acme.TLSMode = model.TLSPublicACME
	acmeSt := base
	acmeSt.ACMEEmail = "admin@example.com"
	acmeSt.ACMEStaging = true

	offlineSt := acmeSt
	offlineSt.Offline = true

	lan := site("nas", "nas.home.lan")
	lan.LANOnly = true
	lan.MaintenancePage = true

	plain := site("printer", "printer.home.lan")
	plain.TLSMode = model.TLSNone

	tlsUp := site("unifi", "unifi.home.lan")
	tlsUp.Upstreams = []model.Upstream{{Dial: "unifi:8443", Scheme: model.SchemeHTTPS, InsecureSkipVerify: true, TLSServerName: "unifi"}}
	h2c := site("grpc", "grpc.home.lan")
	h2c.Upstreams = []model.Upstream{{Dial: "grpc:9000", Scheme: model.SchemeH2C}}

	disabled := site("old", "old.home.lan")
	disabled.Enabled = false

	panelSt := base
	panelSt.PanelHost = "panel.home.lan"
	panelSt.RootPublishing = true
	panelSt.RootHost = "ca.home.lan"

	// ---- stage 3: PKI ----
	pki := model.DefaultPKI("")
	pki.CAs = append(pki.CAs, model.CA{
		ID: "corp", Name: "Corp CA", RootCN: "Corp Root", IntermediateCN: "Corp Intermediate",
		IntermediateLifetime: "30d", MaintenanceInterval: "10m", RenewalWindowRatio: 0.3,
		RootCert: "corp-root", RootKey: "corp-root-key", IntermediateCert: "corp-int", IntermediateKey: "corp-int-key",
	})
	pki.Issuers = []model.Issuer{
		{ID: "stepca", Name: "step-ca", Directory: "https://ca.home.lan:9000/acme/acme/directory",
			RootCert: "step-root", Email: "ops@home.lan", EABKeyID: "kid-1", EABMacKey: "sec-eab",
			Challenge: model.ChallengeHTTP, PreferredRootCN: []string{"Smallstep Root"}, KeyType: "p256"},
		{ID: "cf", Name: "Let's Encrypt (Cloudflare DNS)", Public: true,
			Directory: "https://acme-v02.api.letsencrypt.org/directory", Email: "ops@example.com",
			Challenge: model.ChallengeDNS, DNSProvider: "cloudflare", DNSCredentials: "sec-cf",
			DNSResolvers: []string{"1.1.1.1"}},
	}
	pki.Certs = []model.CustomCert{{ID: "c1", Name: "legacy", CertBlob: "custom-cert", KeyBlob: "custom-key", Subjects: []string{"legacy.home.lan"}}}
	secrets := map[string]string{"sec-eab": "bWFjLWtleQ", "sec-cf": `{"api_token":"Zx9kQ2mN7pR4tV8wY1aB3cD5eF6gH0jK2lM4nP6q"}`}

	corpSite := site("wiki", "wiki.home.lan")
	corpSite.TLSMode, corpSite.CAID = model.TLSInternal, "corp"
	stepSite := site("git", "git.home.lan")
	stepSite.TLSMode, stepSite.IssuerID, stepSite.FallbackInternal = model.TLSLocalACME, "stepca", true
	customSite := site("legacy", "legacy.home.lan")
	customSite.TLSMode, customSite.CertID = model.TLSCustom, "c1"
	dnsSite := site("shop", "shop.example.com")
	dnsSite.TLSMode, dnsSite.IssuerID = model.TLSPublicACME, "cf"

	acmeSrv := pki
	acmeSrv.ACMEServer = model.ACMEServer{Enabled: true, Host: "acme.home.lan", CAID: "corp", Lifetime: "24h",
		Resolvers: []string{"192.168.1.1"}, Challenges: []string{"http-01", "tls-alpn-01"}, AllowWildcard: true,
		AllowDomains: []string{"*.home.lan"}, AllowIPRanges: []string{"192.168.0.0/16"}, DenyDomains: []string{"bank.home.lan"}, LANOnly: true}

	wildInt := pki
	wildInt.Wildcards = []model.Wildcard{{Domain: "home.lan", Mode: model.TLSInternal}}
	wildDNS := pki
	wildDNS.Wildcards = []model.Wildcard{{Domain: "example.com", Mode: model.TLSPublicACME, Issuer: "cf"}}
	deep := site("deep", "a.b.home.lan") // not covered by *.home.lan
	deep.TLSMode = model.TLSInternal

	offlinePKI := offlineSt
	offlinePKI.DefaultTLS, offlinePKI.DefaultIssuer = model.TLSPublicACME, "cf"
	inherit := site("inh", "inh.example.com")

	files := "/var/lib/caddy-panel/files"
	pk := func(p model.PKI) model.Desired {
		return model.Desired{Settings: base, PKI: p, FilesDir: files, Secrets: secrets}
	}
	withSites := func(d model.Desired, s ...model.Site) model.Desired { d.Sites = s; return d }

	onDemand := site("od", "*.apps.home.lan")
	onDemand.TLSMode = model.TLSInternal
	onDemand.Opts.OnDemandTLS = true
	odSt := base
	odSt.OnDemandAsk = "http://panel:8080/tls/ask"
	odSt.AutomateNames = []string{"mqtt.home.lan", "od.home.lan"}
	odD := withSites(pk(pki), onDemand, site("plain", "od.home.lan"))
	odD.Settings = odSt

	// ECH published through the DNS provider of the Cloudflare issuer.
	echSt := base
	echSt.Server.ECH = []string{"ech.example.com"}
	echSt.Server.ECHDNS = "cf"
	echD := withSites(pk(pki), dnsSite)
	echD.Settings = echSt

	// Per-site handshake options, next to a site with an uploaded
	// certificate (one policy carries both) and an untouched site.
	strict := site("vault", "vault.home.lan", "*.vault.home.lan")
	strict.TLSMode = model.TLSInternal
	strict.Opts.TLS = model.SiteTLS{ProtocolMin: "tls1.3", Curves: []string{"x25519", "secp256r1"}, ClientAuth: "require"}
	legacyTLS := customSite
	legacyTLS.Opts.TLS = model.SiteTLS{ProtocolMin: "tls1.2", ProtocolMax: "tls1.2",
		Ciphers: []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}}

	return map[string]model.Desired{
		"dns01_ech":          echD,
		"site_tls":           withSites(pk(pki), strict, legacyTLS, internal),
		"on_demand_automate": odD,
		"pki_imported_ca":    withSites(pk(pki), corpSite, internal),
		"local_acme":         withSites(pk(pki), stepSite),
		"custom_cert":        withSites(pk(pki), customSite, internal),
		"dns01_public":       withSites(pk(pki), dnsSite),
		"acme_server":        withSites(pk(acmeSrv), internal),
		"wildcard_internal":  withSites(pk(wildInt), internal, deep, customSite),
		"dns01_wildcard":     withSites(pk(wildDNS), dnsSite),
		"offline_issuer":     {Settings: offlinePKI, PKI: pki, FilesDir: files, Secrets: secrets, Sites: []model.Site{inherit}},
		"empty":              {Settings: base},
		"internal_ca":        {Settings: base, Sites: []model.Site{internal}},
		"public_acme":        {Settings: acmeSt, Sites: []model.Site{acme}},
		"offline_fallback":   {Settings: offlineSt, Sites: []model.Site{acme, internal}},
		"lan_maintenance":    {Settings: base, Sites: []model.Site{lan}},
		"http_only":          {Settings: base, Sites: []model.Site{plain}},
		"upstream_schemes":   {Settings: base, Sites: []model.Site{tlsUp, h2c}},
		"disabled_site":      {Settings: base, Sites: []model.Site{disabled, internal}},
		"panel_and_root_ca":  {Settings: panelSt, Sites: []model.Site{internal, plain}},
	}
}

func TestGolden(t *testing.T) {
	for name, d := range cases() {
		t.Run(name, func(t *testing.T) {
			got, err := Build(d)
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid(got) {
				t.Fatal("invalid JSON")
			}
			again, _ := Build(d)
			if !bytes.Equal(got, again) {
				t.Fatal("Build is not deterministic")
			}
			path := filepath.Join("testdata", name+".json")
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("missing golden (run with -update): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("golden mismatch for %s\n--- got ---\n%s", name, got)
			}
		})
	}
}

// TestCaddyValidate checks every golden file with a real Caddy binary.
// Set CADDY_BIN to enable (CI downloads/builds Caddy).
func TestCaddyValidate(t *testing.T) {
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN not set")
	}
	dnsBin := os.Getenv("CADDY_DNS_BIN") // Caddy built with dns.providers.cloudflare
	filesDir := t.TempDir()
	root := testpki.Root("Corp Root")
	inter := root.Intermediate("Corp Intermediate")
	step := testpki.Root("Smallstep Root")
	leaf := root.Leaf(90*24*time.Hour, "legacy.home.lan")
	for name, b := range map[string][]byte{
		"corp-root": root.CertPEM, "corp-root-key": root.KeyPEM,
		"corp-int": inter.CertPEM, "corp-int-key": inter.KeyPEM,
		"step-root": step.CertPEM, "custom-cert": leaf.CertPEM, "custom-key": leaf.KeyPEM,
	} {
		os.WriteFile(filepath.Join(filesDir, name+".pem"), b, 0o600)
	}
	files, _ := filepath.Glob("testdata/*.json")
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			bin := bin
			if strings.HasPrefix(filepath.Base(f), "dns01") {
				if dnsBin == "" {
					t.Skip("CADDY_DNS_BIN not set (needs dns.providers.cloudflare)")
				}
				bin = dnsBin
			}
			// Point admin at a temp socket so validation never touches /run.
			raw, _ := os.ReadFile(f)
			raw = bytes.ReplaceAll(raw, []byte("/var/lib/caddy-panel/files"), []byte(filesDir))
			sock := filepath.Join(t.TempDir(), "a.sock")
			raw = bytes.ReplaceAll(raw, []byte("unix//run/caddy/admin.sock|0660"), []byte("unix/"+sock+"|0660"))
			tmp := filepath.Join(t.TempDir(), "c.json")
			os.WriteFile(tmp, raw, 0o644)
			cmd := exec.Command(bin, "validate", "--config", tmp)
			cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir())
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("caddy validate failed: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "Valid configuration") {
				t.Fatalf("unexpected output: %s", out)
			}
		})
	}
}

func TestDuplicateHost(t *testing.T) {
	a, b := site("a", "x.home.lan"), site("b", "x.home.lan")
	if _, err := Build(model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{a, b}}); err == nil {
		t.Fatal("expected duplicate host error")
	}
}

func TestOfflineNeverUsesACME(t *testing.T) {
	d := cases()["offline_fallback"]
	out, _ := Build(d)
	if bytes.Contains(out, []byte(`"module": "acme"`)) || bytes.Contains(out, []byte("letsencrypt")) {
		t.Fatalf("offline config references public ACME:\n%s", out)
	}
}

func TestPKIRules(t *testing.T) {
	d := cases()["wildcard_internal"]
	out, err := Build(d)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			TLS struct {
				Automation struct {
					Policies []struct {
						Subjects []string `json:"subjects"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
		} `json:"apps"`
	}
	json.Unmarshal(out, &cfg)
	var subjects []string
	for _, p := range cfg.Apps.TLS.Automation.Policies {
		subjects = append(subjects, p.Subjects...)
	}
	got := strings.Join(subjects, ",")
	// grafana.home.lan is covered by *.home.lan; a.b.home.lan is not; the
	// custom-cert host is never automated.
	if strings.Contains(got, "grafana.home.lan") || !strings.Contains(got, "*.home.lan") ||
		!strings.Contains(got, "a.b.home.lan") || strings.Contains(got, "legacy.home.lan") {
		t.Fatalf("unexpected subjects: %s", got)
	}

	bad := cases()["local_acme"]
	bad.Secrets = nil
	if _, err := Build(bad); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("missing secret should fail clearly, got %v", err)
	}
	wrong := cases()["local_acme"]
	wrong.Sites[0].IssuerID = "cf" // public issuer in local mode
	if _, err := Build(wrong); err == nil {
		t.Fatal("public issuer accepted in local_acme mode")
	}
	off := cases()["dns01_wildcard"]
	off.Settings.Offline = true
	off.Sites = nil
	if _, err := Build(off); err == nil {
		t.Fatal("public wildcard accepted in offline mode")
	}
	// Offline + inherited public issuer → local CA, no ACME at all.
	o, _ := Build(cases()["offline_issuer"])
	if bytes.Contains(o, []byte(`"module": "acme"`)) || bytes.Contains(o, []byte("Zx9kQ2mN7pR4")) {
		t.Fatalf("offline config references ACME:\n%s", o)
	}
}
