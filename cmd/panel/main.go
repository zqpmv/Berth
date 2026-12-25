// Command panel runs Berth, a web UI for Caddy.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/autopub"
	"github.com/zqpmv/Berth/internal/backup"
	"github.com/zqpmv/Berth/internal/caddyapi"
	"github.com/zqpmv/Berth/internal/discovery"
	"github.com/zqpmv/Berth/internal/secret"
	"github.com/zqpmv/Berth/internal/store"
	"github.com/zqpmv/Berth/internal/web"
	webassets "github.com/zqpmv/Berth/web"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// envSecret reads KEY_FILE (Docker secret) or KEY.
func envSecret(k string) (string, error) {
	if f := os.Getenv(k + "_FILE"); f != "" {
		b, err := os.ReadFile(f) //nolint:gosec // G703: the path is set by the operator (Docker secret)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", k, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.Getenv(k), nil
}

func dsn() (string, error) {
	if d := os.Getenv("PANEL_DB_DSN"); d != "" {
		return d, nil
	}
	pw, err := envSecret("PANEL_DB_PASSWORD")
	if err != nil {
		return "", err
	}
	c := mysql.NewConfig()
	c.User = env("PANEL_DB_USER", "panel")
	c.Passwd = pw
	c.Net = "tcp"
	c.Addr = env("PANEL_DB_ADDR", "mariadb:3306")
	c.DBName = env("PANEL_DB_NAME", "panel")
	return c.FormatDSN(), nil
}

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// healthURL is where a process in the same container reaches the panel
// listening on addr (PANEL_LISTEN).
func healthURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = "", "8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

// healthcheck asks the running panel whether it and its database are well.
// The image has no shell and no curl, so the binary checks itself: this is
// what the container's HEALTHCHECK runs.
func healthcheck(url string) error {
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("%s: %s %s", url, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

func main() {
	// Sub-commands. Anything unknown is refused: a stray argument must not
	// start a second panel inside a running container.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			if err := healthcheck(healthURL(env("PANEL_LISTEN", ":8080"))); err != nil {
				fmt.Fprintln(os.Stderr, "unhealthy:", err)
				os.Exit(1)
			}
			fmt.Println("ok")
			return
		case "reset-password":
			if err := runReset(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "reset-password:", err)
				os.Exit(1)
			}
			return
		case "version", "-v", "--version":
			fmt.Println(version)
			return
		default:
			fmt.Fprintln(os.Stderr, "usage: panel [healthcheck|version|reset-password <username>]   (no arguments: run the panel; it is configured by PANEL_* variables)")
			os.Exit(2)
		}
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func runReset(args []string) error {
	o, err := parseReset(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d, err := dsn()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, d)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	return resetPassword(ctx, st, o, os.Stdout)
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d, err := dsn()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, d)
	if err != nil {
		return err
	}
	defer st.Close()

	adminAddr := env("CADDY_ADMIN", "unix//run/caddy/admin.sock")
	caddy := caddyapi.New(adminAddr)
	box, err := secret.FromFile(os.Getenv("PANEL_SECRET_KEY_FILE"))
	if err != nil {
		return err
	}
	if box == nil {
		log.Warn("PANEL_SECRET_KEY_FILE is not set: importing keys, uploading certificates and storing DNS/EAB credentials is disabled")
	}
	applier := apply.New(st, caddy, env("CADDY_INFO_DIR", "/run/caddy"), log).
		WithFiles(box, env("PANEL_FILES_DIR", "/var/lib/caddy-panel/files")).
		WithLogs(env("CADDY_LOG_DIR", ""))

	// Keep the stored admin address in step with the environment, so the
	// generated config never cuts the panel off from Caddy.
	if s, err := st.Settings(ctx); err == nil {
		want := adminAddr
		if strings.HasPrefix(want, "unix/") && !strings.Contains(want, "|") {
			want += "|0660"
		}
		changed := false
		if s.AdminListen != want {
			s.AdminListen, changed = want, true
		}
		if ask := env("PANEL_ASK_URL", "http://panel:8080/tls/ask"); s.OnDemandAsk != ask {
			s.OnDemandAsk, changed = ask, true
		}
		if up := env("PANEL_UPSTREAM", ""); up != "" && s.PanelUpstream != up {
			s.PanelUpstream, changed = up, true
		}
		if changed {
			if err := st.SaveSettings(ctx, s); err != nil {
				return fmt.Errorf("save settings from environment: %w", err)
			}
		}
	}

	network := env("CADDY_NETWORK", "caddy")
	var disc *discovery.Service
	if host := env("DOCKER_HOST", "tcp://docker-socket-proxy:2375"); host != "none" {
		p, err := discovery.NewDocker(host, env("DOCKER_WRITE", "false") == "true")
		if err != nil {
			return err
		}
		disc = discovery.NewService(p, discovery.Options{
			Network: network, Logger: log,
			ActiveProbe: func() bool {
				s, err := st.Settings(context.Background())
				return err != nil || s.ActiveProbe
			},
		})
		go disc.Run(ctx)
	}
	var auto *autopub.Reconciler
	if disc != nil {
		auto = autopub.New(st, applier, disc, log)
		go auto.Run(ctx)
	}

	// Only Caddy may report client addresses. It is trusted by name (its
	// address on the Docker network is not known in advance); app containers
	// on the same network are not, so they cannot forge X-Forwarded-For.
	var trusted []netip.Prefix
	var trustedHosts []string
	for _, c := range strings.Split(env("PANEL_TRUSTED_PROXIES", "caddy,127.0.0.1/32,::1/128"), ",") {
		c = strings.TrimSpace(c)
		if p, err := netip.ParsePrefix(c); err == nil {
			trusted = append(trusted, p)
		} else if a, err := netip.ParseAddr(c); err == nil {
			trusted = append(trusted, netip.PrefixFrom(a, a.BitLen()))
		} else if c != "" {
			trustedHosts = append(trustedHosts, c)
		}
	}

	storageDir := env("CADDY_STORAGE_DIR", "/caddy-data/caddy")
	backups := backup.New(st, applier, env("PANEL_BACKUP_DIR", "/var/lib/caddy-panel/backups"), storageDir, log)
	go backups.Run(ctx)

	srv, err := web.New(web.Config{
		Store: st, Applier: applier, Caddy: caddy, Discovery: disc, Logger: log, AutoPublish: auto, Backup: backups,
		Checker:      web.NewChecker(env("CADDY_TLS_ADDR", "caddy:443")),
		Assets:       webassets.FS,
		TrustedProxy: trusted, TrustedProxyHosts: trustedHosts,
		CaddyNetwork: network,
		DevNoSecure:  env("PANEL_INSECURE_COOKIES", "false") == "true",
		StorageDir:   storageDir,
	})
	if err != nil {
		return err
	}

	go applier.RunReconciler(ctx, 60*time.Second)
	go applier.RunHistoryPruner(ctx, time.Hour)
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.PurgeExpiredSessions(context.Background()); err != nil {
					log.Warn("session purge failed", "err", err)
				}
			}
		}
	}()

	hs := &http.Server{
		Addr:              env("PANEL_LISTEN", ":8080"),
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := hs.Shutdown(sctx); err != nil {
			log.Warn("shutdown", "err", err)
		}
	}()
	log.Info("berth listening", "version", version, "addr", hs.Addr, "caddy_admin", adminAddr, "network", network)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
