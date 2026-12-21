// Package caddyapi is a small client for Caddy's admin API over a unix socket.
package caddyapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Client talks to the admin endpoint. Address is either "unix//path/to.sock"
// (optionally with "|mode", which is ignored here) or "http://host:port".
type Client struct {
	base string
	hc   *http.Client
}

// ErrPreconditionFailed is returned when If-Match does not match (HTTP 412).
var ErrPreconditionFailed = errors.New("config changed concurrently (412)")

// APIError carries Caddy's error message for display to the user.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("caddy: %s (HTTP %d)", e.Message, e.Status) }

// New creates a client for the given admin address.
func New(addr string) *Client {
	if strings.HasPrefix(addr, "unix/") {
		path := strings.TrimPrefix(addr, "unix/")
		if i := strings.LastIndex(path, "|"); i >= 0 {
			path = path[:i]
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		}
		return &Client{base: "http://caddy-admin", hc: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
	}
	return &Client{base: strings.TrimRight(addr, "/"), hc: &http.Client{Timeout: 60 * time.Second}}
}

// do sends one request and returns the status, headers and body; the
// response body is always read and closed here.
func (c *Client) do(ctx context.Context, method, path string, body []byte, hdr map[string]string) (int, http.Header, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return 0, nil, nil, err
	}
	// Caddy enforces Host/Origin checks on the admin endpoint; a fixed
	// Host is accepted for unix sockets.
	req.Host = "caddy-admin"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if resp.StatusCode == http.StatusPreconditionFailed {
		return resp.StatusCode, resp.Header, data, ErrPreconditionFailed
	}
	if resp.StatusCode >= 400 {
		return resp.StatusCode, resp.Header, data, &APIError{Status: resp.StatusCode, Message: errMessage(data)}
	}
	return resp.StatusCode, resp.Header, data, nil
}

func errMessage(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		return e.Error
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return "empty error response"
	}
	return s
}

// Config returns the running config and its Etag.
func (c *Client) Config(ctx context.Context) ([]byte, string, error) {
	_, h, data, err := c.do(ctx, http.MethodGet, "/config/", nil, nil)
	if err != nil {
		return nil, "", err
	}
	return data, h.Get("Etag"), nil
}

// Load replaces the whole config. If ifMatch is non-empty it is sent as
// If-Match; on 412 the caller should re-read and retry (see LoadRetry).
// Caddy keeps the old config if the new one fails to apply.
func (c *Client) Load(ctx context.Context, cfg []byte, ifMatch string) error {
	hdr := map[string]string{}
	if ifMatch != "" {
		hdr["If-Match"] = ifMatch
	}
	_, _, _, err := c.do(ctx, http.MethodPost, "/load", cfg, hdr)
	return err
}

// Replace sets the whole config via POST /config/ with If-Match. Unlike
// /load, the /config/ endpoints honor Etag/If-Match (checked against Caddy
// v2.11.9: /load ignores If-Match), so this is what gives us optimistic
// locking. Caddy still rolls back if the new config fails to apply.
func (c *Client) Replace(ctx context.Context, cfg []byte, ifMatch string) error {
	hdr := map[string]string{}
	if ifMatch != "" {
		hdr["If-Match"] = ifMatch
	}
	_, _, _, err := c.do(ctx, http.MethodPost, "/config/", cfg, hdr)
	return err
}

// LoadRetry applies cfg with optimistic locking: it reads the current Etag,
// replaces the config with If-Match and retries a few times on 412.
func (c *Client) LoadRetry(ctx context.Context, cfg []byte) error {
	var err error
	for i := 0; i < 3; i++ {
		var etag string
		if _, etag, err = c.Config(ctx); err != nil {
			return err
		}
		err = c.Replace(ctx, cfg, etag)
		if !errors.Is(err, ErrPreconditionFailed) {
			return err
		}
	}
	return err
}

// Adapt converts a config in another format (e.g. Caddyfile) to JSON.
func (c *Client) Adapt(ctx context.Context, body []byte, contentType string) (json.RawMessage, []string, error) {
	_, _, data, err := c.do(ctx, http.MethodPost, "/adapt", body, map[string]string{"Content-Type": contentType})
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		Result   json.RawMessage `json:"result"`
		Warnings []struct {
			File, Message string
			Line          int
		} `json:"warnings"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, nil, err
	}
	var warns []string
	for _, w := range out.Warnings {
		warns = append(warns, fmt.Sprintf("%s:%d: %s", w.File, w.Line, w.Message))
	}
	return out.Result, warns, nil
}

// ByID reads an object by its @id.
func (c *Client) ByID(ctx context.Context, id string) (json.RawMessage, error) {
	_, _, data, err := c.do(ctx, http.MethodGet, "/id/"+id, nil, nil)
	return data, err
}

// Upstream status as reported by /reverse_proxy/upstreams.
type Upstream struct {
	Address     string `json:"address"`
	NumRequests int    `json:"num_requests"`
	Fails       int    `json:"fails"`
}

// Upstreams returns the global upstream pool status.
func (c *Client) Upstreams(ctx context.Context) ([]Upstream, error) {
	_, _, data, err := c.do(ctx, http.MethodGet, "/reverse_proxy/upstreams", nil, nil)
	if err != nil {
		return nil, err
	}
	var out []Upstream
	return out, json.Unmarshal(data, &out)
}

// CA is the info returned by /pki/ca/<id>.
type CA struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	RootCommonName         string `json:"root_common_name"`
	IntermediateCommonName string `json:"intermediate_common_name"`
	RootCertificate        string `json:"root_certificate"`
	IntermediateCert       string `json:"intermediate_certificate"`
}

// PKICA returns information about a CA (provisions "local" on first use).
func (c *Client) PKICA(ctx context.Context, id string) (*CA, error) {
	_, _, data, err := c.do(ctx, http.MethodGet, "/pki/ca/"+id, nil, nil)
	if err != nil {
		return nil, err
	}
	var ca CA
	return &ca, json.Unmarshal(data, &ca)
}

// Ping checks that the admin endpoint answers.
func (c *Client) Ping(ctx context.Context) error {
	_, _, err := c.Config(ctx)
	return err
}

// Metrics returns Caddy's Prometheus metrics (admin endpoint /metrics).
func (c *Client) Metrics(ctx context.Context) ([]byte, error) {
	status, _, data, err := c.do(ctx, http.MethodGet, "/metrics", nil, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &APIError{Status: status, Message: errMessage(data)}
	}
	return data, nil
}
