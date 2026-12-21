// Package obs reads what Caddy reports about itself: log files in the shared
// log directory and Prometheus metrics from the admin API.
package obs

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Entry is one log line. Access-log fields are filled for "handled request".
type Entry struct {
	TS     time.Time
	Level  string
	Logger string
	Msg    string
	// Access log.
	Host     string
	Method   string
	URI      string
	Proto    string
	Status   int
	Duration float64 // seconds
	Size     int64
	RemoteIP string
	ClientIP string
	UserID   string
	UA       string
	// Other logs.
	Error      string
	Identifier string // tls.obtain / tls.renew
	Issuer     string
	Raw        string // the line when it is not JSON (console format)
}

// IsAccess reports whether the entry is an access-log entry.
func (e Entry) IsAccess() bool { return strings.HasPrefix(e.Logger, "http.log.access") }

// IP is the client IP when known, else the remote IP.
func (e Entry) IP() string {
	if e.ClientIP != "" {
		return e.ClientIP
	}
	return e.RemoteIP
}

// Path is the URI without the query string.
func (e Entry) Path() string {
	if i := strings.IndexByte(e.URI, '?'); i >= 0 {
		return e.URI[:i]
	}
	return e.URI
}

type rawEntry struct {
	Level   string          `json:"level"`
	TS      json.RawMessage `json:"ts"`
	Logger  string          `json:"logger"`
	Msg     string          `json:"msg"`
	Request struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Proto    string              `json:"proto"`
		Method   string              `json:"method"`
		Host     string              `json:"host"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
	UserID     string  `json:"user_id"`
	Duration   float64 `json:"duration"`
	Size       int64   `json:"size"`
	Status     int     `json:"status"`
	Error      string  `json:"error"`
	Identifier string  `json:"identifier"`
	Issuer     string  `json:"issuer"`
}

// Parse turns one line into an Entry; lines that are not JSON keep Raw.
func Parse(line []byte) Entry {
	line = bytes.TrimSpace(line)
	var r rawEntry
	if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &r) != nil {
		return Entry{Raw: string(line)}
	}
	e := Entry{
		TS: parseTS(r.TS), Level: r.Level, Logger: r.Logger, Msg: r.Msg,
		Host: r.Request.Host, Method: r.Request.Method, URI: r.Request.URI, Proto: r.Request.Proto,
		Status: r.Status, Duration: r.Duration, Size: r.Size,
		RemoteIP: r.Request.RemoteIP, ClientIP: r.Request.ClientIP, UserID: r.UserID,
		Error: r.Error, Identifier: r.Identifier, Issuer: r.Issuer,
	}
	if ua := r.Request.Headers["User-Agent"]; len(ua) > 0 {
		e.UA = ua[0]
	}
	return e
}

// ts is a float (seconds) with the default encoder, a string with custom
// time formats.
func parseTS(raw json.RawMessage) time.Time {
	if len(raw) == 0 {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(string(raw), 64); err == nil {
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9))
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		for _, layout := range []string{time.RFC3339Nano, "2006/01/02 15:04:05.000"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

// Filter selects entries. Zero values match everything.
type Filter struct {
	Status string // "2xx", "4xx", "5xx", "err" (>= 400) or an exact code
	IP     string // prefix of the client IP or a CIDR
	Host   string // host without port
	Q      string // substring of the URI, message or error
	Level  string // minimum level for non-access logs: info, warn, error
}

var levelRank = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3, "panic": 4, "fatal": 5}

// Match reports whether e passes the filter.
func (f Filter) Match(e Entry) bool {
	if f.Status != "" {
		switch {
		case f.Status == "err":
			if e.Status < 400 {
				return false
			}
		case len(f.Status) == 3 && strings.HasSuffix(f.Status, "xx"):
			if e.Status/100 != int(f.Status[0]-'0') {
				return false
			}
		default:
			if strconv.Itoa(e.Status) != f.Status {
				return false
			}
		}
	}
	if f.IP != "" {
		ip := e.IP()
		if _, n, err := net.ParseCIDR(f.IP); err == nil {
			if p := net.ParseIP(ip); p == nil || !n.Contains(p) {
				return false
			}
		} else if !strings.HasPrefix(ip, f.IP) {
			return false
		}
	}
	if f.Host != "" && HostOnly(e.Host) != strings.ToLower(f.Host) {
		return false
	}
	if f.Level != "" && levelRank[e.Level] < levelRank[f.Level] {
		return false
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		hay := strings.ToLower(e.URI + " " + e.Msg + " " + e.Error + " " + e.Raw + " " + e.Identifier + " " + e.Logger)
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

// HostOnly strips the port from a Host header value.
func HostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// Tail returns up to n matching entries from the last maxBytes of the file,
// newest first, and the file size (the offset to Follow from).
func Tail(path string, maxBytes int64, n int, f Filter) ([]Entry, int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := st.Size()
	start := size - maxBytes
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	if _, err := fh.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, 0, err
	}
	if start > 0 {
		// Drop the partial first line.
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	lines := bytes.Split(buf, []byte{'\n'})
	var out []Entry
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		if len(bytes.TrimSpace(lines[i])) == 0 {
			continue
		}
		if e := Parse(lines[i]); f.Match(e) {
			out = append(out, e)
		}
	}
	return out, size, nil
}

// Follow reads complete lines written after offset. A file that shrank was
// rotated or truncated: reading restarts from its beginning. It returns the
// matching entries (oldest first) and the new offset.
func Follow(path string, offset int64, f Filter) ([]Entry, int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, offset, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, offset, err
	}
	if st.Size() < offset {
		offset = 0
	}
	if st.Size() == offset {
		return nil, offset, nil
	}
	const max = 1 << 20
	n := st.Size() - offset
	if n > max {
		offset, n = st.Size()-max, max
	}
	buf := make([]byte, n)
	if _, err := fh.ReadAt(buf, offset); err != nil && err != io.EOF {
		return nil, offset, err
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		return nil, offset, nil // no complete line yet
	}
	var out []Entry
	for _, l := range bytes.Split(buf[:end], []byte{'\n'}) {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		if e := Parse(l); f.Match(e) {
			out = append(out, e)
		}
	}
	return out, offset + int64(end) + 1, nil
}

// CertEvent is a certificate event found in Caddy's log.
type CertEvent struct {
	TS         time.Time
	Kind       string // obtained, renewed, failed, obtaining
	Identifier string
	Issuer     string
	Error      string
}

// CertEvents extracts certificate events from entries (newest first in,
// newest first out).
func CertEvents(entries []Entry) []CertEvent {
	var out []CertEvent
	for _, e := range entries {
		if !strings.HasPrefix(e.Logger, "tls.obtain") && !strings.HasPrefix(e.Logger, "tls.renew") &&
			!strings.HasPrefix(e.Logger, "tls.issuance") && e.Logger != "tls" {
			continue
		}
		kind := ""
		switch {
		case strings.Contains(e.Msg, "certificate obtained successfully"):
			kind = "obtained"
		case strings.Contains(e.Msg, "certificate renewed successfully"):
			kind = "renewed"
		case e.Level == "error" || strings.Contains(e.Msg, "could not get certificate"):
			kind = "failed"
		default:
			continue
		}
		out = append(out, CertEvent{TS: e.TS, Kind: kind, Identifier: e.Identifier, Issuer: e.Issuer, Error: e.Error})
	}
	return out
}
