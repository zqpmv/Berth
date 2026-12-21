package obs

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Sample is one Prometheus sample.
type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// ParseProm parses the Prometheus text format (enough for Caddy's metrics:
// no timestamps, no escaped quotes in label values other than \" and \\).
func ParseProm(data []byte) []Sample {
	var out []Sample
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		s := Sample{Labels: map[string]string{}}
		rest := line
		if i := strings.IndexAny(line, "{ "); i > 0 {
			s.Name = line[:i]
			rest = line[i:]
		} else {
			continue
		}
		if rest[0] == '{' {
			end := labelsEnd(rest)
			if end < 0 {
				continue
			}
			parseLabels(rest[1:end], s.Labels)
			rest = rest[end+1:]
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		s.Value = v
		out = append(out, s)
	}
	return out
}

func labelsEnd(s string) int {
	inQ := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQ = !inQ
		case '}':
			if !inQ {
				return i
			}
		}
	}
	return -1
}

func parseLabels(s string, into map[string]string) {
	for len(s) > 0 {
		eq := strings.IndexByte(s, '=')
		if eq < 0 || eq+1 >= len(s) || s[eq+1] != '"' {
			return
		}
		key := strings.TrimSpace(strings.TrimLeft(s[:eq], ","))
		var val strings.Builder
		i := eq + 2
		for ; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				switch s[i] {
				case 'n':
					val.WriteByte('\n')
				default:
					val.WriteByte(s[i])
				}
				continue
			}
			if s[i] == '"' {
				break
			}
			val.WriteByte(s[i])
		}
		into[key] = val.String()
		s = s[min(i+1, len(s)):]
	}
}

// HostStats are the request metrics of one host.
type HostStats struct {
	Host     string
	Requests float64
	Codes    map[int]float64 // by status class: 2, 3, 4, 5
	Errors   float64         // handler errors
	DurSum   float64
	DurCount float64
	Rate     float64 // requests per second since the previous snapshot
}

// AvgMS is the mean request duration in milliseconds.
func (h HostStats) AvgMS() float64 {
	if h.DurCount == 0 {
		return 0
	}
	return h.DurSum / h.DurCount * 1000
}

// Upstream is the health of one reverse-proxy upstream.
type Upstream struct {
	Addr    string
	Healthy bool
}

// Snapshot is a summary of Caddy's metrics.
type Snapshot struct {
	At        time.Time
	PerHost   bool // the per_host option is on (host label present)
	Hosts     []HostStats
	Upstreams []Upstream
	Total     float64
	Rate      float64
	HTTPOn    bool // HTTP metrics are enabled (any caddy_http_* sample)
}

// Summarize groups Caddy's HTTP metrics by host. A request passes through
// nested handlers (subroute → reverse_proxy) and is counted by each, so per
// host the handler with the most requests is taken as the total.
func Summarize(samples []Sample, at time.Time, prev *Snapshot) Snapshot {
	snap := Snapshot{At: at}
	type key struct{ host, handler string }
	reqs := map[key]float64{}
	codes := map[key]map[int]float64{}
	sums, counts, errs := map[key]float64{}, map[key]float64{}, map[key]float64{}
	for _, s := range samples {
		if strings.HasPrefix(s.Name, "caddy_http_") {
			snap.HTTPOn = true
		}
		h, hasHost := s.Labels["host"]
		if hasHost {
			snap.PerHost = true
		}
		k := key{HostOnly(h), s.Labels["handler"]}
		if k.host == "" {
			k.host = "server " + s.Labels["server"]
		}
		switch s.Name {
		case "caddy_http_requests_total":
			reqs[k] += s.Value
		case "caddy_http_request_errors_total":
			errs[k] += s.Value
		case "caddy_http_request_duration_seconds_count":
			c, _ := strconv.Atoi(s.Labels["code"])
			if codes[k] == nil {
				codes[k] = map[int]float64{}
			}
			codes[k][c/100] += s.Value
			counts[k] += s.Value
		case "caddy_http_request_duration_seconds_sum":
			sums[k] += s.Value
		case "caddy_reverse_proxy_upstreams_healthy":
			snap.Upstreams = append(snap.Upstreams, Upstream{Addr: s.Labels["upstream"], Healthy: s.Value == 1})
		}
	}
	best := map[string]key{}
	for k, v := range reqs {
		if b, ok := best[k.host]; !ok || v > reqs[b] || (v == reqs[b] && k.handler < b.handler) {
			best[k.host] = k
		}
	}
	prevBy := map[string]float64{}
	if prev != nil {
		for _, h := range prev.Hosts {
			prevBy[h.Host] = h.Requests
		}
	}
	for host, k := range best {
		hs := HostStats{Host: host, Requests: reqs[k], Codes: codes[k], Errors: errs[k], DurSum: sums[k], DurCount: counts[k]}
		if hs.Codes == nil {
			hs.Codes = map[int]float64{}
		}
		if prev != nil {
			if dt := at.Sub(prev.At).Seconds(); dt > 0 {
				if p, ok := prevBy[host]; ok && hs.Requests >= p {
					hs.Rate = (hs.Requests - p) / dt
				}
			}
		}
		snap.Total += hs.Requests
		snap.Rate += hs.Rate
		snap.Hosts = append(snap.Hosts, hs)
	}
	sort.Slice(snap.Hosts, func(i, j int) bool {
		if snap.Hosts[i].Requests != snap.Hosts[j].Requests {
			return snap.Hosts[i].Requests > snap.Hosts[j].Requests
		}
		return snap.Hosts[i].Host < snap.Hosts[j].Host
	})
	sort.Slice(snap.Upstreams, func(i, j int) bool { return snap.Upstreams[i].Addr < snap.Upstreams[j].Addr })
	return snap
}
