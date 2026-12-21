// Package discovery finds containers and the ports they listen on.
// Sources are hidden behind Provider so remote Docker hosts, Podman or static
// backends can be added later.
package discovery

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

// Port sources, in priority order.
const (
	SrcLabel     = "label"
	SrcExpose    = "expose"
	SrcPublished = "published"
	SrcProbe     = "probe"
)

// Detected protocols.
const (
	ProtoUnknown = ""
	ProtoHTTP    = "http"
	ProtoHTTPS   = "https"
	ProtoTCP     = "tcp" // open, but not HTTP: never offered as a web route
	ProtoClosed  = "closed"
)

// Port is one candidate port of a container.
type Port struct {
	Port     int      `json:"port"`
	Sources  []string `json:"sources"`
	Protocol string   `json:"protocol"`
	// Host port when published (HostConfig.PortBindings).
	HostPort string `json:"host_port,omitempty"`
}

// HasSource reports whether src found this port.
func (p Port) HasSource(src string) bool {
	for _, s := range p.Sources {
		if s == src {
			return true
		}
	}
	return false
}

// Container is a discovered backend.
type Container struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Image    string            `json:"image"`
	State    string            `json:"state"`  // running, exited, ...
	Status   string            `json:"status"` // human text from Docker
	Health   string            `json:"health"` // healthy, unhealthy, starting, ""
	Project  string            `json:"project"`
	Service  string            `json:"service"`
	Networks map[string]string `json:"networks"` // network name → IP
	Labels   map[string]string `json:"labels"`
	Ports    []Port            `json:"ports"`
	Created  time.Time         `json:"created"`
}

// Running reports whether the container is up.
func (c Container) Running() bool { return c.State == "running" }

// InNetwork reports whether the container is attached to network.
func (c Container) InNetwork(n string) bool { _, ok := c.Networks[n]; return ok }

// Event is a change notification from a provider.
type Event struct {
	Action      string // start, stop, die, destroy, connect, disconnect, health_status
	ContainerID string
}

// Provider is a source of containers.
type Provider interface {
	Name() string
	List(ctx context.Context) ([]Container, error)
	// Events streams changes until ctx is done. Implementations reconnect
	// themselves; the channel is closed when ctx ends.
	Events(ctx context.Context) <-chan Event
	// Connect attaches a container to a network (needs write access).
	Connect(ctx context.Context, containerID, network string) error
	CanWrite() bool
}

// Label keys understood by the panel. The older caddy-panel.* prefix is
// still read (see NormalizeLabels); berth.* wins when both are set.
const (
	LabelPrefix       = "berth."
	LegacyLabelPrefix = "caddy-panel."
	LabelEnable       = "berth.enable"
	LabelPort         = "berth.port"
	LabelSubdomain    = "berth.subdomain"
	LabelScheme       = "berth.scheme"
	// Auto-publish only: full host name, TLS mode, LAN-only (default true).
	LabelHost    = "berth.host"
	LabelTLS     = "berth.tls"
	LabelLANOnly = "berth.lan_only"
	// caddy-docker-proxy compatibility (read as hints only).
	LabelCDP        = "caddy"
	LabelCDPReverse = "caddy.reverse_proxy"
	// Compose metadata.
	LabelComposeProject = "com.docker.compose.project"
	LabelComposeService = "com.docker.compose.service"
)

// NormalizeLabels copies legacy caddy-panel.* labels to berth.* unless the
// berth.* label is already set.
func NormalizeLabels(labels map[string]string) {
	for k, v := range labels {
		if rest, ok := strings.CutPrefix(k, LegacyLabelPrefix); ok {
			if _, set := labels[LabelPrefix+rest]; !set {
				labels[LabelPrefix+rest] = v
			}
		}
	}
}

// LabelHints extracts port/subdomain/scheme hints from labels.
func LabelHints(labels map[string]string) (port int, subdomain, scheme string) {
	if v := labels[LabelPort]; v != "" {
		port, _ = strconv.Atoi(v)
	}
	subdomain = labels[LabelSubdomain]
	scheme = labels[LabelScheme]
	// caddy-docker-proxy: caddy=grafana.example.com, caddy.reverse_proxy={{upstreams 3000}}
	if port == 0 {
		if rp := labels[LabelCDPReverse]; rp != "" {
			for _, f := range strings.FieldsFunc(rp, func(r rune) bool { return r == ' ' || r == '{' || r == '}' }) {
				f = strings.TrimPrefix(f, "http://")
				if strings.HasPrefix(f, "https://") {
					scheme = "https"
					f = strings.TrimPrefix(f, "https://")
				}
				if n, err := strconv.Atoi(strings.TrimPrefix(f, ":")); err == nil && n > 0 && n < 65536 {
					port = n
					break
				}
			}
		}
	}
	if subdomain == "" {
		if h := strings.Fields(labels[LabelCDP]); len(h) > 0 {
			first := strings.TrimPrefix(strings.TrimPrefix(h[0], "https://"), "http://")
			if i := strings.Index(first, "."); i > 0 {
				subdomain = first[:i]
			}
		}
	}
	if port < 0 || port > 65535 {
		port = 0
	}
	return
}

// DefaultSubdomain is the suggested subdomain: label → compose service → name.
func DefaultSubdomain(c Container) string {
	if _, sub, _ := LabelHints(c.Labels); sub != "" {
		return model.SanitizeLabel(sub)
	}
	if c.Service != "" {
		return model.SanitizeLabel(c.Service)
	}
	return model.SanitizeLabel(c.Name)
}

// BestPort picks the port to preselect: label first, then detected HTTP(S),
// then unknown; plain TCP and closed ports are never chosen.
func BestPort(c Container) (Port, bool) {
	if lp, _, _ := LabelHints(c.Labels); lp > 0 {
		for _, p := range c.Ports {
			if p.Port == lp {
				return p, true
			}
		}
		return Port{Port: lp, Sources: []string{SrcLabel}}, true
	}
	rank := func(p Port) int {
		switch p.Protocol {
		case ProtoHTTP:
			return 0
		case ProtoHTTPS:
			return 1
		case ProtoUnknown:
			return 2
		}
		return 9
	}
	cands := append([]Port(nil), c.Ports...)
	sort.SliceStable(cands, func(i, j int) bool {
		ri, rj := rank(cands[i]), rank(cands[j])
		if ri != rj {
			return ri < rj
		}
		return cands[i].Port < cands[j].Port
	})
	if len(cands) > 0 && rank(cands[0]) < 9 {
		return cands[0], true
	}
	return Port{}, false
}

// WebPorts returns ports that may be offered as web routes.
func WebPorts(c Container) []Port {
	var out []Port
	for _, p := range c.Ports {
		if p.Protocol != ProtoTCP && p.Protocol != ProtoClosed {
			out = append(out, p)
		}
	}
	return out
}

// mergePort adds a port/source pair keeping one entry per port.
func mergePort(ports []Port, port int, src, hostPort string) []Port {
	if port <= 0 || port > 65535 {
		return ports
	}
	for i := range ports {
		if ports[i].Port == port {
			if !ports[i].HasSource(src) {
				ports[i].Sources = append(ports[i].Sources, src)
			}
			if hostPort != "" {
				ports[i].HostPort = hostPort
			}
			return ports
		}
	}
	return append(ports, Port{Port: port, Sources: []string{src}, HostPort: hostPort})
}
