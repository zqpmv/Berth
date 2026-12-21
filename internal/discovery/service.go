package discovery

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Prober detects whether a port is open and which protocol it speaks.
type Prober struct {
	Timeout time.Duration
	mu      sync.Mutex
	cache   map[string]probeResult
	ttl     time.Duration
}

type probeResult struct {
	proto string
	at    time.Time
}

// NewProber creates a prober with a small result cache.
func NewProber() *Prober {
	return &Prober{Timeout: 1500 * time.Millisecond, cache: map[string]probeResult{}, ttl: 2 * time.Minute}
}

// Probe returns ProtoHTTPS, ProtoHTTP, ProtoTCP or ProtoClosed for addr.
// TLS is tried first: many HTTPS servers answer a plain HTTP request with an
// "HTTP/1.x 400" text, which would otherwise be misread as plain HTTP.
func (p *Prober) Probe(ctx context.Context, addr string) string {
	p.mu.Lock()
	if r, ok := p.cache[addr]; ok && time.Since(r.at) < p.ttl {
		p.mu.Unlock()
		return r.proto
	}
	p.mu.Unlock()
	proto := p.probe(ctx, addr)
	p.mu.Lock()
	p.cache[addr] = probeResult{proto, time.Now()}
	p.mu.Unlock()
	return proto
}

// Forget drops cached results for a host (after container restart).
func (p *Prober) Forget(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k := range p.cache {
		if strings.HasPrefix(k, host+":") {
			delete(p.cache, k)
		}
	}
}

func (p *Prober) probe(ctx context.Context, addr string) string {
	d := net.Dialer{Timeout: p.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ProtoClosed
	}
	conn.Close()

	// 1) TLS ClientHello.
	if c, err := d.DialContext(ctx, "tcp", addr); err == nil {
		_ = c.SetDeadline(time.Now().Add(p.Timeout))                                         // a TCP conn always takes a deadline
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: hostOf(addr)}) //nolint:gosec // probing only, nothing is sent after the handshake
		herr := tc.HandshakeContext(ctx)
		tc.Close()
		if herr == nil {
			return ProtoHTTPS
		}
	}
	// 2) Plain HTTP request.
	if c, err := d.DialContext(ctx, "tcp", addr); err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(p.Timeout)) // a TCP conn always takes a deadline
		fmt.Fprintf(c, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: caddy-panel-probe\r\n\r\n", hostOf(addr))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err == nil && string(buf) == "HTTP/" {
			return ProtoHTTP
		}
	}
	return ProtoTCP
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// Options configure the discovery service.
type Options struct {
	Network     string      // the network shared with Caddy, e.g. "caddy"
	ActiveProbe func() bool // read from settings on each refresh
	Logger      *slog.Logger
}

// Service keeps an up-to-date container list and notifies subscribers.
type Service struct {
	p      Provider
	prober *Prober
	opt    Options

	mu         sync.RWMutex
	containers []Container
	updated    time.Time
	lastErr    error
	subs       map[chan struct{}]struct{}
	refreshReq chan struct{}
}

// NewService creates the service; call Run in a goroutine.
func NewService(p Provider, opt Options) *Service {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.ActiveProbe == nil {
		opt.ActiveProbe = func() bool { return true }
	}
	return &Service{p: p, prober: NewProber(), opt: opt, subs: map[chan struct{}]struct{}{}, refreshReq: make(chan struct{}, 1)}
}

// Network is the shared network name.
func (s *Service) Network() string { return s.opt.Network }

// Provider exposes the underlying provider.
func (s *Service) Provider() Provider { return s.p }

// Run refreshes on start, on events (debounced) and every minute.
func (s *Service) Run(ctx context.Context) {
	s.refresh(ctx)
	events := s.p.Events(ctx)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if ev.ContainerID != "" {
				if c, ok := s.Get(ev.ContainerID); ok {
					s.prober.Forget(c.Name)
					for _, ip := range c.Networks {
						s.prober.Forget(ip)
					}
				}
			}
			if debounce == nil {
				debounce = time.After(500 * time.Millisecond)
			}
		case <-debounce:
			debounce = nil
			s.refresh(ctx)
		case <-s.refreshReq:
			s.refresh(ctx)
		case <-tick.C:
			s.refresh(ctx)
		}
	}
}

// Refresh asks Run to reload soon.
func (s *Service) Refresh() {
	select {
	case s.refreshReq <- struct{}{}:
	default:
	}
}

func (s *Service) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	list, err := s.p.List(ctx)
	if err != nil {
		s.opt.Logger.Warn("container discovery failed", "err", err)
		s.mu.Lock()
		s.lastErr = err
		s.mu.Unlock()
		s.notify()
		return
	}
	for i := range list {
		if list[i].Labels != nil {
			l := make(map[string]string, len(list[i].Labels))
			for k, v := range list[i].Labels {
				l[k] = v
			}
			NormalizeLabels(l)
			list[i].Labels = l
		}
	}
	if s.opt.ActiveProbe() {
		s.probeAll(ctx, list)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Project != list[j].Project {
			return list[i].Project < list[j].Project
		}
		return list[i].Name < list[j].Name
	})
	s.mu.Lock()
	s.containers, s.updated, s.lastErr = list, time.Now(), nil
	s.mu.Unlock()
	s.notify()
}

// probeAll fills Port.Protocol for running containers on the shared network.
func (s *Service) probeAll(ctx context.Context, list []Container) {
	type job struct {
		ci, pi int
		addr   string
	}
	var jobs []job
	for ci := range list {
		c := &list[ci]
		if !c.Running() {
			continue
		}
		// Extra ports from /proc/net/tcp when write access allows exec.
		if d, ok := s.p.(*Docker); ok && d.CanWrite() {
			if ports, err := d.ListeningPorts(ctx, c.ID); err == nil {
				for _, p := range ports {
					c.Ports = mergePort(c.Ports, p, SrcProbe, "")
				}
				sortPorts(c.Ports)
			}
		}
		ip := c.Networks[s.opt.Network]
		if ip == "" {
			continue // unreachable from the panel: leave protocol unknown
		}
		for pi := range c.Ports {
			jobs = append(jobs, job{ci, pi, net.JoinHostPort(ip, fmt.Sprint(c.Ports[pi].Port))})
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	var mu sync.Mutex
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			proto := s.prober.Probe(ctx, j.addr)
			mu.Lock()
			p := &list[j.ci].Ports[j.pi]
			p.Protocol = proto
			if proto != ProtoClosed && !p.HasSource(SrcProbe) {
				p.Sources = append(p.Sources, SrcProbe)
			}
			mu.Unlock()
		}(j)
	}
	wg.Wait()
}

// Snapshot returns the current list, when it was taken and the last error.
func (s *Service) Snapshot() ([]Container, time.Time, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Container(nil), s.containers...), s.updated, s.lastErr
}

// Get finds a container by ID (or ID prefix) or name.
func (s *Service) Get(idOrName string) (Container, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.containers {
		if c.ID == idOrName || c.Name == idOrName || (len(idOrName) >= 12 && strings.HasPrefix(c.ID, idOrName)) {
			return c, true
		}
	}
	return Container{}, false
}

// Subscribe returns a channel that receives a tick on every change.
func (s *Service) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

func (s *Service) notify() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
