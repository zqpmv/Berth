package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Docker reads containers through the Docker Engine API, normally via
// docker-socket-proxy (read-only: CONTAINERS, NETWORKS, EVENTS, INFO).
type Docker struct {
	base     string
	hc       *http.Client
	stream   *http.Client
	writable bool
}

// NewDocker accepts "tcp://host:port", "http://host:port" or
// "unix:///var/run/docker.sock". writable enables network connect and exec.
func NewDocker(host string, writable bool) (*Docker, error) {
	d := &Docker{writable: writable}
	var tr *http.Transport
	switch {
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		tr = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
		d.base = "http://docker"
	case strings.HasPrefix(host, "tcp://"):
		tr = &http.Transport{}
		d.base = "http://" + strings.TrimPrefix(host, "tcp://")
	case strings.HasPrefix(host, "http://"):
		tr = &http.Transport{}
		d.base = strings.TrimRight(host, "/")
	default:
		return nil, fmt.Errorf("unsupported DOCKER_HOST %q", host)
	}
	d.hc = &http.Client{Transport: tr, Timeout: 20 * time.Second}
	d.stream = &http.Client{Transport: tr} // no timeout for the events stream
	return d, nil
}

func (d *Docker) Name() string   { return "docker" }
func (d *Docker) CanWrite() bool { return d.writable }

func (d *Docker) get(ctx context.Context, path string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, d.base+path, nil)
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker %s: %s: %s", path, resp.Status, bytes.TrimSpace(b))
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

type dockerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
	Created int64             `json:"Created"`
}

type dockerInspect struct {
	Config struct {
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"Config"`
	HostConfig struct {
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	State struct {
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// List returns all containers (running and stopped) with candidate ports
// from labels, EXPOSE/ExposedPorts and published bindings. Probing is done
// separately by the Prober.
func (d *Docker) List(ctx context.Context) ([]Container, error) {
	var sums []dockerSummary
	if err := d.get(ctx, "/containers/json?all=1", &sums); err != nil {
		return nil, err
	}
	out := make([]Container, 0, len(sums))
	for _, s := range sums {
		var in dockerInspect
		if err := d.get(ctx, "/containers/"+url.PathEscape(s.ID)+"/json", &in); err != nil {
			continue // container vanished between list and inspect
		}
		c := Container{
			ID: s.ID, Image: s.Image, State: s.State, Status: s.Status, Labels: s.Labels,
			Project: s.Labels[LabelComposeProject], Service: s.Labels[LabelComposeService],
			Networks: map[string]string{}, Created: time.Unix(s.Created, 0),
		}
		if len(s.Names) > 0 {
			c.Name = strings.TrimPrefix(s.Names[0], "/")
		}
		if in.State.Health != nil {
			c.Health = in.State.Health.Status
		}
		for n, ep := range in.NetworkSettings.Networks {
			c.Networks[n] = ep.IPAddress
		}
		if lp, _, _ := LabelHints(s.Labels); lp > 0 {
			c.Ports = mergePort(c.Ports, lp, SrcLabel, "")
		}
		for k := range in.Config.ExposedPorts {
			if p, proto := splitPort(k); proto == "tcp" {
				c.Ports = mergePort(c.Ports, p, SrcExpose, "")
			}
		}
		for k, binds := range in.HostConfig.PortBindings {
			if p, proto := splitPort(k); proto == "tcp" {
				hp := ""
				if len(binds) > 0 {
					hp = binds[0].HostPort
				}
				c.Ports = mergePort(c.Ports, p, SrcPublished, hp)
			}
		}
		sortPorts(c.Ports)
		out = append(out, c)
	}
	return out, nil
}

func splitPort(k string) (int, string) {
	p, proto, _ := strings.Cut(k, "/")
	if proto == "" {
		proto = "tcp"
	}
	n, _ := strconv.Atoi(p)
	return n, proto
}

func sortPorts(ps []Port) {
	for i := 1; i < len(ps); i++ {
		for j := i; j > 0 && ps[j].Port < ps[j-1].Port; j-- {
			ps[j], ps[j-1] = ps[j-1], ps[j]
		}
	}
}

// Events streams container/network events, reconnecting with backoff.
func (d *Docker) Events(ctx context.Context) <-chan Event {
	ch := make(chan Event, 64)
	go func() {
		defer close(ch)
		backoff := time.Second
		for ctx.Err() == nil {
			err := d.streamEvents(ctx, ch)
			if ctx.Err() != nil {
				return
			}
			_ = err
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			// Tell listeners to resync after a reconnect.
			select {
			case ch <- Event{Action: "resync"}:
			default:
			}
		}
	}()
	return ch
}

func (d *Docker) streamEvents(ctx context.Context, ch chan<- Event) error {
	f := url.QueryEscape(`{"type":["container","network"]}`)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, d.base+"/events?filters="+f, nil)
	resp, err := d.stream.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("events: %s", resp.Status)
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Type   string `json:"Type"`
			Action string `json:"Action"`
			Actor  struct {
				ID         string            `json:"ID"`
				Attributes map[string]string `json:"Attributes"`
			} `json:"Actor"`
		}
		if err := dec.Decode(&m); err != nil {
			return err
		}
		ev := Event{Action: m.Action, ContainerID: m.Actor.ID}
		if m.Type == "network" {
			ev.ContainerID = m.Actor.Attributes["container"]
		}
		if strings.HasPrefix(ev.Action, "health_status") {
			ev.Action = "health_status"
		}
		switch ev.Action {
		case "start", "stop", "die", "destroy", "create", "connect", "disconnect", "health_status", "rename", "pause", "unpause":
			select {
			case ch <- ev:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

// Connect attaches a container to a network. Requires write access.
func (d *Docker) Connect(ctx context.Context, containerID, network string) error {
	if !d.writable {
		return fmt.Errorf("docker write access is disabled")
	}
	body, _ := json.Marshal(map[string]string{"Container": containerID})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.base+"/networks/"+url.PathEscape(network)+"/connect", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("network connect: %s: %s", resp.Status, bytes.TrimSpace(b))
	}
	return nil
}

// ListeningPorts reads /proc/net/tcp{,6} inside the container via docker
// exec. Only used when write access is enabled; images without `cat`
// (distroless, scratch) simply return an error.
func (d *Docker) ListeningPorts(ctx context.Context, containerID string) ([]int, error) {
	if !d.writable {
		return nil, fmt.Errorf("docker write access is disabled")
	}
	create, _ := json.Marshal(map[string]any{
		"AttachStdout": true, "AttachStderr": false,
		"Cmd": []string{"cat", "/proc/net/tcp", "/proc/net/tcp6"},
	})
	var created struct {
		ID string `json:"Id"`
	}
	if err := d.post(ctx, "/containers/"+url.PathEscape(containerID)+"/exec", create, &created); err != nil {
		return nil, err
	}
	start, _ := json.Marshal(map[string]bool{"Detach": false, "Tty": false})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.base+"/exec/"+created.ID+"/start", bytes.NewReader(start))
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exec start: %s", resp.Status)
	}
	raw, err := demux(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return ParseProcNetTCP(raw), nil
}

func (d *Docker) post(ctx context.Context, path string, body []byte, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker %s: %s: %s", path, resp.Status, bytes.TrimSpace(b))
	}
	if v != nil {
		return json.NewDecoder(resp.Body).Decode(v)
	}
	return nil
}

// demux strips Docker's 8-byte stream headers (non-TTY exec output).
func demux(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return out.Bytes(), nil
			}
			return nil, err
		}
		n := binary.BigEndian.Uint32(hdr[4:])
		if hdr[0] == 1 {
			if _, err := io.CopyN(&out, r, int64(n)); err != nil {
				return nil, err
			}
		} else if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return nil, err
		}
	}
}

// ParseProcNetTCP returns ports in LISTEN state (st=0A) that are not bound
// to loopback only (loopback ports are unreachable from Caddy).
func ParseProcNetTCP(raw []byte) []int {
	seen := map[int]bool{}
	var out []int
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		if addr == "0100007F" || addr == "00000000000000000000000001000000" {
			continue
		}
		p, err := strconv.ParseInt(portHex, 16, 32)
		if err != nil || seen[int(p)] {
			continue
		}
		seen[int(p)] = true
		out = append(out, int(p))
	}
	return out
}
