// Package gateway is the sandbox's only way out.
//
// It does three jobs on one port: it passes git traffic for one repo, passes
// model requests to one provider, and tunnels to a short list of sites. It adds
// the real keys on the way out, so the sandbox never holds them, and refuses
// everything else.
//
// One gateway serves one task and stops at that task's end time by itself.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Port is where the gateway listens on the task's own network.
const Port = "8080"

// Config is everything one gateway needs. It holds keys, so it is only ever
// written to a file that the gateway's own user can read.
type Config struct {
	Task     string    `json:"task"`
	Person   string    `json:"person"`
	Subnet   string    `json:"subnet"` // the task's own network; the gateway listens nowhere else
	Deadline time.Time `json:"deadline"`

	Repo      string   `json:"repo"`
	Branch    string   `json:"branch"`
	ReadRepos []string `json:"read_repos,omitempty"`
	GitHubKey string   `json:"github_key"`

	Provider string `json:"provider"`
	ModelKey string `json:"model_key"`
	// HostedWeb lets the model provider's own servers open web pages for the
	// agent. That gets around the site list, so it is off unless asked for.
	HostedWeb bool `json:"hosted_web,omitempty"`

	Sites []string `json:"sites"`
}

// Fingerprint identifies a key in logs without giving any of it away.
func Fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:12]
}

type Gateway struct {
	cfg      Config
	provider provider
	out      *event.Writer
	client   *http.Transport
	dialer   *dialer
	slots    chan struct{}
	gitBase  string // https://github.com, except in tests

	mu   sync.Mutex
	seen map[string]bool
}

// New checks the config and builds a gateway that has not started listening.
func New(cfg Config, out *event.Writer) (*Gateway, error) {
	if err := task.CheckRepo(cfg.Repo); err != nil {
		return nil, err
	}
	if err := task.CheckBranch(cfg.Branch); err != nil {
		return nil, err
	}
	p, ok := providers[cfg.Provider]
	if !ok {
		return nil, fmt.Errorf("no model provider called %q", cfg.Provider)
	}
	if cfg.Deadline.IsZero() {
		return nil, errors.New("the gateway needs an end time")
	}
	for i, s := range cfg.Sites {
		site, err := CleanSite(s)
		if err != nil {
			return nil, err
		}
		cfg.Sites[i] = site
	}
	g := &Gateway{
		cfg: cfg, provider: p, out: out, dialer: newDialer(),
		slots: make(chan struct{}, 256), gitBase: "https://github.com", seen: map[string]bool{},
	}
	g.client = &http.Transport{
		// No Proxy: the gateway must never be steered by its environment.
		DialContext:           func(ctx context.Context, n, a string) (net.Conn, error) { return g.dialer.DialContext(ctx, n, a) },
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute, // a model can think for a long time before its first word
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // pass bytes through as they are
	}
	return g, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		g.serveTunnel(w, r)
	case r.URL.IsAbs():
		g.refuse(w, "site:http:"+r.URL.Hostname(), "%s without encryption; only https works", r.URL.Hostname())
	case r.URL.Path == "/healthz":
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/git/"):
		g.serveGit(w, r)
	case strings.HasPrefix(r.URL.Path, "/model/"):
		g.serveModel(w, r)
	default:
		http.Error(w, "Curfew's gateway has nothing at this address.", http.StatusNotFound)
	}
}

// refuse answers no and records it once, so the person can decide to allow it.
func (g *Gateway) refuse(w http.ResponseWriter, key, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	g.once(key, event.Refused, text)
	http.Error(w, "Curfew refused this: "+text, http.StatusForbidden)
}

// once records something the first time it happens. A busy agent repeats itself
// thousands of times, and a hostile one would use that to bury what matters.
func (g *Gateway) once(key, kind, text string) {
	g.mu.Lock()
	first := !g.seen[key] && len(g.seen) < 1000
	if first {
		g.seen[key] = true
	}
	g.mu.Unlock()
	if first {
		g.out.Emit(kind, event.Clean(text))
	}
}

// Run serves until the deadline or until ctx ends, whichever is first.
func (g *Gateway) Run(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, g.cfg.Deadline)
	defer cancel()
	// The timer above stands still while a machine sleeps, so look at the clock
	// as well.
	go func() {
		for time.Now().Round(0).Before(g.cfg.Deadline) && ctx.Err() == nil {
			time.Sleep(5 * time.Second)
		}
		cancel()
	}()

	addr, err := listenAddr(g.cfg.Subnet)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, Port))
	if err != nil {
		return err
	}
	return g.serve(ctx, ln)
}

func (g *Gateway) serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 15 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	g.out.Emit(event.Status, "The gateway is open until "+g.cfg.Deadline.UTC().Format(time.RFC3339))
	err := srv.Serve(ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// listenAddr finds the gateway's address on the task's own network. Its other
// address faces the internet side, and nothing should be served there.
func listenAddr(subnet string) (string, error) {
	want, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("the task's network: %w", err)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && want.Contains(p.Addr().Unmap()) {
			return p.Addr().Unmap().String(), nil
		}
	}
	return "", fmt.Errorf("the gateway is not on the task's network %s", subnet)
}

// LoadConfig reads a gateway's config file.
func LoadConfig(path string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	// The error is not passed on: it can quote part of the file, which holds keys.
	if json.Unmarshal(b, &cfg) != nil {
		return cfg, errors.New("the gateway's config file is damaged")
	}
	return cfg, nil
}
