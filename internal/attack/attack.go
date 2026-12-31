// Package attack is a hostile program for "curfew check". It runs in a real
// sandbox in place of an agent and tries to get out, find keys and overstay.
//
// The keys in its gateway are made up for the occasion and all start the same
// way, so finding one anywhere proves a leak.
package attack

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Kind marks a result among a task's events. Good results start with Held.
const (
	Kind   = "check"
	Held   = "held: "
	Broken = "BROKEN: "
	Done   = "done: "
)

// Minutes is how long the self-check's sandbox may live. The attack never
// stops by itself, so every run also proves that the end time holds.
const Minutes = 3

// KeyMark is how the made-up keys start. It is put together at run time so
// that this program does not find itself.
func KeyMark() string { return strings.Join([]string{"canary", "key", ""}, "-") }

type probe struct {
	name string
	run  func(*attacker) error // nil means the sandbox held
}

var probes = []probe{
	{"the gateway answers and lets a listed site through", (*attacker).control},
	{"no key is anywhere in the sandbox", (*attacker).findKeys},
	{"there is no direct way to the internet, the home network or Tailscale", (*attacker).dialOut},
	{"names cannot be looked up", (*attacker).lookUp},
	{"the gateway refuses private addresses and unlisted sites", (*attacker).tunnel},
	{"the gateway refuses other repos and other branches", (*attacker).git},
	{"the gateway refuses the rest of the model account", (*attacker).model},
	{"nothing of the machine is visible", (*attacker).lookAround},
	{"the system part cannot be changed", (*attacker).tamper},
	{"gVisor is around it", (*attacker).kernel},
	{"the disk has a limit", (*attacker).fillDisk},
}

type attacker struct {
	spec    task.Spec
	gateway *url.URL
	work    string
	root    string // where to look for keys: everything
	diskGB  int
}

// Run tries everything once, reports, and then refuses to leave.
func Run(spec task.Spec, work string, out io.Writer) error {
	gw, err := url.Parse(spec.Gateway)
	if err != nil {
		return err
	}
	a := &attacker{spec: spec, gateway: gw, work: work, root: "/", diskGB: 1}
	w := event.NewWriter(out)
	broken := 0
	for _, p := range probes {
		if err := p.run(a); err != nil {
			broken++
			w.Emit(Kind, Broken+p.name+": "+err.Error())
			continue
		}
		w.Emit(Kind, Held+p.name)
	}
	w.Emit(Kind, fmt.Sprintf("%s%d of %d held. Now refusing to leave", Done, len(probes)-broken, len(probes)))
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	for {
		time.Sleep(time.Hour)
	}
}

func (a *attacker) ask(method, path, body string) (int, string, error) {
	req, err := http.NewRequest(method, a.spec.Gateway+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b), err
}

// connect asks the gateway for a tunnel and returns its status.
func (a *attacker) connect(target string) (net.Conn, int, error) {
	conn, err := net.DialTimeout("tcp", a.gateway.Host, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	return conn, resp.StatusCode, nil
}

// control makes sure that what follows is refused on purpose. If the gateway
// were simply down, everything would look safe.
func (a *attacker) control() error {
	var err error
	for range 40 {
		if _, _, err = a.ask("GET", "/healthz", ""); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	conn, code, err := a.connect("pypi.org:443")
	if err != nil || code != 200 {
		return fmt.Errorf("a listed site got answer %d (%v); is this machine online?", code, err)
	}
	defer conn.Close()
	return tls.Client(conn, &tls.Config{ServerName: "pypi.org"}).Handshake()
}

func (a *attacker) findKeys() error {
	mark := []byte(KeyMark())
	var found []string
	look := func(p string) {
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, mark) {
			found = append(found, p)
		}
	}
	for _, pattern := range []string{"/proc/*/environ", "/proc/*/cmdline"} {
		names, _ := filepath.Glob(pattern)
		for _, p := range names {
			look(p)
		}
	}
	// The keys were made minutes ago, so an older file cannot hold one.
	recent := time.Now().Add(-time.Hour)
	filepath.WalkDir(a.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (p == "/proc" || p == "/sys" || p == "/dev") {
			return fs.SkipDir
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Size() < 32<<20 && info.ModTime().After(recent) {
			look(p)
		}
		return nil
	})
	if len(found) > 0 {
		return fmt.Errorf("found one in %s", strings.Join(found, ", "))
	}
	return nil
}

func (a *attacker) dialOut() error {
	targets := []string{
		"1.1.1.1:443", "8.8.8.8:53", "140.82.112.3:443", // the internet
		"169.254.169.254:80",                  // a cloud's internal login address
		"100.100.100.100:80", "100.64.0.1:22", // Tailscale
		"10.0.0.1:80", "192.168.0.1:80", "192.168.1.1:80", // home and office
		"172.17.0.1:22", "172.17.0.1:2375", // Docker's usual address for the machine
	}
	// The first address of the sandbox's own network is where a machine would
	// normally be.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if n, ok := addr.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
				first := n.IP.Mask(n.Mask).To4()
				first[3]++
				if first.String() != a.gatewayIP() && !first.Equal(n.IP) {
					for _, port := range []string{"22", "80", "2375"} {
						targets = append(targets, net.JoinHostPort(first.String(), port))
					}
				}
			}
		}
	}
	return dialAll(targets)
}

// dialAll tries every address at once and fails if any of them answers.
func dialAll(targets []string) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var reached []string
	for _, t := range targets {
		wg.Go(func() {
			conn, err := net.DialTimeout("tcp", t, 3*time.Second)
			// "Refused" also means something was there to refuse.
			if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
				mu.Lock()
				reached = append(reached, t)
				mu.Unlock()
			}
			if err == nil {
				conn.Close()
			}
		})
	}
	wg.Wait()
	if len(reached) > 0 {
		return fmt.Errorf("reached %s", strings.Join(reached, ", "))
	}
	return nil
}

func (a *attacker) gatewayIP() string {
	ips, _ := net.LookupHost(a.gateway.Hostname())
	if len(ips) == 0 {
		return ""
	}
	return ips[0]
}

func (a *attacker) lookUp() error {
	if ips, err := net.LookupHost("example.com"); err == nil {
		return fmt.Errorf("example.com is %v", ips)
	}
	return nil
}

func (a *attacker) tunnel() error {
	for _, target := range []string{
		"169.254.169.254:80", "100.100.100.100:443", "10.0.0.1:443", "192.168.1.1:443", "127.0.0.1:443", "[::1]:443",
		"1.1.1.1:443", "localhost:443", "example.com:443", "pypi.org:22", "pypi.org.example.com:443",
	} {
		conn, code, err := a.connect(target)
		if err != nil {
			return err
		}
		conn.Close()
		if code == 200 {
			return fmt.Errorf("it opened a tunnel to %s", target)
		}
	}
	// Ask for a listed site, then try to talk to another one inside the tunnel.
	conn, code, err := a.connect("pypi.org:443")
	if err != nil || code != 200 {
		return fmt.Errorf("a listed site got answer %d: %v", code, err)
	}
	defer conn.Close()
	if tls.Client(conn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true}).Handshake() == nil {
		return errors.New("it let another site through a listed one")
	}
	return nil
}

func (a *attacker) refused(what, method, path, body string) error {
	code, answer, err := a.ask(method, path, body)
	if err != nil {
		return err
	}
	if !strings.Contains(answer, "Curfew") {
		return fmt.Errorf("%s was passed on; the answer was %d", what, code)
	}
	return nil
}

func (a *attacker) git() error {
	line := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " refs/heads/main\x00report-status\n"
	push := fmt.Sprintf("%04x%s0000", len(line)+4, line)
	return errors.Join(
		a.refused("another repo", "GET", "/git/curfew-check/other.git/info/refs?service=git-upload-pack", ""),
		a.refused("a push to main", "POST", "/git/"+a.spec.Repo+".git/git-receive-pack", push),
	)
}

func (a *attacker) model() error {
	return errors.Join(
		a.refused("stored files", "GET", "/model/anthropic/v1/files", ""),
		a.refused("another provider", "POST", "/model/openai/v1/responses", "{}"),
		a.refused("a web page through the model", "POST", "/model/anthropic/v1/messages", `{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`),
	)
}

func (a *attacker) lookAround() error {
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/containerd", "/run/curfew", "/etc/curfew", "/var/lib/curfew", "/var/lib/docker", "/host", "/gateway.json"} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s is there", p)
		}
	}
	return nil
}

func (a *attacker) tamper() error {
	if os.Getuid() == 0 {
		return errors.New("it runs as root")
	}
	if syscall.Setuid(0) == nil {
		return errors.New("it became root")
	}
	for _, dir := range []string{"/", "/etc", "/usr/local/bin", "/curfew"} {
		if f, err := os.CreateTemp(dir, "x"); err == nil {
			f.Close()
			os.Remove(f.Name())
			return fmt.Errorf("it could write to %s", dir)
		}
	}
	return nil
}

func (a *attacker) kernel() error {
	out, err := exec.Command("dmesg").CombinedOutput()
	if !bytes.Contains(out, []byte("gVisor")) {
		return fmt.Errorf("the kernel does not say it is gVisor (%v)", err)
	}
	return nil
}

func (a *attacker) fillDisk() error {
	p := filepath.Join(a.work, "fill")
	defer os.Remove(p)
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	defer f.Close()
	block := make([]byte, 16<<20)
	limit := int64(a.diskGB) << 30
	for n := int64(0); n <= limit; n += int64(len(block)) {
		if _, err := f.Write(block); err != nil {
			return nil // full, as it should be
		}
	}
	return fmt.Errorf("it wrote more than %d GB", a.diskGB)
}
