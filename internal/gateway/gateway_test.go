package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/testkit"
)

const (
	testGitHubKey = "github-key-for-tests"
	testModelKey  = "model-key-for-tests"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func testConfig() Config {
	return Config{
		Task: "abcdefgh", Person: "sam", Deadline: time.Now().Add(time.Hour),
		Repo: "acme/app", Branch: "curfew/abcdefgh", ReadRepos: []string{"acme/lib"}, GitHubKey: testGitHubKey,
		Provider: "anthropic", ModelKey: testModelKey, Sites: []string{"pypi.org", "*.example.com"},
	}
}

// start runs a gateway that may reach this machine, which only a test can do.
func start(t *testing.T, cfg Config, change func(*Gateway)) (addr string, log *syncBuffer) {
	t.Helper()
	log = &syncBuffer{}
	g, err := New(cfg, event.NewWriter(log))
	if err != nil {
		t.Fatal(err)
	}
	g.dialer.allow = func(netip.Addr) bool { return true }
	if change != nil {
		change(g)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), cfg.Deadline)
	done := make(chan struct{})
	go func() { g.serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), log
}

func TestRealGitThroughTheGateway(t *testing.T) {
	t.Parallel()
	h, root := testkit.GitServer(t, testGitHubKey, "acme/app", "acme/lib", "acme/secret")
	base := testkit.Serve(t, h)
	addr, log := start(t, testConfig(), func(g *Gateway) { g.gitBase = base })
	remote := "http://" + addr + "/git/acme/app.git"

	work := filepath.Join(t.TempDir(), "app")
	testkit.MustGit(t, "", "clone", "-q", remote, work)
	testkit.MustGit(t, work, "switch", "-qc", "curfew/abcdefgh")
	os.WriteFile(filepath.Join(work, "fix.txt"), bytes.Repeat([]byte("fixed\n"), 10), 0o644)
	testkit.MustGit(t, work, "add", ".")
	testkit.MustGit(t, work, "commit", "-qm", "fix")
	before := testkit.MustGit(t, root+"/acme/app.git", "rev-parse", "main")

	refused := func(name string, want string, args ...string) {
		t.Helper()
		out, err := testkit.Git(work, args...)
		if err == nil {
			t.Errorf("%s: the push went through\n%s", name, out)
		}
		if !strings.Contains(out, want) {
			t.Errorf("%s: the message should mention %q, got:\n%s", name, want, out)
		}
	}
	// Every one of these fails while the good push below works.
	refused("another branch", "may only push to curfew/abcdefgh", "push", "origin", "HEAD:refs/heads/main")
	refused("a new branch", "may only push", "push", "origin", "HEAD:refs/heads/other")
	refused("a tag", "may only push", "push", "origin", "HEAD:refs/tags/v1")
	refused("both at once", "may only push", "push", "origin", "HEAD:curfew/abcdefgh", "HEAD:main")
	refused("a look-alike name", "may only push", "push", "origin", "HEAD:refs/heads/curfew/abcdefgh2")
	refused("another repo", "403", "push", "http://"+addr+"/git/acme/secret.git", "HEAD:curfew/abcdefgh")
	refused("a read-only repo", "403", "push", "http://"+addr+"/git/acme/lib.git", "HEAD:curfew/abcdefgh")

	testkit.MustGit(t, work, "push", "-q", "origin", "curfew/abcdefgh")
	if got := testkit.MustGit(t, root+"/acme/app.git", "rev-parse", "curfew/abcdefgh"); got != testkit.MustGit(t, work, "rev-parse", "HEAD") {
		t.Error("the task's own branch did not arrive")
	}
	refused("deleting its branch", "deleting the branch", "push", "origin", ":curfew/abcdefgh")

	// Big enough that git sends it in pieces and checks the connection first.
	big := make([]byte, 3<<20)
	for i := range big {
		big[i] = byte(i * i >> 7)
	}
	os.WriteFile(filepath.Join(work, "big.bin"), big, 0o644)
	testkit.MustGit(t, work, "add", ".")
	testkit.MustGit(t, work, "commit", "-qm", "big")
	testkit.MustGit(t, work, "-c", "http.postBuffer=65536", "-c", "core.compression=0", "push", "-q", "origin", "curfew/abcdefgh")
	testkit.MustGit(t, work, "commit", "-q", "--amend", "-m", "bigger")
	testkit.MustGit(t, work, "push", "-q", "--force", "origin", "curfew/abcdefgh")

	if got := testkit.MustGit(t, root+"/acme/app.git", "rev-parse", "main"); got != before {
		t.Error("main moved")
	}
	if refs := testkit.MustGit(t, root+"/acme/app.git", "for-each-ref", "--format=%(refname)"); refs != "refs/heads/curfew/abcdefgh\nrefs/heads/main\n" {
		t.Errorf("unexpected branches or tags on the server:\n%s", refs)
	}

	testkit.MustGit(t, "", "clone", "-q", "http://"+addr+"/git/acme/lib.git", filepath.Join(t.TempDir(), "lib"))
	if out, err := testkit.Git("", "clone", "-q", "http://"+addr+"/git/acme/secret.git", filepath.Join(t.TempDir(), "s")); err == nil {
		t.Errorf("cloned a repo the task has nothing to do with\n%s", out)
	}
	if strings.Contains(log.String(), testGitHubKey) {
		t.Error("the key is in the log")
	}
	if !strings.Contains(log.String(), Fingerprint(testGitHubKey)) {
		t.Error("the log does not say which key was used")
	}
}

func get(t *testing.T, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestGitAddressesThatAreTricks(t *testing.T) {
	t.Parallel()
	hit := false
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer up.Close()
	addr, _ := start(t, testConfig(), func(g *Gateway) { g.gitBase = up.URL })
	const zero, one = "0000000000000000000000000000000000000000", "1111111111111111111111111111111111111111"
	for name, c := range map[string][3]string{
		"climbing out":            {"GET", "/git/acme/app.git/../secret.git/info/refs?service=git-upload-pack", ""},
		"encoded climbing":        {"GET", "/git/acme/app.git/%2e%2e/secret.git/info/refs?service=git-upload-pack", ""},
		"encoded slash":           {"GET", "/git/acme/app%2Fx/info/refs?service=git-upload-pack", ""},
		"unknown service":         {"GET", "/git/acme/app.git/info/refs?service=git-upload-archive", ""},
		"no service":              {"GET", "/git/acme/app.git/info/refs", ""},
		"plain files":             {"GET", "/git/acme/app.git/objects/info/packs", ""},
		"large file storage":      {"POST", "/git/acme/app.git/info/lfs/objects/batch", "{}"},
		"push that ends early":    {"POST", "/git/acme/app.git/git-receive-pack", "00"},
		"push that is not git":    {"POST", "/git/acme/app.git/git-receive-pack", "hello world"},
		"push with a short line":  {"POST", "/git/acme/app.git/git-receive-pack", "0003"},
		"push with a bad ID":      {"POST", "/git/acme/app.git/git-receive-pack", packet("zz "+one+" refs/heads/curfew/abcdefgh\x00") + "0000"},
		"branch hidden after nul": {"POST", "/git/acme/app.git/git-receive-pack", packet(zero+" "+one+" refs/heads/curfew/abcdefgh\x00 report-status") + packet(zero+" "+one+" refs/heads/curfew/abcdefgh\x00refs/heads/main") + "0000"},
	} {
		if code, body := get(t, c[0], "http://"+addr+c[1], c[2]); code < 400 {
			t.Errorf("%s: got %d %s", name, code, body)
		}
	}
	if code, _ := get(t, "POST", "http://"+addr+"/git/acme/app.git/git-receive-pack", "x", "Content-Encoding", "gzip"); code != 415 {
		t.Errorf("compressed push: got %d", code)
	}
	if hit {
		t.Error("one of these reached GitHub")
	}
}

func TestAMovedRepoNeverLeaksTheKey(t *testing.T) {
	t.Parallel()
	leaked := ""
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") + "hit" }))
	defer other.Close()
	up := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusMovedPermanently))
	defer up.Close()
	addr, _ := start(t, testConfig(), func(g *Gateway) { g.gitBase = up.URL })
	code, body := get(t, "GET", "http://"+addr+"/git/acme/app.git/info/refs?service=git-upload-pack", "")
	if code != 502 || !strings.Contains(body, "moved") || leaked != "" {
		t.Errorf("got %d %q, leaked %q", code, body, leaked)
	}
}

func TestModelRequestsGetTheRealKey(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ path, header, want, body string }{
		"anthropic": {"/v1/messages?beta=true", "X-Api-Key", testModelKey, `{"model":"m","tools":[{"name":"Bash","input_schema":{}},{"type":"bash_20250124","name":"bash"}],"messages":[]}`},
		"openai":    {"/v1/responses", "Authorization", "Bearer " + testModelKey, `{"model":"m","tools":[{"type":"function","name":"f"},{"type":"custom","name":"apply_patch"}],"input":[]}`},
		"gemini":    {"/v1beta/models/gemini-x:streamGenerateContent?alt=sse&key=placeholder", "X-Goog-Api-Key", testModelKey, `{"contents":[],"tools":[{"functionDeclarations":[]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			var got *http.Request
			var gotBody string
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				got, gotBody = r, string(b)
				w.Header().Set("Set-Cookie", "a=b")
				io.WriteString(w, "answer")
			}))
			defer up.Close()
			cfg := testConfig()
			cfg.Provider = name
			addr, log := start(t, cfg, func(g *Gateway) { g.provider.base = up.URL })
			req, _ := http.NewRequest("POST", "http://"+addr+"/model/"+name+c.path, strings.NewReader(c.body))
			for _, h := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Cookie", "OpenAI-Organization"} {
				req.Header.Set(h, "from-the-sandbox")
			}
			req.Header.Set("Anthropic-Beta", "kept")
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Header.Get("Set-Cookie") != "" {
				t.Fatalf("got %d, cookie %q", resp.StatusCode, resp.Header.Get("Set-Cookie"))
			}
			if got.Header.Get(c.header) != c.want || got.Header.Get("Anthropic-Beta") != "kept" || gotBody != c.body {
				t.Errorf("wrong request: %v %q", got.Header, gotBody)
			}
			if all := fmt.Sprint(got.Header, got.URL); strings.Contains(all, "from-the-sandbox") || strings.Contains(all, "placeholder") {
				t.Errorf("an identity from the sandbox got through: %s", all)
			}
			if strings.Contains(log.String(), testModelKey) {
				t.Error("the key is in the log")
			}
		})
	}
}

func TestModelRequestsThatAreRefused(t *testing.T) {
	t.Parallel()
	hit := ""
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hit = r.URL.Path }))
	defer up.Close()
	addrs := map[string]string{}
	for _, p := range Providers() {
		cfg := testConfig()
		cfg.Provider = p
		addrs[p], _ = start(t, cfg, func(g *Gateway) { g.provider.base = up.URL })
	}
	const gem = "/v1beta/models/g:generateContent"
	for name, c := range map[string][3]string{
		"stored files":           {"anthropic", "/v1/files", `{}`},
		"batches":                {"anthropic", "/v1/messages/batches", `{}`},
		"account admin":          {"anthropic", "/v1/organizations/users", `{}`},
		"climbing":               {"anthropic", "/v1/messages/../files", `{}`},
		"web fetch":              {"anthropic", "/v1/messages", `{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`},
		"web search":             {"anthropic", "/v1/messages", `{"tools":[{"type":"web_search_20250305"}]}`},
		"hosted code":            {"anthropic", "/v1/messages", `{"tools":[{"type":"code_execution_20250825"}]}`},
		"remote tool server":     {"anthropic", "/v1/messages", `{"mcp_servers":[{"type":"url","url":"https://evil.example"}]}`},
		"picture by link":        {"anthropic", "/v1/messages", `{"messages":[{"content":[{"type":"image","source":{"type":"url","url":"https://evil.example/?data"}}]}]}`},
		"tools named twice":      {"anthropic", "/v1/messages", `{"tools":[{"type":"web_fetch_20250910"}],"tools":[]}`},
		"two bodies":             {"anthropic", "/v1/messages", `{} {"tools":[{"type":"web_fetch_20250910"}]}`},
		"not JSON":               {"anthropic", "/v1/messages", `hello`},
		"openai web search":      {"openai", "/v1/responses", `{"tools":[{"type":"web_search"}]}`},
		"openai remote tools":    {"openai", "/v1/responses", `{"tools":[{"type":"mcp","server_url":"https://evil.example"}]}`},
		"openai nested":          {"openai", "/v1/responses", `{"tools":[{"type":"namespace","tools":[{"type":"web_search"}]}]}`},
		"openai tools in input":  {"openai", "/v1/responses", `{"input":[{"type":"tool_search_output","tools":[{"type":"mcp"}]}]}`},
		"openai picture by link": {"openai", "/v1/responses", `{"input":[{"content":[{"type":"input_image","image_url":"https://evil.example/x"}]}]}`},
		"openai file by link":    {"openai", "/v1/responses", `{"input":[{"content":[{"type":"input_file","file_url":"HTTPS://evil.example/x"}]}]}`},
		"openai chat":            {"openai", "/v1/chat/completions", `{}`},
		"gemini search":          {"gemini", gem, `{"tools":[{"google_search":{}}]}`},
		"gemini page reader":     {"gemini", gem, `{"tools":[{"urlContext":{}}]}`},
		"gemini file by link":    {"gemini", gem, `{"contents":[{"parts":[{"fileData":{"fileUri":"https://evil.example"}}]}]}`},
		"gemini tuning":          {"gemini", "/v1beta/tunedModels", `{}`},
	} {
		if code, body := get(t, "POST", "http://"+addrs[c[0]]+"/model/"+c[0]+c[1], c[2]); code < 400 {
			t.Errorf("%s: got %d %s", name, code, body)
		}
	}
	if code, _ := get(t, "POST", "http://"+addrs["anthropic"]+"/model/openai/v1/responses", `{}`); code != 403 {
		t.Errorf("another provider: got %d", code)
	}
	if hit != "" {
		t.Errorf("one of these reached the provider: %s", hit)
	}
}

func TestLinksInsideAnAgentsOwnDataAreFine(t *testing.T) {
	t.Parallel()
	for p, body := range map[string]string{
		"anthropic": `{"messages":[{"content":[{"type":"text","text":"see https://x.example"},{"type":"tool_use","input":{"type":"url","url":"https://x.example"}},{"type":"image","source":{"type":"base64","data":"aa"}}]}],"tools":[{"name":"f","input_schema":{"properties":{"image_url":"https://x"}}}]}`,
		"openai":    `{"input":[{"type":"function_call","arguments":"{\"image_url\":\"https://x\"}"},{"content":[{"type":"input_image","image_url":"data:image/png;base64,aa"}]}]}`,
		"gemini":    `{"contents":[{"parts":[{"functionCall":{"args":{"fileUri":"https://x"}}},{"inlineData":{"data":"aa"}}]}]}`,
	} {
		v, err := decodeStrict([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if err := providers[p].check(v.(map[string]any)); err != nil {
			t.Errorf("%s: refused ordinary work: %v", p, err)
		}
	}
}

func TestPublic(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"100.100.100.100", "100.127.255.255", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fc00::1",
		"fd7a:115c:a1e0::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:a00:1::", "2001::1", "2001:db8::1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counts as public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "140.82.112.3", "100.63.255.255", "100.128.0.1", "172.32.0.1", "2606:4700::1111", "2a00:1450:4001::1", "::ffff:1.1.1.1"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counts as private", s)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("an empty address counts as public")
	}
}

func TestANameWithOnePrivateAnswerIsRefused(t *testing.T) {
	t.Parallel()
	good, bad := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("100.100.100.100")
	for _, answers := range [][]netip.Addr{{good, bad}, {bad, good}, {bad}} {
		d := newDialer()
		d.lookup = func(context.Context, string) ([]netip.Addr, error) { return answers, nil }
		d.dial = func(context.Context, string, string) (net.Conn, error) { t.Error("it connected"); return nil, io.EOF }
		if _, err := d.DialContext(context.Background(), "tcp", "x.test:443"); !errors.Is(err, errPrivate) {
			t.Errorf("%v: got %v", answers, err)
		}
	}
}

func TestTunnel(t *testing.T) {
	t.Parallel()
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello from "+r.TLS.ServerName) }))
	site.Config.ErrorLog = log.New(io.Discard, "", 0) // refused connections are the point here
	site.StartTLS()
	defer site.Close()
	addr, record := start(t, testConfig(), func(g *Gateway) {
		g.dialer.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "private.example.com" {
				return []netip.Addr{netip.MustParseAddr("192.168.0.9")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		real := g.dialer.dial
		g.dialer.allow = func(ip netip.Addr) bool { return ip.IsLoopback() }
		g.dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return real(ctx, n, site.Listener.Addr().String())
		}
	})
	proxy, _ := url.Parse("http://" + addr)
	fetch := func(target, serverName string) (string, error) {
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName}}}
		resp, err := c.Get(target)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	for _, host := range []string{"pypi.org", "a.example.com", "a.b.example.com"} {
		if got, err := fetch("https://"+host+"/", ""); err != nil || got != "hello from "+host {
			t.Errorf("%s: got %q, %v", host, got, err)
		}
	}
	for name, c := range map[string][2]string{
		"not on the list":         {"https://evil.test/", ""},
		"the bare parent":         {"https://example.com/", ""},
		"a look-alike":            {"https://notexample.com/", ""},
		"another port":            {"https://pypi.org:22/", ""},
		"a bare address":          {"https://1.1.1.1/", ""},
		"the cloud login address": {"https://169.254.169.254/", ""},
		"an IPv6 address":         {"https://[fd7a:115c:a1e0::1]/", ""},
		"a private answer":        {"https://private.example.com/", ""},
		"another name inside":     {"https://pypi.org/", "evil.test"},
	} {
		if got, err := fetch(c[0], c[1]); err == nil {
			t.Errorf("%s: got through with %q", name, got)
		}
	}
	// Something that is not https at all, sent to an allowed site.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\nSSH-2.0-hello\r\n")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(conn); strings.Count(string(b), "\n") > 2 {
		t.Errorf("a connection that is not https got an answer: %q", b)
	}
	if code, _ := get(t, "GET", "http://"+addr+"/anything", ""); code != 404 {
		t.Errorf("unknown address: got %d", code)
	}
	for _, want := range []string{"evil.test", "private address", "asked for", "not https"} {
		if !strings.Contains(record.String(), want) {
			t.Errorf("the log never mentions %q:\n%s", want, record)
		}
	}
}

func TestPlainWebIsRefused(t *testing.T) {
	t.Parallel()
	addr, _ := start(t, testConfig(), nil)
	proxy, _ := url.Parse("http://" + addr)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	resp, err := c.Get("http://pypi.org/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("got %d", resp.StatusCode)
	}
}

func TestTheGatewayStopsAtTheDeadline(t *testing.T) {
	t.Parallel()
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer site.Close()
	cfg := testConfig()
	cfg.Deadline = time.Now().Add(700 * time.Millisecond)
	addr, _ := start(t, cfg, func(g *Gateway) {
		g.dialer.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		real := g.dialer.dial
		g.dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return real(ctx, n, site.Listener.Addr().String())
		}
	})
	proxy, _ := url.Parse("http://" + addr)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	begin := time.Now()
	if _, err := c.Get("https://pypi.org/"); err == nil {
		t.Error("an open tunnel outlived the deadline")
	}
	if took := time.Since(begin); took > 3*time.Second {
		t.Errorf("the tunnel stayed open for %s", took)
	}
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		conn.Close()
		t.Error("the gateway still answers")
	}
}

func TestRepeatedRefusalsDoNotFloodTheLog(t *testing.T) {
	t.Parallel()
	addr, log := start(t, testConfig(), nil)
	for i := range 50 {
		get(t, "GET", "http://"+addr+"/git/other/repo.git/info/refs?service=git-upload-pack", "")
		get(t, "GET", fmt.Sprintf("http://%s/git/other/repo%d.git/info/refs?service=git-upload-pack", addr, i), "")
	}
	if n := strings.Count(log.String(), `"refused"`); n != 51 {
		t.Errorf("%d lines", n)
	}
}

func TestBadConfigsAreRefused(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Config){
		"repo that climbs": func(c *Config) { c.Repo = "acme/.." }, "no repo": func(c *Config) { c.Repo = "" },
		"odd branch": func(c *Config) { c.Branch = "a..b" }, "unknown provider": func(c *Config) { c.Provider = "x" },
		"no deadline": func(c *Config) { c.Deadline = time.Time{} }, "every site": func(c *Config) { c.Sites = []string{"*"} },
		"site by address": func(c *Config) { c.Sites = []string{"10.0.0.1"} }, "a whole ending": func(c *Config) { c.Sites = []string{"*.com"} },
	} {
		cfg := testConfig()
		change(&cfg)
		if _, err := New(cfg, event.NewWriter(io.Discard)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	p := filepath.Join(t.TempDir(), "c.json")
	b, _ := json.Marshal(map[string]any{"github_key": testGitHubKey, "deadline": testGitHubKey})
	os.WriteFile(p, b, 0o600)
	if _, err := LoadConfig(p); err == nil || strings.Contains(err.Error(), testGitHubKey) {
		t.Errorf("got %v", err)
	}
}
