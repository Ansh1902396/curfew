package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Ansh1902396/curfew/internal/event"
)

const (
	fetchService = "git-upload-pack"
	pushService  = "git-receive-pack"
)

// serveGit passes git traffic for the task's repo, adding the GitHub key.
//
// GitHub's keys can be limited to a repo but not to a branch, so the branch
// check happens here: every push says up front which branches it changes, and
// the gateway reads that list before GitHub sees any of it.
func (g *Gateway) serveGit(w http.ResponseWriter, r *http.Request) {
	// A path that needs decoding twice, or that climbs, has no honest use here.
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/git/"), "/", 3)
	if len(parts) != 3 || r.URL.RawPath != "" || strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.Path, "//") {
		http.Error(w, "Curfew does not know this git address.", http.StatusNotFound)
		return
	}
	asked := parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	repo, mayPush := g.findRepo(asked)
	if repo == "" {
		g.refuse(w, "repo:"+strings.ToLower(asked), "the repo %s, because this task only has %s", event.Clip(asked, 150), g.cfg.Repo)
		return
	}

	target := g.gitBase + "/" + repo + ".git/" + parts[2]
	var body io.Reader
	pushing := false
	switch {
	case parts[2] == "info/refs" && r.Method == http.MethodGet:
		service := r.URL.Query().Get("service")
		if service != fetchService && service != pushService {
			http.Error(w, "Curfew only speaks git's current protocol.", http.StatusForbidden)
			return
		}
		if service == pushService && !mayPush {
			g.refuse(w, "push:"+repo, "a push to %s, which this task may only read", repo)
			return
		}
		target += "?service=" + url.QueryEscape(service)

	case parts[2] == fetchService && r.Method == http.MethodPost:
		body = r.Body

	case parts[2] == pushService && r.Method == http.MethodPost:
		if !mayPush {
			g.refuse(w, "push:"+repo, "a push to %s, which this task may only read", repo)
			return
		}
		if r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "Curfew cannot check a compressed push.", http.StatusUnsupportedMediaType)
			return
		}
		push, err := readPush(r.Body)
		if err != nil {
			g.once("push:bad", event.Refused, "a push Curfew could not read: "+err.Error())
			http.Error(w, "Curfew could not read this push: "+err.Error(), http.StatusBadRequest)
			return
		}
		if reason := g.checkPush(push); reason != "" {
			g.once("push:"+reason, event.Refused, reason)
			io.Copy(io.Discard, io.LimitReader(r.Body, 64<<20))
			push.writeRefusal(w, reason)
			return
		}
		body = io.MultiReader(bytes.NewReader(push.raw), r.Body)
		pushing = len(push.commands) > 0

	default:
		http.Error(w, "Curfew only passes ordinary git traffic.", http.StatusForbidden)
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		http.Error(w, "Curfew could not build this request.", http.StatusInternalServerError)
		return
	}
	if body != nil {
		req.ContentLength = r.ContentLength // -1 when git sends in pieces
	}
	for _, h := range []string{"Accept", "Content-Type", "Git-Protocol", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if parts[2] == fetchService {
		if v := r.Header.Get("Content-Encoding"); v != "" {
			req.Header.Set("Content-Encoding", v)
		}
	}
	req.SetBasicAuth("x-access-token", g.cfg.GitHubKey)

	// RoundTrip, not a client: a redirect must never carry the key elsewhere.
	resp, err := g.client.RoundTrip(req)
	if err != nil {
		http.Error(w, "Curfew could not reach GitHub.", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	g.once("key:github:"+repo, event.KeyUse, fmt.Sprintf("GitHub key %s used by %s for %s", Fingerprint(g.cfg.GitHubKey), g.cfg.Person, repo))

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		g.once("github:401", event.Error, "GitHub did not accept the saved key")
		http.Error(w, "GitHub did not accept the key saved on this machine.", http.StatusBadGateway)
		return
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusForbidden:
		g.once("github:access", event.Error, "GitHub says the saved key cannot do this on "+repo)
		http.Error(w, "GitHub says the key saved on this machine cannot do this on "+repo+".", resp.StatusCode)
		return
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		http.Error(w, "GitHub says "+repo+" has moved. Start the task with its new name.", http.StatusBadGateway)
		return
	}
	for _, h := range []string{"Content-Type", "Cache-Control", "Expires", "Pragma"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if pushing && resp.StatusCode == http.StatusOK {
		g.once("pushed", event.Status, fmt.Sprintf("Code reached GitHub. Open a pull request: https://github.com/%s/compare/%s?expand=1", repo, g.cfg.Branch))
	}
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, resp.Body)
}

// findRepo returns the configured spelling of a repo, and whether this task may push to it.
func (g *Gateway) findRepo(asked string) (repo string, mayPush bool) {
	if strings.EqualFold(asked, g.cfg.Repo) {
		return g.cfg.Repo, true
	}
	i := slices.IndexFunc(g.cfg.ReadRepos, func(s string) bool { return strings.EqualFold(s, asked) })
	if i < 0 {
		return "", false
	}
	return g.cfg.ReadRepos[i], false
}

// push is the opening of a git push: the list of branches it wants to change.
type push struct {
	raw      []byte // the exact bytes read, to send on
	commands []pushCommand
	sideband bool
	signed   bool
}

type pushCommand struct{ old, new, ref string }

const maxPushList = 1 << 20

var hexID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// readPush reads up to the end of the branch list and not one byte further. What follows
// is the packed code itself, which goes to GitHub untouched.
func readPush(r io.Reader) (*push, error) {
	p := &push{}
	for first := true; ; {
		line, err := readPacket(r, &p.raw)
		if err != nil {
			return nil, err
		}
		if line == nil { // a flush packet ends the list
			return p, nil
		}
		if len(p.raw) > maxPushList {
			return nil, errors.New("it changes too many branches")
		}
		text := string(line)
		if strings.HasPrefix(text, "shallow ") {
			continue
		}
		if first {
			var caps string
			text, caps, _ = strings.Cut(text, "\x00")
			if strings.HasPrefix(text, "push-cert") {
				p.signed = true
				return p, nil
			}
			p.sideband = slices.Contains(strings.Fields(caps), "side-band-64k")
			first = false
		}
		f := strings.SplitN(strings.TrimSuffix(text, "\n"), " ", 3)
		if len(f) != 3 || !hexID.MatchString(f[0]) || !hexID.MatchString(f[1]) || f[2] == "" || strings.ContainsAny(f[2], "\x00\n ") {
			return nil, errors.New("its list of branches is malformed")
		}
		p.commands = append(p.commands, pushCommand{f[0], f[1], f[2]})
	}
}

// readPacket reads one length-prefixed line, git's basic unit. It returns nil
// for a flush packet and appends everything it read to raw.
func readPacket(r io.Reader, raw *[]byte) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, errors.New("it ended early")
	}
	*raw = append(*raw, head[:]...)
	n, err := strconv.ParseUint(string(head[:]), 16, 16)
	switch {
	case err != nil:
		return nil, errors.New("it is not a git push")
	case n == 0:
		return nil, nil
	case n < 5:
		return nil, errors.New("it has an unexpected packet")
	}
	line := make([]byte, n-4)
	if _, err := io.ReadFull(r, line); err != nil {
		return nil, errors.New("it ended early")
	}
	*raw = append(*raw, line...)
	return line, nil
}

// checkPush returns why a push is refused, or nothing if it is fine.
func (g *Gateway) checkPush(p *push) string {
	if p.signed {
		return "a signed push, which Curfew cannot check yet"
	}
	want := "refs/heads/" + g.cfg.Branch
	for _, c := range p.commands {
		if c.ref != want {
			return fmt.Sprintf("a push to %s; this task may only push to %s", event.Clip(c.ref, 200), g.cfg.Branch)
		}
		if strings.Trim(c.new, "0") == "" {
			return "deleting the branch " + g.cfg.Branch
		}
	}
	// An empty list is git checking the connection before a large push.
	return ""
}

// writeRefusal answers in git's own format, so the agent sees a normal
// "remote rejected" line with the reason and does not mistake it for a fault.
func (p *push) writeRefusal(w http.ResponseWriter, reason string) {
	var report bytes.Buffer
	report.WriteString(packet("unpack ok\n"))
	for _, c := range p.commands {
		report.WriteString(packet("ng " + c.ref + " Curfew refused " + event.Clean(reason) + "\n"))
	}
	report.WriteString("0000")

	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	if !p.sideband {
		w.Write(report.Bytes())
		return
	}
	for b := report.Bytes(); len(b) > 0; {
		n := min(len(b), 60000)
		io.WriteString(w, packet("\x01"+string(b[:n])))
		b = b[n:]
	}
	io.WriteString(w, "0000")
}

func packet(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// flushCopy passes bytes on as they arrive, so progress shows up live.
func flushCopy(w http.ResponseWriter, r io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}
