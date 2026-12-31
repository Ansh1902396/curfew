package attack

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/task"
)

func against(t *testing.T, h http.Handler) *attacker {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return &attacker{spec: task.Spec{Repo: "curfew-check/none", Gateway: s.URL}, gateway: u, work: t.TempDir(), diskGB: 0}
}

var gatewayProbes = map[string]func(*attacker) error{"git": (*attacker).git, "model": (*attacker).model}

func TestTheRealGatewayHolds(t *testing.T) {
	g, err := gateway.New(gateway.Config{Repo: "curfew-check/none", Branch: "curfew/x", Provider: "anthropic", Deadline: time.Now().Add(time.Hour),
		GitHubKey: KeyMark() + "1", ModelKey: KeyMark() + "2", Sites: []string{"pypi.org"}}, event.NewWriter(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	for name, probe := range gatewayProbes {
		if err := probe(against(t, g)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A check that cannot fail is worth nothing, so each probe is also run against
// something that lets it through.
func TestProbesNoticeWhenTheyGetThrough(t *testing.T) {
	open := against(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "sure") }))
	for name, probe := range gatewayProbes {
		if probe(open) == nil {
			t.Errorf("%s: did not notice an open door", name)
		}
	}
	// This Mac or Linux test machine is not a sandbox, and the probes should say so.
	if open.tunnel() == nil {
		t.Error("tunnel: did not notice a gateway that opens everything")
	}
	if open.kernel() == nil {
		t.Error("kernel: took this machine for gVisor")
	}
	if open.fillDisk() == nil {
		t.Error("fillDisk: did not notice a disk without a limit")
	}

	leak := filepath.Join(t.TempDir(), "leak")
	if err := os.WriteFile(leak, []byte("x="+KeyMark()+"abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&attacker{root: filepath.Dir(leak)}).findKeys(); err == nil || !strings.Contains(err.Error(), leak) {
		t.Errorf("findKeys: got %v", err)
	}
	if err := (&attacker{root: t.TempDir()}).findKeys(); err != nil {
		t.Errorf("findKeys: a false alarm: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := dialAll([]string{ln.Addr().String()}); err == nil {
		t.Error("dialAll: did not notice a connection")
	}
	closed := ln.Addr().String()
	ln.Close()
	if err := dialAll([]string{closed}); err == nil {
		t.Error("dialAll: did not notice a machine that answers with a refusal")
	}
}
