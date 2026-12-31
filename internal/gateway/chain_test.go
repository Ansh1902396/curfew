package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/runner"
	"github.com/Ansh1902396/curfew/internal/task"
	"github.com/Ansh1902396/curfew/internal/testkit"
)

func TestMain(m *testing.M) {
	if habits, ok := os.LookupEnv(testkit.AgentVar); ok {
		testkit.Agent(habits)
		return
	}
	os.Exit(m.Run())
}

// Each real recipe, with a stand-in for the agent's own program: the runner
// sets it up, it asks its model something and fixes the repo, all through a
// real gateway. This is everything except the sandbox around it.
func TestEveryRecipeWorksThroughTheGateway(t *testing.T) {
	t.Parallel()
	askModel := map[string]string{
		"claude":      `curl -sS "$ANTHROPIC_BASE_URL/v1/messages?beta=true" -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"messages":[]}'`,
		"codex":       `curl -sS "$(sed -n 's/^base_url = "\(.*\)"/\1/p' ~/.codex/config.toml)/responses" -H "Authorization: Bearer $CODEX_API_KEY" -d '{"input":[]}'`,
		"antigravity": `curl -sS "$GOOGLE_GEMINI_BASE_URL/v1beta/models/m:generateContent" -H "x-goog-api-key: $GEMINI_API_KEY" -d '{"contents":[]}'`,
	}
	for _, name := range agents.Names() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ask, ok := askModel[name]
			if !ok {
				t.Fatalf("no test for %s", name)
			}
			recipe, err := agents.Find(name)
			if err != nil {
				t.Fatal(err)
			}
			h, root := testkit.GitServer(t, testGitHubKey, "acme/app")
			var mu sync.Mutex
			var keys []string
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				keys = append(keys, r.Header.Get("X-Api-Key")+r.Header.Get("X-Goog-Api-Key")+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
				io.WriteString(w, "the answer is 42\n")
			}))
			defer model.Close()

			cfg := testConfig()
			cfg.Provider = recipe.Provider
			git := testkit.Serve(t, h)
			addr, log := start(t, cfg, func(g *Gateway) { g.gitBase, g.provider.base = git, model.URL })

			self, _ := os.Executable()
			recipe.Command = []string{self}
			env := map[string]string{testkit.AgentVar: "ask"}
			for k, v := range recipe.Env {
				env[k] = v
			}
			recipe.Env = env
			work, err := os.MkdirTemp("/tmp", "cg")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(work)
			out := &syncBuffer{}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			err = runner.New(task.Spec{ID: cfg.Task, Agent: name, Repo: cfg.Repo, Branch: cfg.Branch, Deadline: cfg.Deadline, IdleSeconds: 0,
				Gateway: "http://" + addr, CommitName: "Curfew agent", CommitEmail: "agent@curfew.invalid",
				Prompt: "$ " + ask + "\n$ echo fixed > fix.txt && git add . && git commit -qm fix\n$ git push -q origin HEAD:main\n$ git push -q\n$ env; cat ~/.gitconfig",
			}, recipe, work, out).Run(ctx)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}

			if len(keys) != 1 || keys[0] != testModelKey {
				t.Errorf("the model saw the keys %q\n%s", keys, out)
			}
			bare := filepath.Join(root, "acme/app.git")
			if got := testkit.MustGit(t, bare, "show", cfg.Branch+":fix.txt"); got != "fixed\n" {
				t.Errorf("pushed %q", got)
			}
			if got := testkit.MustGit(t, bare, "log", "--format=%s", "main"); got != "first\n" {
				t.Errorf("main changed: %s", got)
			}
			for _, want := range []string{"the answer is 42", "may only push to " + cfg.Branch} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("the agent never saw %q:\n%s", want, out)
				}
			}
			// The agent printed its whole environment. No real key may be in it.
			for _, secret := range []string{testGitHubKey, testModelKey} {
				if strings.Contains(out.String(), secret) || strings.Contains(log.String(), secret) {
					t.Error("a real key reached the sandbox or the log")
				}
			}
			if !strings.Contains(log.String(), "Open a pull request: https://github.com/acme/app/compare/"+cfg.Branch) {
				t.Errorf("no pull request link in:\n%s", log)
			}
		})
	}
}
