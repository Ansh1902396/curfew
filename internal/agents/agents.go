// Package agents holds one short recipe per coding agent.
//
// Every agent here speaks the Agent Client Protocol, so a recipe only says how
// to start it and how to point it at the gateway. The key it is given is a
// placeholder: the gateway swaps in the real one.
package agents

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Placeholder is what an agent gets in place of a key.
const Placeholder = "the-gateway-adds-the-real-key"

type Recipe struct {
	Name     string
	Title    string
	Provider string   // whose key the gateway adds
	Command  []string // started inside the sandbox
	Auth     string   // sign-in method to use if the agent asks for one
	Env      map[string]string
	Files    map[string]string // settings, by path under the home folder
}

// In Env and Files, {gateway} stands for the gateway's address and {key} for
// the placeholder.
var recipes = []Recipe{
	{
		Name: "claude", Title: "Claude Code", Provider: "anthropic",
		Command: []string{"claude-agent-acp"},
		Env: map[string]string{
			"ANTHROPIC_BASE_URL":                       "{gateway}/model/anthropic",
			"ANTHROPIC_API_KEY":                        "{key}",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		},
	},
	{
		Name: "codex", Title: "Codex", Provider: "openai",
		Command: []string{"codex-acp"},
		Auth:    "api-key",
		Env: map[string]string{
			"CODEX_API_KEY":  "{key}",
			"MODEL_PROVIDER": "curfew",
			"NO_BROWSER":     "1",
			// Codex has its own sandbox. It is off because this one is around it.
			"INITIAL_AGENT_MODE": "agent-full-access",
		},
		Files: map[string]string{
			".codex/config.toml": `model_provider = "curfew"
approval_policy = "never"
sandbox_mode = "danger-full-access"
web_search = "disabled"
check_for_update_on_startup = false

[analytics]
enabled = false

[model_providers.curfew]
name = "Curfew gateway"
base_url = "{gateway}/model/openai/v1"
env_key = "CODEX_API_KEY"
wire_api = "responses"
supports_websockets = false
`,
		},
	},
	{
		Name: "antigravity", Title: "Antigravity", Provider: "gemini",
		Command: []string{"antigravity", "acp", "--process-per-session"},
		Auth:    "gemini-api-key",
		Env: map[string]string{
			"GEMINI_API_KEY":         "{key}",
			"GOOGLE_GEMINI_BASE_URL": "{gateway}/model/gemini",
		},
		Files: map[string]string{
			".gemini/antigravity-cli/settings.json": `{"modelProvider": "gemini"}` + "\n",
		},
	},
}

// Names lists the agents, in the order they were added.
func Names() []string {
	var names []string
	for _, r := range recipes {
		names = append(names, r.Name)
	}
	return names
}

func Find(name string) (Recipe, error) {
	i := slices.IndexFunc(recipes, func(r Recipe) bool { return r.Name == name })
	if i < 0 {
		return Recipe{}, fmt.Errorf("there is no agent called %q; choose one of %s", name, strings.Join(Names(), ", "))
	}
	return recipes[i], nil
}

// Prepare writes the agent's settings under home and returns its environment.
func (r Recipe) Prepare(home, gateway string) ([]string, error) {
	fill := strings.NewReplacer("{gateway}", gateway, "{key}", Placeholder)
	for name, text := range r.Files {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(fill.Replace(text)), 0o600); err != nil {
			return nil, err
		}
	}
	var env []string
	for _, k := range slices.Sorted(maps.Keys(r.Env)) {
		env = append(env, k+"="+fill.Replace(r.Env[k]))
	}
	return env, nil
}
