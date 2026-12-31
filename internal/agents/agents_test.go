package agents

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecipes(t *testing.T) {
	for _, name := range Names() {
		r, err := Find(name)
		if err != nil {
			t.Fatal(err)
		}
		home := t.TempDir()
		env, err := r.Prepare(home, "http://gateway:8080")
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(env, "\n")
		for file := range r.Files {
			b, err := os.ReadFile(filepath.Join(home, file))
			if err != nil {
				t.Fatal(err)
			}
			all += "\n" + string(b)
			if strings.HasSuffix(file, ".json") && !json.Valid(b) {
				t.Errorf("%s: %s is not JSON", name, file)
			}
		}
		if strings.Contains(all, "{gateway}") || strings.Contains(all, "{key}") {
			t.Errorf("%s: something was not filled in:\n%s", name, all)
		}
		// The one thing every recipe has to get right.
		if !strings.Contains(all, "http://gateway:8080/model/"+r.Provider) || !strings.Contains(all, Placeholder) {
			t.Errorf("%s does not send its model requests to the gateway:\n%s", name, all)
		}
	}
	if _, err := Find("nobody"); err == nil {
		t.Error("found an agent that does not exist")
	}
}
