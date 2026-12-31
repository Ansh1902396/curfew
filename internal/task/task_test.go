package task

import (
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	for _, s := range []string{"acme/app", "a/b", "Acme-Inc/my.app_2"} {
		if err := CheckRepo(s); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []string{"", "acme", "acme/", "/app", "acme/app/x", "acme/..", "acme/.", "../app", "acme/app.git", "-a/b", "a b/c", "acme/a\nb", "acme/a?b", "https://github.com/acme/app"} {
		if CheckRepo(s) == nil {
			t.Errorf("accepted the repo %q", s)
		}
	}
	for _, s := range []string{"main", "curfew/abc", "release-1.2", "a/b/c"} {
		if err := CheckBranch(s); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []string{"", "-x", "--upload-pack=x", "a..b", "a//b", "a/", ".a", "a/.b", "a.lock", "a b", "a~1", "a:b", "a^", "a\x00b", "a."} {
		if CheckBranch(s) == nil {
			t.Errorf("accepted the branch %q", s)
		}
	}
	seen := map[string]bool{}
	for range 1000 {
		id := NewID()
		if !ValidID(id) || seen[id] {
			t.Fatalf("bad ID %q", id)
		}
		seen[id] = true
	}
}

func TestSpecCheck(t *testing.T) {
	good := Spec{ID: NewID(), Repo: "a/b", Branch: "x", Prompt: "do", Deadline: time.Now()}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Spec){
		"ID": func(s *Spec) { s.ID = "../../etc" }, "repo": func(s *Spec) { s.Repo = "a" }, "branch": func(s *Spec) { s.Branch = "-f" },
		"base": func(s *Spec) { s.Base = "-f" }, "prompt": func(s *Spec) { s.Prompt = "\n" }, "end": func(s *Spec) { s.Deadline = time.Time{} },
		"length": func(s *Spec) { s.Prompt = string(make([]byte, MaxPrompt+1)) },
	} {
		s := good
		change(&s)
		if s.Check() == nil {
			t.Errorf("accepted a bad %s", name)
		}
	}
}
