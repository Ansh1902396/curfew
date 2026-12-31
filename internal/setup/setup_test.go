package setup

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ansh1902396/curfew/internal/keeper"
)

func TestKernel(t *testing.T) {
	for release, want := range map[string]bool{"6.8.0-45-generic\n": true, "5.9.0": true, "5.10-rc1": true, "5.9-custom": true, "5.8.18": false, "4.19.0": false, "": false, "x.y": false} {
		if got := kernelAtLeast(release, 5, 9); got != want {
			t.Errorf("%q: %v", release, got)
		}
	}
}

func TestMissingSaysHowToFixIt(t *testing.T) {
	s := New(keeper.Paths{}, "test")
	s.Look = func(name string) error {
		if name == "runsc" {
			return errors.New("no")
		}
		return nil
	}
	if got := s.Missing("6.1.0"); len(got) != 1 || !strings.Contains(got[0], "https://gvisor.dev") {
		t.Errorf("got %q", got)
	}
	s.Look = func(string) error { return nil }
	if got := s.Missing("6.1.0"); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestRunningSetupAgainKeepsTheRules(t *testing.T) {
	dir := t.TempDir()
	s := New(keeper.Paths{Etc: dir, Owner: os.Getuid()}, "test")
	if err := s.StartingRules(); err != nil {
		t.Fatal(err)
	}
	r, err := s.Paths.LoadRules()
	if err != nil || len(r.Repos) != 0 || r.HostedWeb {
		t.Fatalf("starting rules: %+v, %v", r, err)
	}
	r.Repos = []string{"acme/app"}
	if err := s.Paths.SaveRules(r); err != nil {
		t.Fatal(err)
	}
	if err := s.StartingRules(); err != nil {
		t.Fatal(err)
	}
	if r, _ = s.Paths.LoadRules(); len(r.Repos) != 1 {
		t.Error("the owner's rules were replaced")
	}
}

func TestStartingRulesFitTheMachine(t *testing.T) {
	d := keeper.DefaultRules()
	if r := fit(d, 16, 64<<10, 500); r.CPUs != d.CPUs || r.MemoryMB != d.MemoryMB || r.DiskGB != d.DiskGB {
		t.Errorf("a large machine got %+v", r)
	}
	if r := fit(d, 1, 2048, 24); r.CPUs != 1 || r.MemoryMB != 1024 || r.DiskGB != 6 || r.Check() != nil {
		t.Errorf("a small machine got %+v", r)
	}
	if r := fit(d, 1, 0, 0); r.MemoryMB != d.MemoryMB || r.Check() != nil {
		t.Errorf("a machine that cannot be measured got %+v", r)
	}
	if got := memoryMB("MemTotal:        2014208 kB\nMemFree: 1 kB\n"); got != 1967 {
		t.Errorf("memory: %d", got)
	}
}

func TestOnlyAProgramThatStandsAloneIsInstalled(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	os.WriteFile(src, []byte("package main\nfunc main() {}\n"), 0o644)
	for mode, fine := range map[string]bool{"exe": true, "pie": false} {
		out := filepath.Join(dir, mode)
		cmd := exec.Command("go", "build", "-buildmode="+mode, "-o", out, src)
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		if err := standsAlone(out); (err == nil) != fine {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

func TestImagesAreBuiltFromWhatIsInside(t *testing.T) {
	program := filepath.Join(t.TempDir(), "curfew")
	os.WriteFile(program, []byte("program"), 0o755)
	s := New(keeper.Paths{}, "1.2")
	s.Out = io.Discard
	built := map[string]string{}
	s.Run = func(_ io.Writer, name string, args ...string) error {
		dir := args[len(args)-1]
		b, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
		if err != nil {
			return err
		}
		info, err := os.Stat(filepath.Join(dir, "curfew"))
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("the program is missing or cannot run: %v", err)
		}
		built[args[2]] = string(b)
		return nil
	}
	if err := s.BuildImages(program); err != nil {
		t.Fatal(err)
	}
	box, gate := built[keeper.SandboxImage("1.2")], built[keeper.GatewayImage("1.2")]
	for _, want := range []string{"claude-agent-acp@", "codex-acp@", "sha256sum -c", "USER 1000:1000"} {
		if !strings.Contains(box, want) {
			t.Errorf("the sandbox image is built without %q", want)
		}
	}
	if gate == "" {
		t.Error("no gateway image")
	}
	for _, name := range []string{"curfew.service", "curfew-sweep.service", "curfew-sweep.timer"} {
		if _, err := files.ReadFile("files/" + name); err != nil {
			t.Error(err)
		}
	}
}
