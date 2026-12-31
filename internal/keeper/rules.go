package keeper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Rules are the machine owner's limits. They live in a file only the owner can
// change, and they hold whatever anyone else asks for.
type Rules struct {
	Repos     []string `json:"repos"`      // agents may work on and push to these
	ReadRepos []string `json:"read_repos"` // agents may only read these
	Sites     []string `json:"sites"`
	Agents    []string `json:"agents"`

	MaxAgents    int     `json:"max_agents"` // running at once
	DefaultHours float64 `json:"default_hours"`
	MaxHours     float64 `json:"max_hours"`
	IdleMinutes  float64 `json:"idle_minutes"` // how long to wait for a reply

	CPUs      float64 `json:"cpus"`
	MemoryMB  int     `json:"memory_mb"`
	DiskGB    int     `json:"disk_gb"`
	Processes int     `json:"processes"`

	// HostedWeb lets the model provider's servers open web pages for an agent,
	// which gets around the site list.
	HostedWeb bool `json:"hosted_web"`

	CommitName  string `json:"commit_name"`
	CommitEmail string `json:"commit_email"`
}

// longest is the hard limit on a task, whatever the rules say.
const longest = 12

// DefaultRules is what a new machine starts with: no repos, a short site list.
func DefaultRules() Rules {
	return Rules{
		Repos: []string{}, ReadRepos: []string{}, Agents: agents.Names(),
		Sites: []string{
			"registry.npmjs.org",
			"pypi.org", "files.pythonhosted.org",
			"proxy.golang.org", "sum.golang.org",
			"index.crates.io", "static.crates.io",
			"rubygems.org",
		},
		MaxAgents: 2, DefaultHours: 4, MaxHours: longest, IdleMinutes: 15,
		CPUs: 2, MemoryMB: 4096, DiskGB: 20, Processes: 1024,
		CommitName: "Curfew agent", CommitEmail: "agent@curfew.invalid",
	}
}

func (r Rules) Check() error {
	for _, repo := range slices.Concat(r.Repos, r.ReadRepos) {
		if err := task.CheckRepo(repo); err != nil {
			return err
		}
	}
	for _, s := range r.Sites {
		if _, err := gateway.CleanSite(s); err != nil {
			return err
		}
	}
	for _, a := range r.Agents {
		if _, err := agents.Find(a); err != nil {
			return err
		}
	}
	for _, limit := range []struct {
		name          string
		got, min, max float64
	}{
		{"max_agents", float64(r.MaxAgents), 1, 100}, {"max_hours", r.MaxHours, 0.01, longest},
		{"default_hours", r.DefaultHours, 0.01, r.MaxHours}, {"idle_minutes", r.IdleMinutes, 0, 24 * 60},
		{"cpus", r.CPUs, 0.1, 1024}, {"memory_mb", float64(r.MemoryMB), 512, 4 << 20},
		{"disk_gb", float64(r.DiskGB), 1, 10000}, {"processes", float64(r.Processes), 64, 1 << 20},
	} {
		if !(limit.got >= limit.min && limit.got <= limit.max) { // written so that NaN fails too
			return fmt.Errorf("%s is %v; it has to be between %v and %v", limit.name, limit.got, limit.min, limit.max)
		}
	}
	return nil
}

// Paths says where Curfew keeps things. Owner is the user that has to own the
// rules and keys: root, except in tests.
type Paths struct {
	Etc, Var, Run string
	Owner         int
}

func SystemPaths() Paths {
	return Paths{Etc: "/etc/curfew", Var: "/var/lib/curfew", Run: "/run/curfew"}
}

func (p Paths) Rules() string          { return filepath.Join(p.Etc, "rules.json") }
func (p Paths) Key(name string) string { return filepath.Join(p.Etc, "keys", name) }
func (p Paths) Socket() string         { return filepath.Join(p.Run, "keeper.sock") }
func (p Paths) tasks() string          { return filepath.Join(p.Var, "tasks") }

// readOwned reads a file after checking that nobody but its owner could have
// written it. With secret set, nobody else may be able to read it either.
func (p Paths) readOwned(path string, secret bool) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	bad := fs.FileMode(0o022)
	if secret {
		bad = 0o077
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int(st.Uid) != p.Owner || info.Mode().Perm()&bad != 0 {
		return nil, fmt.Errorf("%s can be changed or read by others, so Curfew will not use it", path)
	}
	b := make([]byte, info.Size())
	n, err := f.Read(b)
	if err != nil && info.Size() > 0 {
		return nil, err
	}
	return b[:n], nil
}

func (p Paths) LoadRules() (Rules, error) {
	r := DefaultRules()
	b, err := p.readOwned(p.Rules(), false)
	if errors.Is(err, fs.ErrNotExist) {
		return r, errors.New("this machine has no rules yet; run: sudo curfew setup")
	}
	if err != nil {
		return r, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields() // a misspelt limit must not be ignored
	if err := d.Decode(&r); err != nil {
		return r, fmt.Errorf("%s: %w", p.Rules(), err)
	}
	if err := r.Check(); err != nil {
		return r, fmt.Errorf("%s: %w", p.Rules(), err)
	}
	return r, nil
}

func (p Paths) SaveRules(r Rules) error {
	if err := r.Check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p.Rules(), append(b, '\n'), 0o644)
}

// LoadKey reads a saved key. Its errors never contain any of it.
func (p Paths) LoadKey(name string) (string, error) {
	b, err := p.readOwned(p.Key(name), true)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("there is no %s key on this machine; add it with: sudo curfew key %s", name, name)
	}
	if err != nil {
		return "", err
	}
	return cleanKey(string(b))
}

func (p Paths) SaveKey(name, key string) error {
	key, err := cleanKey(key)
	if err != nil {
		return err
	}
	return writeFile(p.Key(name), []byte(key+"\n"), 0o600)
}

func cleanKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("that does not look like a key: it should be one line without spaces")
	}
	return s, nil
}

// writeFile replaces a file in one step, so a crash leaves the old one or the
// new one and never half of each.
func writeFile(path string, b []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = errors.Join(f.Chmod(mode), func() error { _, err := f.Write(b); return err }(), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Where a task is in its life.
const (
	Starting = "starting"
	Working  = "working"
	Cleaning = "cleaning up"
	Stuck    = "not cleaned up"
	Ended    = "ended"
)

// Record is what the keeper remembers about a task. It holds no keys.
type Record struct {
	Spec    task.Spec `json:"spec"`
	UID     int       `json:"uid"`
	Person  string    `json:"person"`
	State   string    `json:"state"`
	Reason  string    `json:"reason,omitempty"` // why it ended
	Problem string    `json:"problem,omitempty"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"`
}

func (p Paths) saveRecord(r Record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(p.tasks(), r.Spec.ID, "task.json"), b, 0o600)
}

func (p Paths) loadRecords() ([]Record, error) {
	dirs, err := os.ReadDir(p.tasks())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []Record
	for _, d := range dirs {
		if !task.ValidID(d.Name()) {
			continue
		}
		var r Record
		b, err := os.ReadFile(filepath.Join(p.tasks(), d.Name(), "task.json"))
		// A record that cannot be read is left out here. Its sandbox, if there
		// is one, then belongs to no known task and is removed for that reason.
		if err != nil || json.Unmarshal(b, &r) != nil || r.Spec.ID != d.Name() {
			continue
		}
		all = append(all, r)
	}
	return all, nil
}

func (p Paths) output(id string) string { return filepath.Join(p.tasks(), id, "output.jsonl") }
