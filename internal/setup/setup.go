// Package setup prepares a Linux machine for Curfew.
package setup

import (
	"bufio"
	"debug/elf"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/Ansh1902396/curfew/internal/keeper"
)

//go:embed files
var files embed.FS

const (
	Program = "/usr/local/bin/curfew"
	Group   = "curfew"
	units   = "/etc/systemd/system"
)

// Setup holds what an installation needs. Run and Look are replaced in tests.
type Setup struct {
	Paths   keeper.Paths
	Version string
	In      io.Reader
	Out     io.Writer
	Yes     bool   // do not ask
	Invoker string // the person behind sudo, who gets to use Curfew
	Run     func(out io.Writer, name string, args ...string) error
	Look    func(name string) error
}

func New(p keeper.Paths, version string) *Setup {
	return &Setup{
		Paths: p, Version: version, In: os.Stdin, Out: os.Stdout, Invoker: os.Getenv("SUDO_USER"),
		Run: func(out io.Writer, name string, args ...string) error {
			cmd := exec.Command(name, args...)
			cmd.Stdout, cmd.Stderr = out, out
			return cmd.Run()
		},
		Look: func(name string) error { _, err := exec.LookPath(name); return err },
	}
}

// Missing lists what the machine lacks, each with the way to fix it.
func (s *Setup) Missing(kernel string) []string {
	var out []string
	if !kernelAtLeast(kernel, 5, 9) {
		out = append(out, "Linux 5.9 or newer; this is "+strings.TrimSpace(kernel))
	}
	for _, need := range [][2]string{
		{"docker", "Docker 28 or newer: https://docs.docker.com/engine/install/"},
		{"runsc", "gVisor: https://gvisor.dev/docs/user_guide/install/ (then: sudo runsc install && sudo systemctl restart docker)"},
		{"mkfs.ext4", "mkfs.ext4, from the package e2fsprogs"},
		{"losetup", "losetup, from the package util-linux"},
		{"systemctl", "systemd"},
	} {
		if s.Look(need[0]) != nil {
			out = append(out, need[1])
		}
	}
	return out
}

func kernelAtLeast(release string, major, minor int) bool {
	a, rest, _ := strings.Cut(strings.TrimSpace(release), ".")
	b := rest
	if i := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		b = rest[:i] // "10" out of "10-rc1" or "10.3"
	}
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return err1 == nil && err2 == nil && (x > major || (x == major && y >= minor))
}

// Do installs Curfew. Running it again upgrades: rules, keys and running
// tasks are left alone.
func (s *Setup) Do() error {
	if runtime.GOOS != "linux" {
		return errors.New("Curfew runs agents on Linux machines; run this on one of them")
	}
	if os.Getuid() != 0 {
		return errors.New("setup needs full rights; run: sudo curfew setup")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return err
	}
	if missing := s.Missing(string(kernel)); len(missing) > 0 {
		return fmt.Errorf("this machine still needs:\n  - %s", strings.Join(missing, "\n  - "))
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := standsAlone(self); err != nil {
		return err
	}

	fmt.Fprintf(s.Out, "Curfew %s will:\n", s.Version)
	for _, line := range []string{
		"put itself at " + Program,
		"make the group " + Group + s.joining() + "; its members can start agents here",
		"write starting rules to " + s.Paths.Rules() + ", unless there are some",
		"build two Docker images, which downloads the agents and their tools (a few GB)",
		"start the keeper now and at every boot, with a safety check each minute",
	} {
		fmt.Fprintln(s.Out, "  -", line)
	}
	if !s.Yes && !s.agree() {
		return errors.New("nothing was changed")
	}

	if err := s.installProgram(); err != nil {
		return err
	}
	if _, err := user.LookupGroup(Group); err != nil {
		if err := s.Run(s.Out, "groupadd", "--system", Group); err != nil {
			return fmt.Errorf("make the group: %w", err)
		}
	}
	if s.Invoker != "" && s.Invoker != "root" {
		if err := s.Run(s.Out, "usermod", "--append", "--groups", Group, s.Invoker); err != nil {
			return fmt.Errorf("add %s to the group: %w", s.Invoker, err)
		}
	}
	if err := s.StartingRules(); err != nil {
		return err
	}
	if err := s.BuildImages(Program); err != nil {
		return err
	}
	for _, name := range []string{"curfew.service", "curfew-sweep.service", "curfew-sweep.timer"} {
		b, err := files.ReadFile("files/" + name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(units, name), b, 0o644); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "curfew.service", "curfew-sweep.timer"}, {"restart", "curfew.service", "curfew-sweep.timer"}} {
		if err := s.Run(s.Out, "systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s: %w", args[0], err)
		}
	}
	fmt.Fprint(s.Out, `
Ready. Next:
  1. Log out and in once, so your new group counts.
  2. curfew check                     tries to break out of a sandbox
  3. sudo curfew key github           then the key of a model provider
  4. sudo curfew allow OWNER/REPO
  5. curfew start --repo OWNER/REPO "what to do"
`)
	return nil
}

func (s *Setup) joining() string {
	if s.Invoker == "" || s.Invoker == "root" {
		return ""
	}
	return " and add " + s.Invoker
}

func (s *Setup) agree() bool {
	fmt.Fprint(s.Out, "Go ahead? [y/N] ")
	line, _ := bufio.NewReader(s.In).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

// standsAlone checks that a program needs no libraries from the machine. Setup
// copies this one into both images, and the gateway's has no libraries at all.
// "go install" makes the other kind wherever there is a C compiler.
func standsAlone(program string) error {
	f, err := elf.Open(program)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return errors.New("this copy of Curfew needs libraries from this machine, so it cannot run in a sandbox; build it again with CGO_ENABLED=0")
		}
	}
	return nil
}

func (s *Setup) installProgram() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil || self == Program {
		return err
	}
	return copyFile(self, Program)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	// A new file under another name, then a rename: the old one may be running.
	out, err := os.OpenFile(to+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Chmod(0o755), out.Close()); err != nil {
		os.Remove(to + ".new")
		return err
	}
	return os.Rename(to+".new", to)
}

// StartingRules writes the default rules if there are none.
func (s *Setup) StartingRules() error {
	if _, err := os.Stat(s.Paths.Rules()); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	r := keeper.DefaultRules()
	var info syscall.Statfs_t
	freeGB := 0
	if syscall.Statfs("/var/lib", &info) == nil {
		freeGB = int(int64(info.Bavail) * int64(info.Bsize) >> 30)
	}
	meminfo, _ := os.ReadFile("/proc/meminfo")
	return s.Paths.SaveRules(fit(r, runtime.NumCPU(), memoryMB(string(meminfo)), freeGB))
}

// fit lowers the starting limits on a small machine. Docker refuses a sandbox
// with more processors than there are, and one agent should not take
// everything. A size of 0 means it could not be measured.
func fit(r keeper.Rules, cpus, memory, freeGB int) keeper.Rules {
	r.CPUs = min(r.CPUs, float64(cpus))
	if memory > 0 {
		r.MemoryMB = min(r.MemoryMB, max(512, memory/2))
	}
	if freeGB > 0 {
		r.DiskGB = min(r.DiskGB, max(1, freeGB/4))
	}
	return r
}

// memoryMB reads the machine's memory out of /proc/meminfo.
func memoryMB(meminfo string) int {
	for line := range strings.Lines(meminfo) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			return kb >> 10
		}
	}
	return 0
}

// BuildImages builds both images from the files inside this program.
func (s *Setup) BuildImages(program string) error {
	for name, tag := range map[string]string{"gateway": keeper.GatewayImage(s.Version), "sandbox": keeper.SandboxImage(s.Version)} {
		dir, err := os.MkdirTemp("", "curfew-"+name)
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		b, err := files.ReadFile("files/" + name + ".Dockerfile")
		if err != nil {
			return err
		}
		if err := errors.Join(os.WriteFile(filepath.Join(dir, "Dockerfile"), b, 0o644), copyFile(program, filepath.Join(dir, "curfew"))); err != nil {
			return err
		}
		fmt.Fprintf(s.Out, "Building %s\n", tag)
		if err := s.Run(s.Out, "docker", "build", "--tag", tag, dir); err != nil {
			return fmt.Errorf("build %s: %w", tag, err)
		}
	}
	return nil
}
