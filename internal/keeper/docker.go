package keeper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Job is everything needed to build one sandbox.
type Job struct {
	Spec    task.Spec
	Gateway gateway.Config // holds the keys; goes to the gateway and nowhere else
	Rules   Rules
	Command string // what runs in the sandbox: "runner", or "attack" for the self-check
}

const (
	sandboxUser = 1000  // the agent, inside its sandbox
	gatewayUser = 65532 // the gateway, inside its container
	outNetwork  = "curfew-out"
	taskLabel   = "curfew.task"
	endLabel    = "curfew.deadline"
)

// Docker builds sandboxes with the docker command and gVisor.
//
// Each task gets two containers. The sandbox runs under gVisor on a network of
// its own that leads nowhere: Docker gives that network no address on this
// machine, so there is not even a host to talk to. The gateway sits on that
// network and on one that reaches the internet. It is the only other thing the
// sandbox can see.
type Docker struct {
	Paths   Paths
	Version string // which images to use
	// Run starts a program and waits for it. Tests replace it.
	Run func(ctx context.Context, stdin io.Reader, stdout io.Writer, name string, args ...string) error
	// Chown is os.Chown, which only root may use.
	Chown func(path string, uid, gid int) error
	// Free is how many bytes are free where a folder is.
	Free func(dir string) (int64, error)

	disks sync.Mutex // held while space is counted and claimed
}

func NewDocker(p Paths, version string) *Docker {
	return &Docker{Paths: p, Version: version, Run: runProgram, Chown: os.Chown, Free: freeSpace}
}

func runProgram(ctx context.Context, stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout = stdin, stdout
	cmd.WaitDelay = 5 * time.Second
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errOut.String()); msg != "" {
			return fmt.Errorf("%s: %s", name, msg)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (d *Docker) docker(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	err := d.Run(ctx, nil, &out, "docker", args...)
	return strings.TrimSpace(out.String()), err
}

func SandboxImage(version string) string { return "curfew-sandbox:" + version }
func GatewayImage(version string) string { return "curfew-gateway:" + version }

func sandboxName(id string) string { return "curfew-" + id + "-agent" }
func gatewayName(id string) string { return "curfew-" + id + "-gateway" }
func shared(id string) string      { return "curfew-" + id } // the task's network and its disk

func (d *Docker) disk(id string) string   { return filepath.Join(d.Paths.Var, "disks", id+".img") }
func (d *Docker) runDir(id string) string { return filepath.Join(d.Paths.Run, "tasks", id) }

// Check says whether this machine can hold a sandbox.
func (d *Docker) Check(ctx context.Context) error {
	v, err := d.docker(ctx, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return fmt.Errorf("Docker is not answering: %w", err)
	}
	major, _, _ := strings.Cut(v, ".")
	if n, err := strconv.Atoi(major); err != nil || n < 28 {
		return fmt.Errorf("Docker is version %s; Curfew needs 28 or newer, for networks that cannot reach the machine", v)
	}
	runtimes, err := d.docker(ctx, "info", "--format", "{{json .Runtimes}}")
	if err != nil {
		return err
	}
	var have map[string]any
	if json.Unmarshal([]byte(runtimes), &have) != nil || have["runsc"] == nil {
		return errors.New("Docker does not know gVisor; install it from https://gvisor.dev/docs/user_guide/install/")
	}
	for _, image := range []string{SandboxImage(d.Version), GatewayImage(d.Version)} {
		if _, err := d.docker(ctx, "image", "inspect", "--format", "{{.Id}}", image); err != nil {
			return fmt.Errorf("the image %s is missing; run: sudo curfew setup", image)
		}
	}
	return nil
}

// Create builds and starts a sandbox. If it fails, the caller has to Destroy
// what was made so far.
func (d *Docker) Create(ctx context.Context, job Job) error {
	id := job.Spec.ID
	if !task.ValidID(id) {
		return errors.New("bad task ID")
	}
	labels := []string{"--label", taskLabel + "=" + id, "--label", endLabel + "=" + strconv.FormatInt(job.Spec.Deadline.Unix(), 10)}
	command := func(first []string, rest ...string) []string { return slices.Concat(first, labels, rest) }

	// 1. A network with nothing on it, not even this machine.
	if _, err := d.docker(ctx, command([]string{"network", "create"},
		"--driver", "bridge", "--internal", "--ipv6=false",
		"--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
		shared(id))...); err != nil {
		return fmt.Errorf("make the task's network: %w", err)
	}
	subnet, err := d.docker(ctx, "network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", shared(id))
	if err != nil {
		return err
	}

	// 2. The gateway, with a foot in each network.
	job.Gateway.Subnet = subnet
	secret, err := json.Marshal(job.Gateway)
	if err != nil {
		return err
	}
	if err := d.put(id, "gateway.json", secret, 0o400, gatewayUser); err != nil {
		return err
	}
	if err := d.outNetwork(ctx); err != nil {
		return err
	}
	if _, err := d.docker(ctx, command([]string{"create"}, slices.Concat(hardened(), []string{
		"--name", gatewayName(id), "--network", outNetwork,
		"--user", fmt.Sprintf("%d:%d", gatewayUser, gatewayUser),
		"--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "256",
		"--mount", "type=bind,src=" + filepath.Join(d.runDir(id), "gateway.json") + ",dst=/gateway.json,readonly",
		GatewayImage(d.Version), "gateway", "/gateway.json",
	})...)...); err != nil {
		return fmt.Errorf("make the gateway: %w", err)
	}
	if _, err := d.docker(ctx, "network", "connect", shared(id), gatewayName(id)); err != nil {
		return fmt.Errorf("connect the gateway: %w", err)
	}
	if _, err := d.docker(ctx, "start", gatewayName(id)); err != nil {
		return fmt.Errorf("start the gateway: %w", err)
	}
	addr, err := d.docker(ctx, "inspect", "--format", `{{(index .NetworkSettings.Networks "`+shared(id)+`").IPAddress}}`, gatewayName(id))
	if err != nil {
		return err
	}
	if addr == "" {
		return errors.New("the gateway got no address; it may have stopped at once")
	}

	// 3. A disk of a fixed size, so an agent can fill its own and no other.
	if err := d.makeDisk(ctx, id, job.Rules.DiskGB, labels); err != nil {
		return err
	}

	// 4. The sandbox.
	spec, err := json.Marshal(job.Spec)
	if err != nil {
		return err
	}
	if err := d.put(id, "task.json", spec, 0o444, 0); err != nil {
		return err
	}
	if err := d.put(id, "resolv.conf", []byte("# The sandbox cannot look names up. The gateway does it.\n"), 0o444, 0); err != nil {
		return err
	}
	memory := strconv.Itoa(job.Rules.MemoryMB) + "m"
	if _, err := d.docker(ctx, command([]string{"create"}, slices.Concat(hardened(), []string{
		"--name", sandboxName(id), "--hostname", "sandbox",
		"--runtime", "runsc", "--init",
		"--network", shared(id), "--add-host", "gateway:" + addr,
		"--user", fmt.Sprintf("%d:%d", sandboxUser, sandboxUser),
		"--memory", memory, "--memory-swap", memory,
		"--cpus", strconv.FormatFloat(job.Rules.CPUs, 'f', -1, 64),
		"--pids-limit", strconv.Itoa(job.Rules.Processes),
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=512m,mode=1777",
		"--mount", "type=volume,src=" + shared(id) + ",dst=/work",
		"--mount", "type=bind,src=" + filepath.Join(d.runDir(id), "task.json") + ",dst=/curfew/task.json,readonly",
		"--mount", "type=bind,src=" + filepath.Join(d.runDir(id), "resolv.conf") + ",dst=/etc/resolv.conf,readonly",
		"--workdir", "/work",
		SandboxImage(d.Version), job.Command, "/curfew/task.json",
	})...)...); err != nil {
		return fmt.Errorf("make the sandbox: %w", err)
	}
	if _, err := d.docker(ctx, "start", sandboxName(id)); err != nil {
		return fmt.Errorf("start the sandbox: %w", err)
	}
	return nil
}

// hardened is what both containers have in common.
func hardened() []string {
	return []string{
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--restart", "no", "--ipc", "private",
		"--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=2",
	}
}

// put writes a file for a container into a folder that is gone after a reboot.
func (d *Docker) put(id, name string, b []byte, mode os.FileMode, uid int) error {
	p := filepath.Join(d.runDir(id), name)
	if err := writeFile(p, b, mode); err != nil {
		return err
	}
	if uid == 0 {
		return nil
	}
	return d.Chown(p, uid, uid)
}

// outNetwork is the gateways' way to the internet. They cannot see each other on it.
func (d *Docker) outNetwork(ctx context.Context) error {
	if _, err := d.docker(ctx, "network", "inspect", "--format", "{{.Id}}", outNetwork); err == nil {
		return nil
	}
	_, err := d.docker(ctx, "network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.enable_icc=false", outNetwork)
	if err != nil { // another task may have made it a moment ago
		if _, again := d.docker(ctx, "network", "inspect", "--format", "{{.Id}}", outNetwork); again == nil {
			return nil
		}
	}
	return err
}

// makeDisk gives the task a disk that is really a file. That works on any
// Linux, where Docker's own size limits need a particular file system.
func (d *Docker) makeDisk(ctx context.Context, id string, gb int, labels []string) error {
	file := d.disk(id)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	if err := d.claimSpace(file, int64(gb)<<30); err != nil {
		return err
	}
	if err := d.Run(ctx, nil, io.Discard, "mkfs.ext4", "-q", "-F", "-m", "0", "-E", fmt.Sprintf("root_owner=%d:%d", sandboxUser, sandboxUser), file); err != nil {
		return fmt.Errorf("prepare the task's disk: %w", err)
	}
	var dev bytes.Buffer
	if err := d.Run(ctx, nil, &dev, "losetup", "--find", "--show", "--nooverlap", file); err != nil {
		return fmt.Errorf("attach the task's disk: %w", err)
	}
	device := strings.TrimSpace(dev.String())
	if !strings.HasPrefix(device, "/dev/loop") {
		return fmt.Errorf("attach the task's disk: unexpected answer %q", device)
	}
	args := slices.Concat([]string{"volume", "create", "--driver", "local"}, labels,
		[]string{"--opt", "type=ext4", "--opt", "device=" + device, "--opt", "o=nosuid,nodev,noatime", shared(id)})
	if _, err := d.docker(ctx, args...); err != nil {
		return fmt.Errorf("make the task's disk: %w", err)
	}
	return nil
}

// claimSpace makes a disk file if the machine can spare its full size. The file
// takes up space only as it fills, so what the other files may still grow by is
// counted as gone. Otherwise a few sandboxes together could fill the machine.
func (d *Docker) claimSpace(file string, size int64) error {
	d.disks.Lock()
	defer d.disks.Unlock()
	dir := filepath.Dir(file)
	free, err := d.Free(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue // just removed
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			free -= max(0, info.Size()-int64(st.Blocks)*512)
		}
	}
	const spare = 2 << 30 // for the machine itself
	if free < size+spare {
		return fmt.Errorf("not enough disk space: %d GB can be used, and this sandbox needs %d", max(0, free-spare)>>30, size>>30)
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(f.Truncate(size), f.Close())
}

func freeSpace(dir string) (int64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return 0, err
	}
	return int64(fs.Bavail) * int64(fs.Bsize), nil
}

// Wait returns when the sandbox has stopped, with its exit code.
func (d *Docker) Wait(ctx context.Context, id string) (int, error) {
	out, err := d.docker(ctx, "wait", sandboxName(id))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(out)
}

// Logs copies what a task's sandbox or gateway prints, until it stops.
func (d *Docker) Logs(ctx context.Context, id string, fromGateway bool, since time.Time, w io.Writer) error {
	name := sandboxName(id)
	if fromGateway {
		name = gatewayName(id)
	}
	args := []string{"logs", "--follow"}
	if !since.IsZero() {
		args = append(args, "--since", since.UTC().Format(time.RFC3339Nano))
	}
	return d.Run(ctx, nil, w, "docker", append(args, name)...)
}

// Send passes a message, or the order to finish, into a sandbox.
func (d *Docker) Send(ctx context.Context, id, text string, finish bool) error {
	args := []string{"exec", "--interactive", sandboxName(id), "curfew", "deliver"}
	if finish {
		args = append(args, "--finish")
	}
	return d.Run(ctx, strings.NewReader(text), io.Discard, "docker", args...)
}

// Destroy removes everything that belongs to a task. It is safe to repeat, and
// it reports success only after looking again and finding nothing.
func (d *Docker) Destroy(ctx context.Context, id string) error {
	if !task.ValidID(id) {
		return errors.New("bad task ID")
	}
	filter := "label=" + taskLabel + "=" + id
	kinds := []struct{ list, remove []string }{
		{[]string{"ps", "--all", "--quiet", "--filter", filter}, []string{"rm", "--force"}},
		{[]string{"network", "ls", "--quiet", "--filter", filter}, []string{"network", "rm"}},
		{[]string{"volume", "ls", "--quiet", "--filter", filter}, []string{"volume", "rm"}},
	}
	var errs []error
	for _, k := range kinds {
		found, err := d.docker(ctx, k.list...)
		if err == nil && found != "" {
			_, err = d.docker(ctx, append(slices.Clone(k.remove), strings.Fields(found)...)...)
		}
		errs = append(errs, err)
	}
	if file := d.disk(id); exists(file) {
		var devs bytes.Buffer
		err := d.Run(ctx, nil, &devs, "losetup", "--associated", file)
		for line := range strings.Lines(devs.String()) {
			if dev, _, ok := strings.Cut(line, ":"); ok {
				err = errors.Join(err, d.Run(ctx, nil, io.Discard, "losetup", "--detach", dev))
			}
		}
		if err == nil { // while a device still uses it, removing the file would only hide the space
			err = os.Remove(file)
		}
		errs = append(errs, err)
	}
	errs = append(errs, os.RemoveAll(d.runDir(id)))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	for _, k := range kinds {
		if left, err := d.docker(ctx, k.list...); err != nil || left != "" {
			return errors.Join(err, fmt.Errorf("something of task %s is still there", id))
		}
	}
	return nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// List names every task that has anything left on this machine.
func (d *Docker) List(ctx context.Context) ([]string, error) {
	found := map[string]bool{}
	format := `{{.Label "` + taskLabel + `"}}`
	for _, args := range [][]string{{"ps", "--all"}, {"network", "ls"}, {"volume", "ls"}} {
		out, err := d.docker(ctx, append(args, "--filter", "label="+taskLabel, "--format", format)...)
		if err != nil {
			return nil, err
		}
		for _, id := range strings.Fields(out) {
			found[id] = true
		}
	}
	for dir, suffix := range map[string]string{filepath.Dir(d.disk("x")): ".img", filepath.Dir(d.runDir("x")): ""} {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, e := range entries {
			found[strings.TrimSuffix(e.Name(), suffix)] = true
		}
	}
	var ids []string
	for id := range found {
		if task.ValidID(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// Overdue names the tasks whose containers are past their end time. It reads
// only Docker's labels, so it works when the keeper and its records do not.
func (d *Docker) Overdue(ctx context.Context, now time.Time) ([]string, error) {
	out, err := d.docker(ctx, "ps", "--all", "--filter", "label="+taskLabel, "--format", `{{.Label "`+taskLabel+`"}} {{.Label "`+endLabel+`"}}`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) == 0 || !task.ValidID(f[0]) || slices.Contains(ids, f[0]) {
			continue
		}
		var end int64
		if len(f) == 2 {
			end, _ = strconv.ParseInt(f[1], 10, 64)
		}
		// One without a readable end time counts as overdue.
		if now.Unix() >= end {
			ids = append(ids, f[0])
		}
	}
	return ids, nil
}
