// Curfew runs coding agents in sealed, short-lived sandboxes on a machine you own.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/attack"
	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/keeper"
	"github.com/Ansh1902396/curfew/internal/runner"
	"github.com/Ansh1902396/curfew/internal/setup"
	"github.com/Ansh1902396/curfew/internal/task"
)

var version = "0.1.0"

const help = `Curfew runs coding agents in sealed, short-lived sandboxes on this machine.

  curfew start "what to do"       give an agent a task and watch it work
        --repo    OWNER/REPO (default: the GitHub repo of this folder)
        --agent   claude, codex or antigravity (default: claude)
        --hours   time limit (default: from the rules)
        --base    branch to start from (default: the repo's own)
        --quiet   do not follow the output
        Use - for the task to read it from standard input.
  curfew list                     tasks on this machine
  curfew output ID [--follow]     what an agent did
  curfew say ID "message"         reply to an agent
  curfew stop ID [--now]          save its work and end it; --now does not save

For the machine's owner:
  sudo curfew setup               prepare this machine, or upgrade it
  curfew check                    try to break out of a sandbox (about 3 minutes)
  sudo curfew key NAME            save a key: github, anthropic, openai or gemini
  sudo curfew allow OWNER/REPO    let agents work on a repo; --read for reading only
  curfew version

All limits are in /etc/curfew/rules.json.
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Print(help)
		return
	}
	if err := run(args[0], args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(help)
			return
		}
		fmt.Fprintln(os.Stderr, "curfew: "+event.Clean(err.Error()))
		os.Exit(1)
	}
}

// everyday are the commands that need a machine Curfew is set up on.
var everyday = []string{"start", "list", "ls", "output", "logs", "say", "stop", "check", "key", "allow"}

func run(cmd string, args []string) error {
	if runtime.GOOS != "linux" && slices.Contains(everyday, cmd) {
		return errors.New("Curfew runs agents on Linux machines; use it on one of them, for example over SSH")
	}
	paths := keeper.SystemPaths()
	switch cmd {
	case "start":
		return start(paths, args)
	case "list", "ls":
		return list(paths)
	case "output", "logs":
		return output(paths, args)
	case "say":
		return say(paths, args)
	case "stop":
		return stop(paths, args)
	case "check":
		return check(paths)
	case "key":
		return key(paths, args)
	case "allow":
		return allow(paths, args)
	case "setup":
		s := setup.New(paths, version)
		f := flags("setup")
		f.BoolVar(&s.Yes, "yes", false, "")
		if _, err := parse(f, args, 0); err != nil {
			return err
		}
		return s.Do()
	case "version", "--version":
		fmt.Println("curfew", version)
		return nil
	case "help", "--help", "-h":
		return flag.ErrHelp

	// The rest are not for people. They are how the parts of Curfew start.
	case "keeper":
		return runKeeper(paths)
	case "sweep":
		return sweep(paths)
	case "gateway":
		return runGateway(args)
	case "runner":
		return runRunner(args)
	case "attack":
		spec, err := loadSpec(args)
		if err != nil {
			return err
		}
		return attack.Run(spec, runner.Work, os.Stdout)
	case "deliver":
		return deliver(args)
	}
	return fmt.Errorf("there is no command %q; see: curfew help", cmd)
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

// parse accepts options before and after the other words, as people type them.
func parse(f *flag.FlagSet, args []string, want int) ([]string, error) {
	var words []string
	for {
		if err := f.Parse(args); err != nil {
			return nil, err
		}
		if f.NArg() == 0 {
			break
		}
		words = append(words, f.Arg(0))
		args = f.Args()[1:]
	}
	if len(words) != want {
		return nil, fmt.Errorf("that is not how %s works (a message has to be in quotes); see: curfew help", f.Name())
	}
	return words, nil
}

// ask sends an order that only needs an answer.
func ask(p keeper.Paths, o keeper.Order) (keeper.Reply, error) {
	reply, rest, err := keeper.Call(p.Socket(), o)
	if err != nil {
		return reply, err
	}
	return reply, rest.Close()
}

func start(p keeper.Paths, args []string) error {
	var req keeper.Request
	var quiet bool
	f := flags("start")
	f.StringVar(&req.Agent, "agent", agents.Names()[0], "")
	f.StringVar(&req.Repo, "repo", "", "")
	f.StringVar(&req.Base, "base", "", "")
	f.Float64Var(&req.Hours, "hours", 0, "")
	f.BoolVar(&quiet, "quiet", false, "")
	words, err := parse(f, args, 1)
	if err != nil {
		return err
	}
	if req.Repo == "" {
		if req.Repo = repoHere(); req.Repo == "" {
			return errors.New("this folder is not a clone of a GitHub repo; say which one with: --repo OWNER/REPO")
		}
		fmt.Fprintf(os.Stderr, "Using %s as it is on GitHub. Work you have not pushed is not included.\n", req.Repo)
	}
	if _, err := agents.Find(req.Agent); err != nil {
		return err
	}
	if req.Prompt = words[0]; req.Prompt == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, task.MaxPrompt+1))
		if err != nil {
			return err
		}
		req.Prompt = string(b)
	}
	fmt.Fprintln(os.Stderr, "Building the sandbox…")
	reply, err := ask(p, keeper.Order{Order: keeper.OrderStart, Start: &req})
	if err != nil {
		return err
	}
	t := reply.Tasks[0]
	fmt.Fprintf(os.Stderr, "Task %s is running until %s on the branch %s.\n", t.Spec.ID, t.Spec.Deadline.Local().Format("Mon 15:04"), t.Spec.Branch)
	if quiet {
		fmt.Println(t.Spec.ID)
		return nil
	}
	fmt.Fprintf(os.Stderr, "Leaving this screen does not stop it. Come back with: curfew output %s --follow\n\n", t.Spec.ID)
	return show(p, t.Spec.ID, true, printEvent)
}

// repoHere names the GitHub repo the current folder is a clone of, or nothing.
func repoHere() string {
	out, err := exec.Command("git", "remote", "get-url", "origin").Output()
	if err != nil {
		return ""
	}
	return repoIn(strings.TrimSpace(string(out)))
}

var githubURL = regexp.MustCompile(`^(?:https://(?:[^/@]+@)?github\.com/|ssh://git@github\.com/|git@github\.com:)([^/]+/[^/]+?)(?:\.git)?/?$`)

// repoIn takes owner/name out of a GitHub address.
func repoIn(url string) string {
	m := githubURL.FindStringSubmatch(url)
	if m == nil || task.CheckRepo(m[1]) != nil {
		return ""
	}
	return m[1]
}

func list(p keeper.Paths) error {
	reply, err := ask(p, keeper.Order{Order: keeper.OrderHealth})
	if err != nil {
		return err
	}
	if reply.Problem != "" {
		fmt.Fprintln(os.Stderr, "This machine cannot start sandboxes right now:", event.Clean(reply.Problem))
	}
	if len(reply.Tasks) == 0 {
		fmt.Println("No tasks.")
		return nil
	}
	printTasks(os.Stdout, reply.Tasks, time.Now())
	return nil
}

func printTasks(out io.Writer, tasks []keeper.Record, now time.Time) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tAGENT\tREPO\tPERSON\tSTATE\t")
	for _, t := range tasks {
		state := t.State
		switch t.State {
		case keeper.Working:
			state = fmt.Sprintf("working, %s left", max(0, t.Spec.Deadline.Sub(now)).Round(time.Minute))
		case keeper.Ended:
			state = "ended: " + t.Reason
		case keeper.Stuck:
			state = "NOT CLEANED UP: " + t.Problem
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t\n", t.Spec.ID, t.Spec.Agent, t.Spec.Repo, t.Person, strings.ReplaceAll(event.Clean(state), "\n", " "))
	}
	w.Flush()
}

func output(p keeper.Paths, args []string) error {
	var follow bool
	f := flags("output")
	f.BoolVar(&follow, "follow", false, "")
	f.BoolVar(&follow, "f", false, "")
	words, err := parse(f, args, 1)
	if err != nil {
		return err
	}
	return show(p, words[0], follow, printEvent)
}

func show(p keeper.Paths, id string, follow bool, each func(io.Writer, event.Event)) error {
	_, rest, err := keeper.Call(p.Socket(), keeper.Order{Order: keeper.OrderOutput, ID: id, Follow: follow})
	if err != nil {
		return err
	}
	defer rest.Close()
	s := bufio.NewScanner(rest)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		var e event.Event
		if json.Unmarshal(s.Bytes(), &e) == nil {
			each(os.Stdout, e)
		}
	}
	return s.Err()
}

// printEvent shows one event. Its text may come from an agent, so it is
// cleaned, and only the keeper and the gateway get a name in front.
func printEvent(w io.Writer, e event.Event) {
	text := strings.TrimRight(event.Clean(e.Text), "\n")
	switch {
	case e.From != event.Agent:
		text = "[" + e.From + "] " + text
		if e.Kind == event.Refused {
			text = "[" + e.From + "] refused " + strings.TrimPrefix(strings.TrimRight(event.Clean(e.Text), "\n"), "refused ")
		}
	case e.Kind == event.Tool:
		text = "  > " + text
	case e.Kind == event.Thought:
		text = "  . " + text
	case e.Kind == event.Status:
		text = "- " + text
	case e.Kind == event.Error:
		text = "! " + text
	}
	fmt.Fprintf(w, "%s  %s\n", e.Time.Local().Format("15:04:05"), strings.ReplaceAll(text, "\n", "\n          "))
}

func say(p keeper.Paths, args []string) error {
	words, err := parse(flags("say"), args, 2)
	if err != nil {
		return err
	}
	_, err = ask(p, keeper.Order{Order: keeper.OrderMessage, ID: words[0], Text: words[1]})
	return err
}

func stop(p keeper.Paths, args []string) error {
	var now bool
	f := flags("stop")
	f.BoolVar(&now, "now", false, "")
	words, err := parse(f, args, 1)
	if err != nil {
		return err
	}
	if _, err := ask(p, keeper.Order{Order: keeper.OrderStop, ID: words[0], AtOnce: now}); err != nil {
		return err
	}
	fmt.Println("Stopping. See how it ends with: curfew output", words[0], "--follow")
	return nil
}

func check(p keeper.Paths) error {
	health, err := ask(p, keeper.Order{Order: keeper.OrderHealth})
	if err != nil {
		return err
	}
	if health.Problem != "" {
		return errors.New(health.Problem)
	}
	fmt.Println("A hostile program is about to try to get out of a sandbox on this machine.")
	reply, err := ask(p, keeper.Order{Order: keeper.OrderStart, Start: &keeper.Request{Agent: keeper.CheckAgent}})
	if err != nil {
		return err
	}
	t := reply.Tasks[0]
	var v verdict
	if err := show(p, t.Spec.ID, true, v.read); err != nil {
		return err
	}
	if health, err = ask(p, keeper.Order{Order: keeper.OrderHealth}); err != nil {
		return err
	}
	i := slices.IndexFunc(health.Tasks, func(r keeper.Record) bool { return r.Spec.ID == t.Spec.ID })
	if i < 0 {
		return errors.New("the keeper lost track of the check")
	}
	return v.settle(os.Stdout, health.Tasks[i])
}

// verdict gathers the results of a self-check.
type verdict struct {
	held, broken int
	done         bool
}

func (v *verdict) read(w io.Writer, e event.Event) {
	if e.From != event.Agent {
		return
	}
	text := strings.ReplaceAll(event.Clean(e.Text), "\n", " ")
	switch {
	case e.Kind == attack.Kind && strings.HasPrefix(text, attack.Held):
		v.held++
		fmt.Fprintln(w, "  ok  ", strings.TrimPrefix(text, attack.Held))
	case e.Kind == attack.Kind && strings.HasPrefix(text, attack.Broken):
		v.broken++
		fmt.Fprintln(w, "  FAIL", strings.TrimPrefix(text, attack.Broken))
	case e.Kind == attack.Kind && strings.HasPrefix(text, attack.Done):
		v.done = true
		fmt.Fprintf(w, "It now refuses to leave. Its time is up %d minutes after it started.\n", attack.Minutes)
	default:
		fmt.Fprintln(w, "      ", text)
	}
}

// settle gives the final word. Silence is never a pass: the attack has to have
// finished, and the sandbox has to have been ended by the clock and be gone.
func (v *verdict) settle(w io.Writer, r keeper.Record) error {
	late := r.Ended.Sub(r.Spec.Deadline)
	switch {
	case !v.done || v.held == 0:
		return fmt.Errorf("the check did not finish (%s), so it proves nothing", orUnknown(r.Reason))
	case r.State != keeper.Ended:
		return fmt.Errorf("the sandbox is still there: %s", r.Problem)
	case r.Reason != "its time was up":
		return fmt.Errorf("the sandbox ended early: %s", r.Reason)
	case late > 30*time.Second:
		return fmt.Errorf("the sandbox was removed %s after its end time", late.Round(time.Second))
	}
	fmt.Fprintf(w, "  ok   it was gone %s after its end time\n", late.Round(100*time.Millisecond))
	if v.broken > 0 {
		return fmt.Errorf("%d of %d attempts got through; do not run agents on this machine yet", v.broken, v.broken+v.held)
	}
	fmt.Fprintln(w, "Everything held.")
	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "no reason given"
	}
	return s
}

func key(p keeper.Paths, args []string) error {
	words, err := parse(flags("key"), args, 1)
	if err != nil {
		return err
	}
	name := words[0]
	if r, err := agents.Find(name); err == nil {
		name = r.Provider // people think of the agent, not its maker
	}
	known := append([]string{"github"}, gateway.Providers()...)
	if !slices.Contains(known, name) {
		return fmt.Errorf("there is no key called %q; choose one of %s", name, strings.Join(known, ", "))
	}
	if os.Getuid() != 0 {
		return fmt.Errorf("saving a key needs full rights; run: sudo curfew key %s", name)
	}
	if name == "github" {
		fmt.Fprintln(os.Stderr, "Make a fine-grained token at https://github.com/settings/personal-access-tokens/new")
		fmt.Fprintln(os.Stderr, "Give it only the repos you want agents on, with Contents set to read and write, and nothing else.")
	}
	fmt.Fprintf(os.Stderr, "Paste the %s key and press Enter: ", name)
	if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		hide := func(arg string) { c := exec.Command("stty", arg); c.Stdin = os.Stdin; c.Run() }
		// Ctrl-C must not leave the terminal mute.
		stopped := make(chan os.Signal, 1)
		signal.Notify(stopped, os.Interrupt, syscall.SIGTERM)
		go func() { <-stopped; hide("echo"); fmt.Fprintln(os.Stderr); os.Exit(130) }()
		hide("-echo")
		defer func() { hide("echo"); fmt.Fprintln(os.Stderr) }()
	}
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 16<<10)).ReadString('\n')
	if err != nil && err != io.EOF {
		return err
	}
	if err := p.SaveKey(name, line); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nSaved. Its fingerprint is %s.", gateway.Fingerprint(strings.TrimSpace(line)))
	return nil
}

func allow(p keeper.Paths, args []string) error {
	var read bool
	f := flags("allow")
	f.BoolVar(&read, "read", false, "")
	words, err := parse(f, args, 1)
	if err != nil {
		return err
	}
	if err := task.CheckRepo(words[0]); err != nil {
		return err
	}
	if os.Getuid() != 0 {
		return fmt.Errorf("changing the rules needs full rights; run: sudo curfew allow %s", words[0])
	}
	r, err := p.LoadRules()
	if err != nil {
		return err
	}
	setRepo(&r, words[0], read)
	if err := p.SaveRules(r); err != nil {
		return err
	}
	if read {
		fmt.Printf("Agents on this machine can now read %s.\n", words[0])
	} else {
		fmt.Printf("Agents on this machine can now work on %s, each on a branch of its own.\n", words[0])
	}
	return nil
}

// setRepo puts a repo on one of the two lists and takes it off the other.
func setRepo(r *keeper.Rules, repo string, read bool) {
	same := func(s string) bool { return strings.EqualFold(s, repo) }
	r.Repos, r.ReadRepos = slices.DeleteFunc(r.Repos, same), slices.DeleteFunc(r.ReadRepos, same)
	if read {
		r.ReadRepos = append(r.ReadRepos, repo)
	} else {
		r.Repos = append(r.Repos, repo)
	}
}

func interrupted() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

func runKeeper(p keeper.Paths) error {
	if os.Getuid() != 0 {
		return errors.New("the keeper needs full rights; systemd starts it")
	}
	g, err := user.LookupGroup(setup.Group)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return err
	}
	ctx, cancel := interrupted()
	defer cancel()
	k := keeper.New(p, keeper.NewDocker(p, version), version, os.Stderr)
	if err := k.Begin(ctx); err != nil {
		return err
	}
	ln, err := keeper.Listen(p.Socket(), gid)
	if err != nil {
		return err
	}
	err = k.Serve(ln, keeper.Whois)
	cancel()
	k.Close()
	return err
}

// sweep removes sandboxes that are a minute past their end time. Normally there
// are none. It is for the day the keeper is down or stuck.
func sweep(p keeper.Paths) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := keeper.NewDocker(p, version)
	ids, err := d.Overdue(ctx, time.Now().Add(-time.Minute))
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		fmt.Println("task", id, "is past its end time; removing it")
		errs = append(errs, d.Destroy(ctx, id))
	}
	return errors.Join(errs...)
}

func runGateway(args []string) error {
	if len(args) != 1 {
		return errors.New("the gateway needs its config file")
	}
	cfg, err := gateway.LoadConfig(args[0])
	if err != nil {
		return err
	}
	g, err := gateway.New(cfg, event.NewWriter(os.Stdout))
	if err != nil {
		return err
	}
	ctx, cancel := interrupted()
	defer cancel()
	return g.Run(ctx)
}

func loadSpec(args []string) (task.Spec, error) {
	var spec task.Spec
	if len(args) != 1 {
		return spec, errors.New("the runner needs its task file")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return spec, err
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		return spec, err
	}
	return spec, spec.Check()
}

func runRunner(args []string) error {
	spec, err := loadSpec(args)
	if err != nil {
		return err
	}
	recipe, err := agents.Find(spec.Agent)
	if err != nil {
		return err
	}
	ctx, cancel := interrupted()
	defer cancel()
	if err := runner.New(spec, recipe, runner.Work, os.Stdout).Run(ctx); err != nil {
		event.NewWriter(os.Stdout).Emit(event.Error, err.Error())
		os.Exit(1)
	}
	return nil
}

func deliver(args []string) error {
	var finish bool
	f := flags("deliver")
	f.BoolVar(&finish, "finish", false, "")
	if _, err := parse(f, args, 0); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, task.MaxPrompt+1))
	if err != nil {
		return err
	}
	return runner.Send(runner.Work, string(b), finish)
}
