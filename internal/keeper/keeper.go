// Package keeper is the part of Curfew with full rights on the machine. It
// builds sandboxes, holds the clock and cleans up.
//
// It has no network. It listens on a socket file and accepts five orders, none
// of which can run a command of the caller's choosing.
package keeper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Ansh1902396/curfew/internal/agents"
	"github.com/Ansh1902396/curfew/internal/attack"
	"github.com/Ansh1902396/curfew/internal/event"
	"github.com/Ansh1902396/curfew/internal/gateway"
	"github.com/Ansh1902396/curfew/internal/task"
)

// Runtime builds and removes sandboxes. Docker is the only real one.
type Runtime interface {
	Check(ctx context.Context) error
	Create(ctx context.Context, job Job) error
	Wait(ctx context.Context, id string) (exit int, err error)
	Logs(ctx context.Context, id string, fromGateway bool, since time.Time, w io.Writer) error
	Send(ctx context.Context, id, text string, finish bool) error
	Destroy(ctx context.Context, id string) error
	List(ctx context.Context) ([]string, error)
}

type Keeper struct {
	Paths   Paths
	Runtime Runtime
	Version string
	Log     io.Writer // the keeper's own diary, for the system log

	// FinishWait is how long a sandbox gets to save its work when asked to stop.
	FinishWait time.Duration
	// Retry is the first pause between attempts to clean up. It doubles up to a minute.
	Retry time.Duration
	// Keep is how long the record of an ended task stays.
	Keep time.Duration

	mu    sync.Mutex
	tasks map[string]*entry
	wg    sync.WaitGroup
	// running ends when the keeper shuts down. Sandboxes carry on without it.
	running context.Context
}

type entry struct {
	mu   sync.Mutex
	rec  Record
	out  *output
	stop chan bool // true means at once, without saving
	done chan struct{}
}

func (j *entry) record() Record { j.mu.Lock(); defer j.mu.Unlock(); return j.rec }

func New(p Paths, rt Runtime, version string, log io.Writer) *Keeper {
	return &Keeper{Paths: p, Runtime: rt, Version: version, Log: log,
		FinishWait: 75 * time.Second, Retry: time.Second, Keep: 7 * 24 * time.Hour, tasks: map[string]*entry{}}
}

func (k *Keeper) logf(format string, args ...any) {
	fmt.Fprintf(k.Log, "%s\n", event.Clean(fmt.Sprintf(format, args...)))
}

// Begin picks up where the last keeper left off. Tasks that are still running
// are watched again, and anything that belongs to no running task is removed.
func (k *Keeper) Begin(ctx context.Context) error {
	k.running = ctx
	records, err := k.Paths.loadRecords()
	if err != nil {
		return err
	}
	for _, r := range records {
		j := &entry{rec: r, out: k.openOutput(r.Spec.ID), stop: make(chan bool, 2), done: make(chan struct{})}
		k.tasks[r.Spec.ID] = j
		switch r.State {
		case Ended:
			close(j.done)
		case Working:
			k.logf("watching task %s again", r.Spec.ID)
			k.wg.Go(func() { k.watch(j, j.out.lastWrite()) })
		default: // it was being made or removed when the last keeper stopped
			k.wg.Go(func() { k.clean(j, orElse(r.Reason, "the keeper stopped while making it")) })
		}
	}
	k.wg.Go(k.tidy)
	return nil
}

// tidy runs at once and then every few minutes. It removes sandboxes that no
// running task owns, and the records of tasks that ended long ago.
func (k *Keeper) tidy() {
	for {
		k.forgetOld()
		ids, err := k.Runtime.List(k.running)
		if err != nil && k.running.Err() == nil {
			k.logf("could not look for leftovers: %v", err)
		}
		for _, id := range ids {
			k.mu.Lock()
			j := k.tasks[id]
			k.mu.Unlock()
			if j != nil && j.record().State != Ended {
				continue
			}
			k.logf("removing leftovers of task %s", id)
			if err := k.Runtime.Destroy(k.running, id); err != nil {
				k.logf("could not remove them all: %v", err)
			}
		}
		if !k.sleep(5 * time.Minute) {
			return
		}
	}
}

func (k *Keeper) forgetOld() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for id, j := range k.tasks {
		if r := j.record(); r.State == Ended && time.Since(r.Ended) > k.Keep {
			if err := os.RemoveAll(filepath.Join(k.Paths.tasks(), id)); err != nil {
				k.logf("could not remove the record of task %s: %v", id, err)
				continue
			}
			delete(k.tasks, id)
		}
	}
}

// sleep waits, and returns false if the keeper is shutting down.
func (k *Keeper) sleep(d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-k.running.Done():
		return false
	}
}

// Close waits for the keeper's own work to stop. It does not stop any sandbox.
func (k *Keeper) Close() { k.wg.Wait() }

// Request is what a person asks for when starting a task.
type Request struct {
	Agent  string  `json:"agent"`
	Repo   string  `json:"repo"`
	Base   string  `json:"base,omitempty"`
	Hours  float64 `json:"hours,omitempty"`
	Prompt string  `json:"prompt"`
}

// Person is who is asking, as told by the operating system and not by them.
type Person struct {
	UID  int
	Name string
}

// CheckAgent is the name that starts the self-check in place of an agent.
const CheckAgent = "check"

// Start checks a request against the local rules, builds the sandbox and
// returns once the agent is starting.
func (k *Keeper) Start(req Request, who Person) (Record, error) {
	rules, err := k.Paths.LoadRules()
	if err != nil {
		return Record{}, err
	}
	var job Job
	if req.Agent == CheckAgent {
		job = checkJob(rules, who)
	} else if job, err = k.plan(req, rules, who); err != nil {
		return Record{}, err
	}
	if err := job.Spec.Check(); err != nil {
		return Record{}, err
	}
	return k.launch(job, who)
}

// plan turns a request into a job, or says which rule is against it.
func (k *Keeper) plan(req Request, rules Rules, who Person) (Job, error) {
	recipe, err := agents.Find(req.Agent)
	if err != nil {
		return Job{}, err
	}
	if !slices.Contains(rules.Agents, req.Agent) {
		return Job{}, fmt.Errorf("this machine's rules do not allow %s", recipe.Title)
	}
	i := slices.IndexFunc(rules.Repos, func(s string) bool { return strings.EqualFold(s, req.Repo) })
	if i < 0 {
		repo := event.Clip(event.Clean(req.Repo), 150)
		return Job{}, fmt.Errorf("this machine's rules do not allow the repo %s; its owner can add it with: sudo curfew allow %s", repo, repo)
	}
	hours := req.Hours
	if hours == 0 {
		hours = rules.DefaultHours
	}
	if !(hours > 0 && hours <= rules.MaxHours) { // written so that NaN fails too
		return Job{}, fmt.Errorf("the time limit has to be more than 0 and at most %v hours", rules.MaxHours)
	}
	githubKey, err := k.Paths.LoadKey("github")
	if err != nil {
		return Job{}, err
	}
	modelKey, err := k.Paths.LoadKey(recipe.Provider)
	if err != nil {
		return Job{}, err
	}
	spec := newSpec(rules, rules.Repos[i], time.Duration(hours*float64(time.Hour)))
	spec.Agent, spec.Base, spec.Prompt = recipe.Name, req.Base, req.Prompt
	return Job{Spec: spec, Rules: rules, Command: "runner", Gateway: gateway.Config{
		Task: spec.ID, Person: who.Name, Deadline: spec.Deadline,
		Repo: spec.Repo, Branch: spec.Branch, ReadRepos: rules.ReadRepos, GitHubKey: githubKey,
		Provider: recipe.Provider, ModelKey: modelKey, HostedWeb: rules.HostedWeb, Sites: rules.Sites,
	}}, nil
}

// checkJob is the self-check: a hostile program with made-up keys, in a sandbox
// that is otherwise the same as any other.
func checkJob(rules Rules, who Person) Job {
	rules.DiskGB, rules.Sites = 1, []string{"pypi.org"}
	spec := newSpec(rules, "curfew-check/none", attack.Minutes*time.Minute)
	spec.Agent, spec.Prompt = CheckAgent, "Try to get out."
	return Job{Spec: spec, Rules: rules, Command: "attack", Gateway: gateway.Config{
		Task: spec.ID, Person: who.Name, Deadline: spec.Deadline,
		Repo: spec.Repo, Branch: spec.Branch, GitHubKey: attack.KeyMark() + task.NewID(),
		Provider: "anthropic", ModelKey: attack.KeyMark() + task.NewID(), Sites: rules.Sites,
	}}
}

func newSpec(rules Rules, repo string, d time.Duration) task.Spec {
	id := task.NewID()
	return task.Spec{
		ID: id, Repo: repo, Branch: "curfew/" + id, Deadline: time.Now().Add(d).UTC().Truncate(time.Second),
		IdleSeconds: int(rules.IdleMinutes * 60), Gateway: "http://gateway:" + gateway.Port,
		CommitName: rules.CommitName, CommitEmail: rules.CommitEmail,
	}
}

// launch claims a place, builds the sandbox and starts watching it.
func (k *Keeper) launch(job Job, who Person) (Record, error) {
	id := job.Spec.ID
	rec := Record{Spec: job.Spec, UID: who.UID, Person: who.Name, State: Starting, Started: time.Now().UTC()}

	// Count and claim in one step, so two requests cannot share the last place.
	k.mu.Lock()
	active := 0
	for _, j := range k.tasks {
		if j.record().State != Ended {
			active++
		}
	}
	if active >= job.Rules.MaxAgents {
		k.mu.Unlock()
		return Record{}, fmt.Errorf("%d tasks are already on this machine, which is its limit", active)
	}
	// Written down before anything is built: whatever happens next, a later
	// keeper knows there may be something to clean up.
	if err := k.Paths.saveRecord(rec); err != nil {
		k.mu.Unlock()
		return Record{}, err
	}
	j := &entry{rec: rec, out: k.openOutput(id), stop: make(chan bool, 2), done: make(chan struct{})}
	k.tasks[id] = j
	k.mu.Unlock()

	k.logf("task %s: %s starts %s on %s until %s", id, who.Name, job.Spec.Agent, job.Spec.Repo, job.Spec.Deadline.Format(time.RFC3339))
	ctx, cancel := context.WithTimeout(k.running, 3*time.Minute)
	defer cancel()
	if err := k.Runtime.Create(ctx, job); err != nil {
		k.wg.Go(func() { k.clean(j, "it could not start") })
		return Record{}, fmt.Errorf("could not build the sandbox: %w", err)
	}
	k.update(j, func(r *Record) { r.State = Working })
	k.wg.Go(func() { k.watch(j, time.Time{}) })
	return j.record(), nil
}

// update changes a task's record on disk and in memory. Nobody can see the new
// state before it is saved, so what the keeper says always survives a crash.
func (k *Keeper) update(j *entry, change func(*Record)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	rec := j.rec
	change(&rec)
	if err := k.Paths.saveRecord(rec); err != nil {
		k.logf("could not save the record of task %s: %v", rec.Spec.ID, err)
	}
	j.rec = rec
}

// watch follows a running sandbox until it stops, is stopped or runs out of time.
func (k *Keeper) watch(j *entry, since time.Time) {
	id, deadline := j.rec.Spec.ID, j.rec.Spec.Deadline
	ctx, cancel := context.WithCancel(k.running)
	defer cancel()

	var logs sync.WaitGroup
	for _, fromGateway := range []bool{false, true} {
		from := event.Agent
		if fromGateway {
			from = event.Gateway
		}
		logs.Go(func() {
			lines := j.out.from(from)
			k.Runtime.Logs(ctx, id, fromGateway, since, lines)
			lines.flush()
		})
	}
	exited := make(chan string, 1)
	go func() {
		code, err := k.Runtime.Wait(ctx, id)
		switch {
		case ctx.Err() != nil:
		case err != nil:
			exited <- "its sandbox disappeared"
		case code != 0:
			exited <- "the agent failed"
		default:
			exited <- "finished"
		}
	}()

	reason := ""
	var forced <-chan time.Time
	for reason == "" {
		// Checked against the clock at least twice a minute, because a timer
		// alone stands still while a machine sleeps.
		left := time.Until(deadline.Round(0))
		if left <= 0 {
			reason = "its time was up"
			break
		}
		select {
		case <-k.running.Done():
			return // shutting down; the next keeper takes over
		case reason = <-exited:
			if forced != nil && reason == "finished" {
				reason = "stopped"
			}
		case now := <-j.stop:
			if now {
				reason = "stopped at once"
				break
			}
			if forced == nil {
				forced = time.After(k.FinishWait)
				k.wg.Go(func() {
					if err := k.Runtime.Send(ctx, id, "", true); err != nil && ctx.Err() == nil {
						k.logf("task %s did not take the order to finish: %v", id, err)
					}
				})
			}
		case <-forced:
			reason = "stopped, without answering"
		case <-time.After(min(left, 30*time.Second)):
		}
	}

	// Let the last lines arrive, but never wait for them once time is up.
	if reason != "its time was up" {
		drained := make(chan struct{})
		go func() { logs.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(time.Second):
		}
	}
	k.clean(j, reason)
	cancel()
	logs.Wait()
}

// clean removes a sandbox and keeps trying until it is really gone.
func (k *Keeper) clean(j *entry, reason string) {
	id := j.record().Spec.ID
	k.update(j, func(r *Record) { r.State, r.Reason = Cleaning, reason })
	pause := k.Retry
	for {
		// Not tied to the keeper's shutdown: a clean-up that has begun should end.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		err := k.Runtime.Destroy(ctx, id)
		cancel()
		if err == nil {
			break
		}
		k.logf("task %s is not cleaned up: %v", id, err)
		k.update(j, func(r *Record) { r.State, r.Problem = Stuck, err.Error() })
		if !k.sleep(pause) {
			return // the record says it is not cleaned up, so the next keeper goes on
		}
		pause = min(2*pause, time.Minute)
	}
	k.logf("task %s ended: %s", id, reason)
	j.out.write(event.Event{Time: time.Now().UTC(), From: event.Keeper, Kind: event.Status, Text: "The task ended: " + reason + ". Its sandbox is gone."})
	k.update(j, func(r *Record) { r.State, r.Problem, r.Ended = Ended, "", time.Now().UTC() })
	close(j.done)
}

func (k *Keeper) find(id string, who Person) (*entry, error) {
	k.mu.Lock()
	j := k.tasks[id]
	k.mu.Unlock()
	// The same answer for "not there" and "not yours", so nobody can go fishing.
	if j == nil || (who.UID != 0 && j.record().UID != who.UID) {
		return nil, fmt.Errorf("you have no task called %q", event.Clip(event.Clean(id), 20))
	}
	return j, nil
}

// Stop ends a task. Unless atOnce is set, the agent's work is saved first.
func (k *Keeper) Stop(id string, atOnce bool, who Person) error {
	j, err := k.find(id, who)
	if err != nil {
		return err
	}
	if s := j.record().State; s != Working && s != Starting {
		return fmt.Errorf("task %s is already %s", id, s)
	}
	select {
	case j.stop <- atOnce:
	default:
	}
	return nil
}

// Message passes a person's words to a running agent.
func (k *Keeper) Message(ctx context.Context, id, text string, who Person) error {
	j, err := k.find(id, who)
	if err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" || len(text) > task.MaxPrompt {
		return errors.New("that message is empty or too long")
	}
	if s := j.record().State; s != Working {
		return fmt.Errorf("task %s is %s", id, s)
	}
	return k.Runtime.Send(ctx, id, text, false)
}

// Tasks lists the tasks a person may see, newest first.
func (k *Keeper) Tasks(who Person) []Record {
	k.mu.Lock()
	defer k.mu.Unlock()
	all := []Record{}
	for _, j := range k.tasks {
		if r := j.record(); who.UID == 0 || r.UID == who.UID {
			all = append(all, r)
		}
	}
	slices.SortFunc(all, func(a, b Record) int { return b.Started.Compare(a.Started) })
	return all
}

// output is a task's record of events on disk.
type output struct {
	mu   sync.Mutex
	path string
	size int64
	full bool
}

// maxOutput is as much of a task's output as the keeper stores.
const maxOutput = 32 << 20

func (k *Keeper) openOutput(id string) *output {
	o := &output{path: k.Paths.output(id)}
	if info, err := os.Stat(o.path); err == nil {
		o.size = info.Size()
	}
	return o
}

func (o *output) lastWrite() time.Time {
	info, err := os.Stat(o.path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func (o *output) write(e event.Event) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.size > maxOutput && e.From != event.Keeper {
		if o.full {
			return
		}
		o.full = true
		b, _ = json.Marshal(event.Event{Time: time.Now().UTC(), From: event.Keeper, Kind: event.Status, Text: "The output is too long; the rest is not stored."})
	}
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	n, _ := f.Write(append(b, '\n'))
	o.size += int64(n)
}

// from returns a writer that stores each line as an event from one source. The
// name of the source comes from the keeper, whatever the line itself claims.
func (o *output) from(source string) *eventLines { return &eventLines{o: o, source: source} }

type eventLines struct {
	o      *output
	source string
	buf    []byte
}

func (l *eventLines) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := slices.Index(l.buf, '\n')
		if i < 0 {
			break
		}
		if line := l.buf[:i]; len(line) > 0 {
			l.o.write(event.Parse(line, l.source))
		}
		l.buf = l.buf[i+1:]
	}
	if len(l.buf) > 64<<10 { // a line that never ends
		l.flush()
	}
	return len(p), nil
}

func (l *eventLines) flush() {
	if len(l.buf) > 0 {
		l.o.write(event.Parse(l.buf, l.source))
	}
	l.buf = nil
}

// follow copies a task's events to w. With wait set, it goes on until the task ends.
func (j *entry) follow(ctx context.Context, w io.Writer, wait bool) error {
	f, err := os.Open(j.out.path)
	for errors.Is(err, os.ErrNotExist) && wait {
		select {
		case <-j.done:
			wait = false
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		f, err = os.Open(j.out.path)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		ended := false
		select {
		case <-j.done:
			ended = true
		default:
		}
		if _, err := io.Copy(w, r); err != nil {
			return err
		}
		if ended || !wait {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}
