// Package task describes one piece of work: an agent, a repo and an end time.
package task

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z2-7]{8}$`)
	repoPattern   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

// MaxPrompt is the longest task description accepted.
const MaxPrompt = 100 << 10

// Spec is what the sandbox is told about its task. It holds no keys.
type Spec struct {
	ID       string    `json:"id"`
	Agent    string    `json:"agent"`
	Repo     string    `json:"repo"`           // owner/name
	Base     string    `json:"base,omitempty"` // branch to start from; empty means the repo's default
	Branch   string    `json:"branch"`         // the only branch this task may push
	Prompt   string    `json:"prompt"`
	Deadline time.Time `json:"deadline"`
	// IdleSeconds is how long to wait for a reply after the agent finishes a turn.
	IdleSeconds int    `json:"idle_seconds"`
	Gateway     string `json:"gateway"` // address of the gateway, as the sandbox sees it
	CommitName  string `json:"commit_name"`
	CommitEmail string `json:"commit_email"`
}

// NewID returns a random task name that is safe in file, container and branch names.
func NewID() string { return strings.ToLower(rand.Text()[:8]) }

func ValidID(s string) bool { return idPattern.MatchString(s) }

// CheckRepo accepts owner/name and nothing that could be read as a path.
func CheckRepo(s string) error {
	name := s[strings.IndexByte(s, '/')+1:]
	if !repoPattern.MatchString(s) || name == "." || name == ".." || strings.HasSuffix(name, ".git") {
		return fmt.Errorf("%q is not a repo name; write it as owner/name", s)
	}
	return nil
}

// CheckBranch accepts ordinary branch names. It is stricter than git itself.
func CheckBranch(s string) error {
	if !branchPattern.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") ||
		strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ".lock") || strings.Contains(s, "/.") {
		return fmt.Errorf("%q is not a branch name Curfew accepts", s)
	}
	return nil
}

// Check validates a spec that is about to run.
func (s Spec) Check() error {
	if !ValidID(s.ID) {
		return errors.New("the task has no valid ID")
	}
	if err := CheckRepo(s.Repo); err != nil {
		return err
	}
	if err := CheckBranch(s.Branch); err != nil {
		return err
	}
	if s.Base != "" {
		if err := CheckBranch(s.Base); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.Prompt) == "" {
		return errors.New("say what the agent should do")
	}
	if len(s.Prompt) > MaxPrompt {
		return fmt.Errorf("the task is too long: %d bytes, and the limit is %d", len(s.Prompt), MaxPrompt)
	}
	if s.Deadline.IsZero() {
		return errors.New("the task has no end time")
	}
	return nil
}
