package keeper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/Ansh1902396/curfew/internal/task"
)

// The five orders. There is no order to run a command, and nothing a caller
// sends ends up as part of one: the sandbox's shape comes from the local rules.
const (
	OrderStart   = "start"
	OrderStop    = "stop"
	OrderMessage = "message"
	OrderOutput  = "output"
	OrderHealth  = "health"
)

type Order struct {
	Order  string   `json:"order"`
	Start  *Request `json:"start,omitempty"`
	ID     string   `json:"id,omitempty"`
	Text   string   `json:"text,omitempty"`
	AtOnce bool     `json:"at_once,omitempty"`
	Follow bool     `json:"follow,omitempty"`
}

// Reply answers an order. For output, event lines follow it.
type Reply struct {
	Error   string   `json:"error,omitempty"`
	Tasks   []Record `json:"tasks,omitempty"`
	Version string   `json:"version,omitempty"`
	Problem string   `json:"problem,omitempty"` // why this machine cannot run sandboxes now
}

// Listen opens the keeper's socket. Members of the group may use it.
func Listen(path string, gid int) (*net.UnixListener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chown(path, -1, gid), os.Chmod(path, 0o660)); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers orders until the keeper shuts down. The caller's identity
// comes from the operating system through whois.
func (k *Keeper) Serve(ln *net.UnixListener, whois func(*net.UnixConn) (int, error)) error {
	stop := context.AfterFunc(k.running, func() { ln.Close() })
	defer stop()
	slots := make(chan struct{}, 64)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if k.running.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { conn.Close(); <-slots }()
			uid, err := whois(conn)
			if err != nil {
				k.logf("could not tell who is calling: %v", err)
				return
			}
			k.serveOne(conn, person(uid))
		}()
	}
}

func person(uid int) Person {
	p := Person{UID: uid, Name: "user " + strconv.Itoa(uid)}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		p.Name = u.Username
	}
	return p
}

func (k *Keeper) serveOne(conn *net.UnixConn, who Person) {
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var o Order
	enc := json.NewEncoder(conn)
	d := json.NewDecoder(io.LimitReader(conn, 2*task.MaxPrompt))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil {
		enc.Encode(Reply{Error: "the keeper could not read that order"})
		return
	}
	conn.SetReadDeadline(time.Time{})

	if o.Order == OrderOutput {
		j, err := k.find(o.ID, who)
		if err != nil {
			enc.Encode(Reply{Error: err.Error()})
			return
		}
		enc.Encode(Reply{})
		// The caller sends nothing more, so a read only returns when it leaves.
		ctx, cancel := context.WithCancel(k.running)
		defer cancel()
		go func() { conn.Read(make([]byte, 1)); cancel() }()
		j.follow(ctx, conn, o.Follow)
		return
	}
	reply, err := k.obey(o, who)
	if err != nil {
		reply = Reply{Error: err.Error()}
	}
	enc.Encode(reply)
}

func (k *Keeper) obey(o Order, who Person) (Reply, error) {
	ctx, cancel := context.WithTimeout(k.running, 30*time.Second)
	defer cancel()
	switch o.Order {
	case OrderStart:
		if o.Start == nil {
			return Reply{}, errors.New("that order does not say what to start")
		}
		rec, err := k.Start(*o.Start, who)
		return Reply{Tasks: []Record{rec}}, err
	case OrderStop:
		return Reply{}, k.Stop(o.ID, o.AtOnce, who)
	case OrderMessage:
		return Reply{}, k.Message(ctx, o.ID, o.Text, who)
	case OrderHealth:
		r := Reply{Version: k.Version, Tasks: k.Tasks(who)}
		if err := k.Runtime.Check(ctx); err != nil {
			r.Problem = err.Error()
		}
		return r, nil
	}
	return Reply{}, errors.New("the keeper does not know that order")
}

// Call sends one order and returns the answer. For output, the events follow
// in rest, which the caller has to close.
func Call(socket string, o Order) (reply Reply, rest io.ReadCloser, err error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if errors.Is(err, os.ErrPermission) {
		return reply, nil, errors.New("you may not use Curfew on this machine; its owner can add you with: sudo usermod -aG curfew YOUR-NAME")
	}
	if errors.Is(err, os.ErrNotExist) {
		return reply, nil, errors.New("Curfew is not running on this machine; set it up with: sudo curfew setup")
	}
	if err != nil {
		return reply, nil, errors.New("the keeper is not running; start it with: sudo systemctl start curfew")
	}
	if err := json.NewEncoder(conn).Encode(o); err != nil {
		conn.Close()
		return reply, nil, err
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &reply)
	}
	if err != nil {
		conn.Close()
		return reply, nil, fmt.Errorf("the keeper hung up: %w", err)
	}
	if reply.Error != "" {
		conn.Close()
		return reply, nil, errors.New(reply.Error)
	}
	return reply, struct {
		io.Reader
		io.Closer
	}{r, conn}, nil
}
