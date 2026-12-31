# Curfew

Run a coding agent in a sandbox on your own Linux machine. It can do what it likes in there, it never holds a real key, and at a set time the sandbox is gone.

```bash
curfew start "Fix the failing date test and explain the cause"
```

You get a branch on GitHub called `curfew/ID`. The agent can push to that branch and to nothing else. It works with Claude Code, Codex and Antigravity.

This is a side project, and the working half of a blog post: [Two ways to give an agent a computer](https://claude.ai/artifact/5M3DHH2RFuVydE15JYvKKi). The post explains why it's built this way. This page is about using it.

## Install

You need a Linux machine with systemd, [Docker](https://docs.docker.com/engine/install/) 28 or newer and [gVisor](https://gvisor.dev/docs/user_guide/install/). An ordinary cloud VM will do. After installing gVisor, tell Docker about it with `sudo runsc install` and `sudo systemctl restart docker`.

Download Curfew (`amd64` for Intel and AMD, `arm64` for ARM):

```bash
curl -fLo curfew https://github.com/Ansh1902396/curfew/releases/latest/download/curfew-linux-amd64 && chmod +x curfew
```

Set the machine up. It lists what it will change and asks first:

```bash
sudo ./curfew setup
```

Log out and in again, then let a hostile program try to break out. This takes three minutes, uses made-up keys, and passes only if every attempt fails and the sandbox is gone on time:

```bash
curfew check
```

If that fails, don't run agents on the machine.

## Give it keys and a repo

```bash
sudo curfew key github
```

```bash
sudo curfew key anthropic
```

```bash
sudo curfew allow OWNER/REPO
```

For GitHub, make a [fine-grained token](https://github.com/settings/personal-access-tokens/new) for just the repos you want agents on, with **Contents: read and write** and nothing else. Codex needs an `openai` key and Antigravity a `gemini` one. These have to be API keys; signing in with a subscription doesn't work yet.

## Use it

Inside a clone of the repo:

```bash
curfew start "what to do"
```

Anywhere else, or with another agent:

```bash
curfew start --repo OWNER/REPO --agent codex --hours 2 "what to do"
```

The agent works on what's on GitHub, so push first if it needs your latest changes. You can close the terminal; it carries on.

| Command | What it does |
| --- | --- |
| `curfew list` | Shows your tasks |
| `curfew output ID --follow` | Shows what an agent is doing |
| `curfew say ID "message"` | Replies to an agent |
| `curfew stop ID` | Saves its work and ends it; `--now` ends it without saving |

A task ends after 4 hours unless you say otherwise, and never runs longer than 12. About a minute before the end, unfinished work is committed and pushed. The limits, the allowed repos and the allowed sites are in `/etc/curfew/rules.json`.

## How it works

```
  you ──► keeper ──► builds, watches and removes
          (full rights, no network)
                       │
        ┌──────────────┴───────────────┐
        │ sandbox          gateway     │
        │ agent, repo ───► real keys ──┼──► GitHub: one repo, one branch
        │ no keys          the rules   │──► one model provider
        │ gVisor                       │──► a short list of package sites
        └──────────────────────────────┘
```

- **The sandbox** runs under gVisor, on a network with nothing on it but its gateway.
- **The gateway** adds the real keys on the way out, reads every push before GitHub sees it, and refuses private addresses.
- **The keeper** builds and removes both. It has no network and takes five fixed orders, none of which can run a command.
- **The sweep** is a separate timer. Each minute it removes any sandbox past its end time, even if the keeper is down.

Each part is a folder in [`internal`](internal). [`internal/attack`](internal/attack) is the hostile program behind `curfew check`.

## What it doesn't protect against

- **An agent can leak what it can read.** It can write your code into a package request or a model request. Give it only repos where you could live with that.
- **A pushed branch can start your CI.** If your workflows run on every branch and use secrets, a bad commit could reach them.
- **Anyone in the `curfew` group can spend your model credit** and work on any allowed repo. Set a spending limit with your provider.
- **A flaw in gVisor, Docker or Linux** could still let a program out. Keep them up to date.

Git LFS and signed pushes are refused, because the gateway can't read them. So are web search and other tools that run on the model provider's servers, unless you set `hosted_web` to `true`.

## Remove it

Stop your tasks with `curfew stop ID` and wait until `curfew list` shows them as ended. Then:

```bash
sudo systemctl disable --now curfew.service curfew-sweep.timer
```

```bash
sudo rm -rf /etc/curfew /var/lib/curfew /run/curfew /etc/systemd/system/curfew*.service /etc/systemd/system/curfew*.timer /usr/local/bin/curfew
```

```bash
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^curfew-' | xargs -r docker rmi
```

```bash
docker network rm curfew-out
```

```bash
sudo groupdel curfew
```

This deletes your saved keys and rules. The branches on GitHub stay.

## Build it yourself

With Go 1.25 or newer, on any computer:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o curfew ./cmd/curfew
```

```bash
go test -race ./...
```

The tests use real git against a local server, and stand-ins for Docker, gVisor, the agents and the model providers. `curfew check` is the one that tests a real sandbox.

## License

[MIT](LICENSE)
