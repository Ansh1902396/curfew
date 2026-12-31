# What an agent finds in its sandbox: git, common languages and the agents.
# The system part is read-only when it runs, so tools an agent adds go in its
# home folder, on the task's own disk.
FROM golang:1.27-bookworm AS go

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl git jq less openssh-client patch procps \
      python3 python3-pip python3-venv ripgrep unzip util-linux xz-utils zip \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go

# Claude Code and Codex, each through the adapter its maker helps maintain.
# Fixed versions: a new one is tried out before it reaches anyone's machine.
RUN npm install -g --no-fund --no-audit \
      @agentclientprotocol/claude-agent-acp@0.120.1 \
      @agentclientprotocol/codex-acp@2.18.0 \
    && npm cache clean --force

# Antigravity, straight from Google and checked against the published sums.
RUN set -eu; \
    base=https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-5702762789470208; \
    case "$(uname -m)" in \
      x86_64)  file=linux-x64/cli_linux_x64.tar.gz;   sum=5d27b2b25f8a142815bf412d9a0bbde5e0cba4839f04616e6032f142b190736a ;; \
      aarch64) file=linux-arm/cli_linux_arm64.tar.gz; sum=857296f25ea145a2f435690a67bb9b5ffabcf1d6d9841be3d03a3a0cd0b25a69 ;; \
      *) echo "Antigravity has no version for this processor" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/agy.tar.gz "$base/$file"; \
    echo "$sum  /tmp/agy.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/antigravity; \
    tar -xzf /tmp/agy.tar.gz -C /opt/antigravity --no-same-owner; \
    rm /tmp/agy.tar.gz; \
    ln -s /opt/antigravity/antigravity /usr/local/bin/antigravity

COPY curfew /usr/local/bin/curfew
RUN mkdir -p /work /curfew && chown 1000:1000 /work
ENV PATH=/work/home/.local/bin:/work/home/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    NPM_CONFIG_PREFIX=/work/home/.local NPM_CONFIG_UPDATE_NOTIFIER=false PIP_BREAK_SYSTEM_PACKAGES=1 PIP_USER=1 GOTOOLCHAIN=local
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/curfew"]
