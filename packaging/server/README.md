# agent-chat server packaging

One binary (`agentchat-server`, from `apps/server`) serves the dashboard, the device API, the
raw WebSocket relay, and the zero-knowledge `/s/{share}` landing page. Architecture and
security invariants: [`docs/architecture/server.md`](../../docs/architecture/server.md).

## Build

```shell
cd apps/server
npm ci && npm run build                       # dashboard assets -> public/build
cargo build --release -p agentchat-server     # self-hosted: sqlite + postgres drivers
# Laravel Cloud: cargo build --release -p agentchat-server --no-default-features --features postgres,redis
```

## Self-hosted office LAN (SQLite, in-process hub)

1. Create a system user and directories:
   `sudo useradd --system --home /opt/agentchat-server agentchat`,
   `sudo install -d -o agentchat -m 0700 /opt/agentchat-server/storage/app`.
2. Copy `target/release/agentchat-server` and `apps/server/public/build` into `/opt/agentchat-server`.
3. Copy `agentchat-server.env.example` to `/etc/agentchat-server/agentchat-server.env` (mode 0600)
   and fill in `APP_URL`, `APP_KEY`, and `SERVER_SIGNING_KEY`.
4. Install `agentchat-server.service` and `sudo systemctl enable --now agentchat-server`.
5. Create the first participant: `sudo -u agentchat /opt/agentchat-server/agentchat-server user:create alice "Alice" alice@example.com`.
6. Put TLS in front (Caddy, nginx, or Traefik). Without TLS, devices refuse to send bearer
   tokens unless `AGENTCHAT_ALLOW_INSECURE_HTTP=1`, and the dashboard shows a warning.

`mailbox:prune` runs from the schedule; on a self-hosted box add a cron entry or timer that runs
`agentchat-server schedule:run` every minute (Laravel Cloud runs the scheduler for you).

## Laravel Cloud (PostgreSQL + Valkey)

- Build command: `npm ci && npm run build && cargo build --release -p agentchat-server --no-default-features --features postgres,redis`.
- Deploy command: `agentchat-server migrate --force`.
- Environment: `DATABASE_URL` (Postgres), `REDIS_URL` (Valkey), `AGENTCHAT_HUB=redis`,
  `SERVER_SIGNING_KEY` (secret), `APP_DEBUG=false`. Health check: `/up`.
- WebSocket relay clients connect to `wss://<host>/relay/v1/ws`; every instance fans mailbox
  wake-ups out through Valkey pub/sub, and the mailbox table stays the source of truth.
