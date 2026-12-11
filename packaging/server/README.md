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
   ```shell
   sudo useradd --system --home /opt/agentchat-server agentchat
   sudo install -d -o agentchat -g agentchat -m 0755 /opt/agentchat-server /opt/agentchat-server/public
   sudo install -d -o agentchat -g agentchat -m 0700 /opt/agentchat-server/storage/app
   ```
2. Install the binary and compiled frontend assets into `/opt/agentchat-server/public/build`
   (verify `/opt/agentchat-server/public/build/.vite/manifest.json` is present):
   ```shell
   sudo install -m 0755 target/release/agentchat-server /opt/agentchat-server/agentchat-server
   sudo rm -rf /opt/agentchat-server/public/build
   sudo cp -a apps/server/public/build /opt/agentchat-server/public/build
   ```
3. Copy `agentchat-server.env.example` to `/etc/agentchat-server/agentchat-server.env` (mode `0600`,
   owned by `root:agentchat` or `agentchat:agentchat`), keep `SERVER_HOST=127.0.0.1` when running
   behind a local reverse proxy, and fill in `APP_URL`, `APP_KEY`, and `SERVER_SIGNING_KEY`.
4. Install `agentchat-server.service` into `/etc/systemd/system/` and start it:
   ```shell
   sudo systemctl daemon-reload
   sudo systemctl enable --now agentchat-server
   ```
5. Create the first participant using the exact same `WorkingDirectory` and `EnvironmentFile` so
   `DATABASE_URL` resolves to the service's SQLite database (do not source the systemd env file in
   an interactive shell):
   ```shell
   sudo systemd-run --wait --pipe --collect \
     -p User=agentchat -p Group=agentchat \
     -p WorkingDirectory=/opt/agentchat-server \
     -p EnvironmentFile=/etc/agentchat-server/agentchat-server.env \
     /opt/agentchat-server/agentchat-server user:create alice "Alice" alice@example.com
   ```
6. Put TLS in front (Caddy, nginx, or Traefik) forwarding to `http://127.0.0.1:8080`. Configure
   the proxy to strip any untrusted client `Forwarded` / `X-Forwarded-*` headers and set the
   public `Host` and `X-Forwarded-Proto: https` (and upgrade `WebSocket` connections on
   `/relay/v1/ws`). Note: `apps/server` must trust the reverse proxy peer address before it honors
   `X-Forwarded-Proto: https` on origin-form HTTP requests; without trusted-proxy configuration
   (or native TLS), authenticated device API and WebSocket traffic is rejected with `403` unless
   `AGENTCHAT_ALLOW_INSECURE_HTTP=true` is explicitly enabled on an isolated trusted LAN (which
   shows a dashboard warning banner).
7. Optional release hosting for `/install/unix` and `/install/windows`: set
   `AGENTCHAT_RELEASES_URL` to an HTTPS base URL containing `SHA256SUMS` plus
   `agentchat-linux-x86_64.tar.gz`, `agentchat-linux-aarch64.tar.gz`,
   `agentchat-darwin-x86_64.tar.gz`, `agentchat-darwin-aarch64.tar.gz`, and
   `agentchat-windows-x86_64.zip`. If `AGENTCHAT_RELEASES_URL` is left unset, users must install
   prebuilt binaries manually (for example with `packaging/install.sh --from <dir> --server <APP_URL>`).

### Scheduled pruning (`mailbox:prune`)

Install `agentchat-server-scheduler.service` and `agentchat-server-scheduler.timer` into
`/etc/systemd/system/` so `agentchat-server schedule:run` runs every minute with the exact same
`User`, `WorkingDirectory`, and `EnvironmentFile` (Laravel Cloud runs the scheduler for you):

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now agentchat-server-scheduler.timer
```

## Laravel Cloud (PostgreSQL + Valkey)

- Build command: `npm ci && npm run build && cargo build --release -p agentchat-server --no-default-features --features postgres,redis`.
- Deploy command: `agentchat-server migrate --force`.
- Environment: `DATABASE_URL` (Postgres), `REDIS_URL` (Valkey), `AGENTCHAT_HUB=redis`,
  `SERVER_SIGNING_KEY` (secret), `APP_DEBUG=false`. Health check: `/up`.
- WebSocket relay clients connect to `wss://<host>/relay/v1/ws`; every instance fans mailbox
  wake-ups out through Valkey pub/sub, and the mailbox table stays the source of truth.
