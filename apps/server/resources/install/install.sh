#!/bin/sh
# agent-chat installer for Linux and macOS, served by this server with its URL pre-filled.
# Usage: curl -fsSL __SERVER_URL__/install/unix | sh -s -- --server __SERVER_URL__
set -eu

SERVER="__SERVER_URL__"
RELEASES="__RELEASES_URL__"
CLI="__CLI_BIN__"

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --server=*) SERVER="${1#--server=}"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in linux|darwin) ;; *) echo "unsupported OS: $os (use install.ps1 on Windows)" >&2; exit 1 ;; esac
case "$arch" in x86_64|amd64) arch="x86_64" ;; arm64|aarch64) arch="aarch64" ;; *) echo "unsupported CPU: $arch" >&2; exit 1 ;; esac

if ! command -v "$CLI" >/dev/null 2>&1; then
  if [ -z "$RELEASES" ]; then
    echo "$CLI is not installed and this server publishes no release URL." >&2
    echo "Install $CLI from your team's release page, then run: $CLI setup --server $SERVER" >&2
    exit 1
  fi
  dest="${HOME}/.local/bin"
  mkdir -p "$dest"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  url="$RELEASES/$CLI-$os-$arch.tar.gz"
  echo "Downloading $url"
  curl -fsSL "$url" -o "$tmp/$CLI.tar.gz"
  tar -xzf "$tmp/$CLI.tar.gz" -C "$tmp"
  for bin in "$tmp"/*; do
    [ -f "$bin" ] && [ -x "$bin" ] && install -m 0755 "$bin" "$dest/"
  done
  case ":$PATH:" in *":$dest:"*) ;; *) echo "Add $dest to your PATH." ;; esac
  PATH="$dest:$PATH"
fi

if [ -t 0 ]; then
  exec "$CLI" setup --server "$SERVER"
fi

echo "$CLI is installed. Next, run:"
echo "  $CLI setup --server $SERVER"
