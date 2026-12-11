#!/bin/sh
# Agent Chat installer for Linux and macOS.
#
#   curl -fsSL <releases>/install.sh | sh
#   curl -fsSL <releases>/install.sh | sh -s -- --server https://chat.your-company.com
#
# It works out which system this is, downloads the release archive for it,
# checks the archive against the published sha256, installs the binaries for
# the current user, sets up the background service (systemd user units on
# Linux) and then hands over to the interactive setup, agentchat-install.
#
# This script holds no knowledge of coding harness configs: detection,
# planning, config edits, sign-in and health checks all live in the agentchat
# CLI, which agentchat-install drives (docs/rules/harness-configs.md, 4).
#
# Everything printed here and by agentchat-install after it closes shares one
# grid: a two-space indent, a mark, a ten-cell label, then the value.
#
# Options:
#   --server <url>     offer this self-hosted server on the Sign in step
#   --from <dir>       install binaries already on this machine (no download)
#   --bin-dir <dir>    where to install (default: ~/.local/bin)
#   --releases <url>   where release archives are published
#   --no-setup         install only; do not start the interactive setup
set -eu

BRAND="Agent Chat"
REQUIRED="agentchat agentchatd agentchat-mcp agentchat-install"
OPTIONAL="agentchat-tray"
RELEASES="${AGENTCHAT_RELEASES_URL:-https://github.com/fitzzz/agent-chat/releases/latest/download}"
BIN_DIR="${AGENTCHAT_BIN_DIR:-$HOME/.local/bin}"
FROM=""
SERVER=""
SETUP=1

usage() {
  cat <<'USAGE'
Agent Chat installer for Linux and macOS.

  --server <url>     offer this self-hosted server on the Sign in step
  --from <dir>       install binaries already on this machine (no download)
  --bin-dir <dir>    where to install (default: ~/.local/bin)
  --releases <url>   where release archives are published
  --no-setup         install only; do not start the interactive setup
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --server=*) SERVER="${1#--server=}"; shift ;;
    --from) FROM="${2:-}"; shift 2 ;;
    --from=*) FROM="${1#--from=}"; shift ;;
    --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#--bin-dir=}"; shift ;;
    --releases) RELEASES="${2:-}"; shift 2 ;;
    --releases=*) RELEASES="${1#--releases=}"; shift ;;
    --no-setup) SETUP=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
  esac
done
RELEASES="${RELEASES%/}"

# Colour and pacing only when a person is watching.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  ESC=$(printf '\033')
  B="${ESC}[1m"; R="${ESC}[0m"
  V="${ESC}[38;2;156;140;255m"; P="${ESC}[38;2;255;121;184m"
  G="${ESC}[38;2;95;227;166m"; M="${ESC}[38;2;157;153;184m"
  A="${ESC}[38;2;255;190;110m"; D="${ESC}[38;2;95;91;122m"
  pause() { sleep "$1" 2>/dev/null || true; }
else
  B=""; R=""; V=""; P=""; G=""; M=""; A=""; D=""
  pause() { :; }
fi

row()  { printf '  %s✓%s %s%-10s%s %s\n' "$G" "$R" "$M" "$1" "$R" "$2"; }
note() { printf '  %s·%s %s%-10s%s %s\n' "$D" "$R" "$M" "$1" "$R" "$2"; }
warn() { printf '  %s!%s %s%-10s%s %s\n' "$A" "$R" "$M" "$1" "$R" "$2"; }
more() { printf '    %-10s %s\n' "" "$1"; }

TMP=""
INSTALLED=0
cleanup() { if [ -n "$TMP" ] && [ -d "$TMP" ]; then rm -rf "$TMP"; fi; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

fail() {
  warn "$1" "$2"
  shift 2
  for line in "$@"; do more "$line"; done
  if [ "$INSTALLED" -eq 0 ]; then more "Nothing was installed."; fi
  printf '\n'
  exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

sha256_of() {
  if have sha256sum; then
    sha256sum "$1" | cut -c1-64
  elif have shasum; then
    shasum -a 256 "$1" | cut -c1-64
  else
    printf ''
  fi
}

short_sum() { printf 'sha256 %s…%s' "$(printf '%s' "$1" | cut -c1-8)" "$(printf '%s' "$1" | cut -c57-64)"; }

megabytes() { printf '%s MB' $(( ($1 + 524288) / 1048576 )); }

fetch() {
  if have curl; then
    curl -fsSL --proto '=https,file' --retry 2 -o "$2" "$1"
  elif have wget; then
    wget -q -O "$2" "$1"
  else
    return 127
  fi
}

printf '\n  %s◖%s◗%s %s%s%s\n\n' "$V" "$P" "$R" "$B" "$BRAND" "$R"
pause 0.25

# 1. Which system is this?
OS=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$OS" in
  Linux) os="linux"; OS_NAME="Linux" ;;
  Darwin) os="darwin"; OS_NAME="macOS" ;;
  *) fail "System" "$OS is not supported by this installer." "On Windows, use install.ps1." ;;
esac
case "$ARCH" in
  x86_64|amd64) arch="x86_64" ;;
  arm64|aarch64) arch="aarch64" ;;
  *) fail "System" "$ARCH processors are not supported yet." ;;
esac
row "System" "$OS_NAME $ARCH"
pause 0.3

# 2. Get the binaries: the release archive, or a folder already on this PC.
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t agentchat)
SRC="$TMP/unpack"
mkdir -p "$SRC"

if [ -n "$FROM" ]; then
  [ -d "$FROM" ] || fail "Installer" "$FROM is not a folder."
  SRC=$(CDPATH= cd -- "$FROM" && pwd)
  total=0
  for bin in $REQUIRED $OPTIONAL; do
    if [ -f "$SRC/$bin" ]; then total=$(( total + $(wc -c < "$SRC/$bin" | tr -d ' ') )); fi
  done
  row "Installer" "$(megabytes "$total")"
  pause 0.3
  if [ -f "$SRC/SHA256SUMS" ]; then
    for bin in $REQUIRED $OPTIONAL; do
      [ -f "$SRC/$bin" ] || continue
      want=$(awk -v f="$bin" '{ n = $2; sub(/^\*/, "", n); sub(/^\.\//, "", n); if (n == f) { print $1; exit } }' "$SRC/SHA256SUMS")
      got=$(sha256_of "$SRC/$bin")
      if [ -z "$want" ] || [ -z "$got" ] || [ "$want" != "$got" ]; then
        fail "Verified" "The checksum for $bin does not match."
      fi
    done
    row "Verified" "$(short_sum "$(sha256_of "$SRC/agentchat-install")")"
  else
    note "Local" "From $SRC, no checksum list"
  fi
else
  have curl || have wget || fail "Installer" "This needs curl or wget." "Install one of them and run this again."
  have tar || fail "Installer" "This needs tar." "Install it and run this again."
  ARCHIVE="agentchat-$os-$arch.tar.gz"
  fetch "$RELEASES/$ARCHIVE" "$TMP/$ARCHIVE" 2>/dev/null ||
    fail "Installer" "Could not download $ARCHIVE." "From $RELEASES" "Check your connection, or set AGENTCHAT_RELEASES_URL."
  size=$(wc -c < "$TMP/$ARCHIVE" | tr -d ' ')
  row "Installer" "$(megabytes "$size")"
  pause 0.3

  # The archive must match the published checksum before anything is unpacked.
  fetch "$RELEASES/SHA256SUMS" "$TMP/SHA256SUMS" 2>/dev/null ||
    fail "Verified" "Could not download the checksum list." "From $RELEASES"
  want=$(awk -v f="$ARCHIVE" '{ n = $2; sub(/^\*/, "", n); sub(/^\.\//, "", n); if (n == f) { print $1; exit } }' "$TMP/SHA256SUMS")
  got=$(sha256_of "$TMP/$ARCHIVE")
  [ -n "$got" ] || fail "Verified" "This needs sha256sum or shasum to check the download."
  [ -n "$want" ] || fail "Verified" "The checksum list has no entry for $ARCHIVE."
  [ "$want" = "$got" ] || fail "Verified" "The download does not match its checksum." "Expected $want" "Got      $got"

  # Refuse an archive that tries to write outside its own folder.
  if tar -tzf "$TMP/$ARCHIVE" | grep -E '^/|(^|/)\.\.(/|$)' >/dev/null 2>&1; then
    fail "Verified" "The archive contains unsafe paths."
  fi
  tar -xzf "$TMP/$ARCHIVE" -C "$SRC"
  row "Verified" "$(short_sum "$got")"
fi
pause 0.3

# Only these names are ever installed, wherever they sit in the archive.
find_bin() {
  if [ -f "$SRC/$1" ]; then
    printf '%s' "$SRC/$1"
  else
    find "$SRC" -type f -name "$1" 2>/dev/null | head -n 1
  fi
}
for bin in $REQUIRED; do
  [ -n "$(find_bin "$bin")" ] || fail "Installer" "$bin is missing from the release."
done

# 3. Install for this user. Each file lands under a temporary name and is then
# moved into place, so a running copy is never cut short.
mkdir -p "$BIN_DIR" || fail "Installer" "Could not create $BIN_DIR."
for bin in $REQUIRED $OPTIONAL; do
  src=$(find_bin "$bin")
  [ -n "$src" ] || continue
  cp "$src" "$BIN_DIR/.$bin.new.$$" && chmod 0755 "$BIN_DIR/.$bin.new.$$" && mv -f "$BIN_DIR/.$bin.new.$$" "$BIN_DIR/$bin" ||
    { rm -f "$BIN_DIR/.$bin.new.$$"; fail "Installer" "Could not write $BIN_DIR/$bin."; }
  INSTALLED=1
done

# 4. Background service. On Linux with a systemd user session the daemon gets
# a user unit and is started now. Anywhere else the agentchat CLI starts
# agentchatd by itself the first time it is needed.
if [ "$os" = "linux" ] && have systemctl && systemctl --user show-environment >/dev/null 2>&1; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  mkdir -p "$UNIT_DIR" "$APP_DIR"

  cat > "$UNIT_DIR/agentchatd.service" <<UNIT_DAEMON
[Unit]
Description=Agent Chat daemon
Documentation=https://github.com/agent-chat/agent-chat
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_DIR/agentchatd
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=default.target
UNIT_DAEMON

  cat > "$UNIT_DIR/agentchat-tray.service" <<UNIT_TRAY
[Unit]
Description=Agent Chat tray
PartOf=graphical-session.target
After=graphical-session.target agentchatd.service
Wants=agentchatd.service

[Service]
Type=simple
ExecStart=$BIN_DIR/agentchat-tray
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
UNIT_TRAY

  cat > "$APP_DIR/agentchat-url-handler.desktop" <<URL_HANDLER
[Desktop Entry]
Type=Application
Name=Agent Chat
Comment=Open Agent Chat share links
Exec=$BIN_DIR/agentchat open-url %u
Icon=agentchat-idle-symbolic
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/agentchat;
Categories=Network;Chat;
URL_HANDLER

  systemctl --user daemon-reload >/dev/null 2>&1 || true
  if systemctl --user enable agentchatd.service >/dev/null 2>&1 &&
     systemctl --user restart agentchatd.service >/dev/null 2>&1; then
    :
  else
    warn "Service" "The background service did not start."
    more "Check it with: systemctl --user status agentchatd"
  fi
  if [ -x "$BIN_DIR/agentchat-tray" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
    systemctl --user enable agentchat-tray.service >/dev/null 2>&1 || true
    systemctl --user restart agentchat-tray.service >/dev/null 2>&1 || true
  fi
  if have xdg-mime; then
    xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat >/dev/null 2>&1 || true
  fi
fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) warn "PATH" "Add $BIN_DIR to your PATH." ;;
esac

# 5. Hand over to the interactive setup. Piped through sh, stdin is the
# script itself, so the setup reads the terminal directly. With no terminal
# (CI, a container build) it says what to run and stops, cleanly.
set -- "$BIN_DIR/agentchat-install"
if [ -n "$SERVER" ]; then set -- "$@" --server "$SERVER"; fi

if [ "$SETUP" -eq 1 ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
  cleanup
  trap - EXIT INT TERM
  exec "$@" </dev/tty
fi

printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Run this in a terminal window to finish setup:"
if [ -n "$SERVER" ]; then
  more "agentchat-install --server $SERVER"
else
  more "agentchat-install"
fi
printf '\n'
