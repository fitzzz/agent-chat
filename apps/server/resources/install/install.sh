#!/bin/sh
# Agent Chat installer for Linux and macOS, served by this server with its URL pre-filled.
# Usage: curl -fsSL __SERVER_URL__/install/unix | sh
set -eu

SERVER="__SERVER_URL__"
RELEASES="__RELEASES_URL__"
CLI="__CLI_BIN__"
BIN_DIR="${AGENTCHAT_BIN_DIR:-${HOME}/.local/bin}"
CUSTOM_BIN_DIR=0
SETUP=1
SYSTEMD_DIR="${HOME}/.config/systemd/user"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
BINS="agentchat agentchatd agentchat-mcp agentchat-tray agentchat-install"

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --server=*) SERVER="${1#--server=}"; shift ;;
    --bin-dir) BIN_DIR="$2"; CUSTOM_BIN_DIR=1; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#--bin-dir=}"; CUSTOM_BIN_DIR=1; shift ;;
    --no-setup) SETUP=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  ESC=$(printf '\033')
  B="${ESC}[1m"; R="${ESC}[0m"
  V="${ESC}[38;2;156;140;255m"; P="${ESC}[38;2;255;121;184m"
  G="${ESC}[38;2;95;227;166m"; M="${ESC}[38;2;157;153;184m"
  A="${ESC}[38;2;255;190;110m"
else
  B=""; R=""; V=""; P=""; G=""; M=""; A=""
fi

row()  { printf '  %s✓%s %s%-10s%s %s\n' "$G" "$R" "$M" "$1" "$R" "$2"; }
warn() { printf '  %s!%s %s%-10s%s %s\n' "$A" "$R" "$M" "$1" "$R" "$2"; }

printf '\n  🤖 %sAgent Chat%s\n\n' "$B" "$R"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
  linux) os_label="Linux" ;;
  darwin) os_label="macOS" ;;
  *) warn "System" "Unsupported OS: $os (use install.ps1 on Windows)."; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch="x86_64" ;;
  arm64|aarch64) arch="aarch64" ;;
  *) warn "System" "Unsupported CPU architecture: $arch."; exit 1 ;;
esac
row "System" "${os_label} ${arch}"

if [ -z "$RELEASES" ]; then
  warn "Installer" "This server publishes no release URL."
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT INT TERM

ARCHIVE="${CLI}-${os}-${arch}.tar.gz"
VER="$(curl -fsSL "${RELEASES}/version.txt" 2>/dev/null | awk '{print $1}' || true)"

if ! curl -fsSL "${RELEASES}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"; then
  warn "Installer" "Could not download release checksums from ${RELEASES}."
  exit 1
fi
if ! curl -fsSL "${RELEASES}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"; then
  warn "Installer" "No release archive available yet for ${os_label} ${arch} (${ARCHIVE})."
  exit 1
fi

SZ="$(wc -c < "${TMP_DIR}/${ARCHIVE}" | tr -d ' ')"
MB=$(( (SZ + 524288) / 1048576 ))
if [ -n "$VER" ]; then
  row "Installer" "${VER} (${MB} MB)"
else
  row "Installer" "${MB} MB"
fi

WANT_SUM="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$WANT_SUM" ]; then
  warn "Verified" "Archive ${ARCHIVE} is missing from SHA256SUMS."
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  GOT_SUM="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  GOT_SUM="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  warn "Verified" "Neither sha256sum nor shasum is installed."
  exit 1
fi
if [ "$GOT_SUM" != "$WANT_SUM" ]; then
  warn "Verified" "Checksum mismatch for ${ARCHIVE}."
  exit 1
fi
SHORT_SUM="$(printf 'sha256 %s...%s' "$(printf '%s' "$GOT_SUM" | cut -c1-8)" "$(printf '%s' "$GOT_SUM" | cut -c57-64)")"
row "Verified" "$SHORT_SUM"

mkdir -p "${TMP_DIR}/unpack" "$BIN_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack"

for bin in $BINS; do
  if [ -f "${TMP_DIR}/unpack/${bin}" ]; then
    install -m 0755 "${TMP_DIR}/unpack/${bin}" "${BIN_DIR}/${bin}.new"
    mv -f "${BIN_DIR}/${bin}.new" "${BIN_DIR}/${bin}"
  fi
done

cat > "${BIN_DIR}/agentchat-update.new" <<EOF
#!/bin/sh
set -eu
exec sh -c 'curl -fsSL "${SERVER}/install/unix" | sh'
EOF
chmod 0755 "${BIN_DIR}/agentchat-update.new"
mv -f "${BIN_DIR}/agentchat-update.new" "${BIN_DIR}/agentchat-update"

if [ "$CUSTOM_BIN_DIR" -eq 0 ] && [ "$os" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  mkdir -p "$SYSTEMD_DIR" "$APP_DIR"
  cat > "${SYSTEMD_DIR}/agentchatd.service" <<'EOF'
[Unit]
Description=Agent Chat daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/agentchatd
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=default.target
EOF

  cat > "${SYSTEMD_DIR}/agentchat-tray.service" <<'EOF'
[Unit]
Description=Agent Chat tray
PartOf=graphical-session.target
After=graphical-session.target agentchatd.service
Wants=agentchatd.service

[Service]
Type=simple
ExecStart=%h/.local/bin/agentchat-tray
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
EOF

  cat > "${APP_DIR}/agentchat-url-handler.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Agent Chat
Comment=Open Agent Chat share links
Exec=%h/.local/bin/agentchat open-url %u
Icon=agentchat-idle-symbolic
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/agentchat;
Categories=Network;Chat;
EOF

  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable --now agentchatd.service >/dev/null 2>&1 || true
  systemctl --user restart agentchatd.service >/dev/null 2>&1 || true
  if [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
    systemctl --user enable --now agentchat-tray.service >/dev/null 2>&1 || true
    systemctl --user restart agentchat-tray.service >/dev/null 2>&1 || true
  fi
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat >/dev/null 2>&1 || true
  fi
  sleep 1
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) PATH="${BIN_DIR}:${PATH}"; export PATH ;;
esac

if [ "$SETUP" -eq 0 ]; then
  row "Updated" "${VER:-latest} in ${BIN_DIR}"
  printf '\n'
  exit 0
fi

if [ -x "${BIN_DIR}/agentchat-install" ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
  cleanup
  trap - EXIT INT TERM
  exec "${BIN_DIR}/agentchat-install" --server "$SERVER" </dev/tty
fi

if [ -x "${BIN_DIR}/agentchat-install" ]; then
  printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Run this in a terminal window to finish setup:"
  printf '    %-10s %s\n\n' "" "${BIN_DIR}/agentchat-install"
else
  echo "${CLI} is installed. Next, run:"
  echo "  ${CLI} setup --server ${SERVER}"
fi
