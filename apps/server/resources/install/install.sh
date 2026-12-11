#!/bin/sh
# __DISPLAY_NAME__ installer for Linux and macOS, served by this server with its URL pre-filled.
# Usage: curl -fsSL '__SERVER_URL__/install/unix' | sh
set -eu

SERVER="__SERVER_URL__"
RELEASES="__RELEASES_URL__"
DISPLAY_NAME="__DISPLAY_NAME__"
CLI="__CLI_BIN__"
DAEMON="__DAEMON_BIN__"
MCP="__MCP_BIN__"
TRAY="__TRAY_BIN__"
INSTALLER="__INSTALLER_BIN__"
UPDATER="__UPDATER_BIN__"
URL_SCHEME="__URL_SCHEME__"
SLUG="__SLUG__"
BIN_DIR="${AGENTCHAT_BIN_DIR:-${HOME}/.local/bin}"
CUSTOM_BIN_DIR=0
SETUP=1
SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
REQUIRED_BINS="${CLI} ${DAEMON} ${MCP} ${INSTALLER}"
OPTIONAL_BINS="${TRAY}"

while [ $# -gt 0 ]; do
  case "$1" in
    --server)
      [ $# -ge 2 ] || { echo "missing value for --server" >&2; exit 2; }
      SERVER="$2"
      shift 2
      ;;
    --server=*)
      SERVER="${1#--server=}"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { echo "missing value for --bin-dir" >&2; exit 2; }
      BIN_DIR="$2"
      CUSTOM_BIN_DIR=1
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      CUSTOM_BIN_DIR=1
      shift
      ;;
    --no-setup)
      SETUP=0
      shift
      ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

validate_url() {
  url="$1"
  [ -n "$url" ] || return 1
  case "$url" in
    *[!A-Za-z0-9._~:/?#\[\]@%+=,-]*) return 1 ;;
  esac
  case "$url" in
    https://?*) return 0 ;;
    http://127.0.0.1|http://127.0.0.1:*|http://127.0.0.1/*) return 0 ;;
    http://localhost|http://localhost:*|http://localhost/*) return 0 ;;
    http://\[::1\]|http://\[::1\]:*|http://\[::1\]/*) return 0 ;;
    *) return 1 ;;
  esac
}

sh_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

desktop_escape_arg() {
  # Freedesktop Desktop Entry Exec quoting: escape \, ", $, ` inside double quotes.
  printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\$/\\$/g; s/`/\\`/g')"
}

if ! validate_url "$SERVER"; then
  echo "invalid --server URL (must be https:// or loopback http:// with no unsafe characters): $SERVER" >&2
  exit 2
fi
SERVER="${SERVER%/}"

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

printf '\n  🤖 %s%s%s\n\n' "$B" "$DISPLAY_NAME" "$R"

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
if ! validate_url "$RELEASES"; then
  warn "Installer" "Release URL must use https:// (got ${RELEASES})."
  exit 1
fi
RELEASES="${RELEASES%/}"

TMP_DIR="$(mktemp -d)"
chmod 0700 "$TMP_DIR"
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

# Refuse archives with absolute paths, parent-directory traversal, or backslashes before extraction.
if tar -tzf "${TMP_DIR}/${ARCHIVE}" | grep -E '^/|(^|/)\.\.(/|$)|\\' >/dev/null 2>&1; then
  warn "Verified" "The archive contains unsafe paths."
  exit 1
fi

mkdir -p "${TMP_DIR}/unpack"
chmod 0700 "${TMP_DIR}/unpack"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack"

find_bin() {
  name="$1"
  if [ -f "${TMP_DIR}/unpack/${name}" ] && [ ! -L "${TMP_DIR}/unpack/${name}" ]; then
    printf '%s' "${TMP_DIR}/unpack/${name}"
    return 0
  fi
  found="$(find "${TMP_DIR}/unpack" -maxdepth 2 -type f -name "$name" 2>/dev/null | head -n 1 || true)"
  if [ -n "$found" ] && [ -f "$found" ] && [ ! -L "$found" ]; then
    printf '%s' "$found"
    return 0
  fi
  return 1
}

# Validate every required executable exists and is a regular non-symlink file BEFORE mutating anything.
for bin in $REQUIRED_BINS; do
  if ! find_bin "$bin" >/dev/null; then
    warn "Installer" "Required executable ${bin} is missing from ${ARCHIVE}."
    exit 1
  fi
done

mkdir -p "$BIN_DIR"
for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
  if src="$(find_bin "$bin")"; then
    install -m 0755 "$src" "${BIN_DIR}/.${bin}.new.$$"
    mv -f "${BIN_DIR}/.${bin}.new.$$" "${BIN_DIR}/${bin}"
  fi
done

QUOTED_SERVER="$(sh_quote "$SERVER")"
cat > "${BIN_DIR}/.${UPDATER}.new.$$" <<EOF
#!/bin/sh
set -eu
SERVER=${QUOTED_SERVER}
TMP_SCRIPT="\$(mktemp)"
cleanup() { rm -f "\$TMP_SCRIPT"; }
trap cleanup EXIT INT TERM
curl -fsSL "\${SERVER}/install/unix" -o "\$TMP_SCRIPT"
[ -s "\$TMP_SCRIPT" ]
exec sh "\$TMP_SCRIPT" --server "\$SERVER" "\$@"
EOF
chmod 0755 "${BIN_DIR}/.${UPDATER}.new.$$"
mv -f "${BIN_DIR}/.${UPDATER}.new.$$" "${BIN_DIR}/${UPDATER}"

if [ "$CUSTOM_BIN_DIR" -eq 0 ] && [ "$os" = "linux" ]; then
  # Register the freedesktop URL scheme handler independently of systemd availability.
  mkdir -p "$APP_DIR"
  EXEC_CLI="$(desktop_escape_arg "${BIN_DIR}/${CLI}")"
  cat > "${APP_DIR}/${SLUG}-url-handler.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=${DISPLAY_NAME}
Comment=Open ${DISPLAY_NAME} share links
Exec=${EXEC_CLI} open-url %u
Icon=${SLUG}-idle-symbolic
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/${URL_SCHEME};
Categories=Network;Chat;
EOF
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default "${SLUG}-url-handler.desktop" "x-scheme-handler/${URL_SCHEME}" >/dev/null 2>&1 || true
  fi

  if command -v systemctl >/dev/null 2>&1; then
    mkdir -p "$SYSTEMD_DIR"
    cat > "${SYSTEMD_DIR}/${DAEMON}.service" <<EOF
[Unit]
Description=${DISPLAY_NAME} daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/${DAEMON}
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=default.target
EOF

    if [ -x "${BIN_DIR}/${TRAY}" ]; then
      cat > "${SYSTEMD_DIR}/${TRAY}.service" <<EOF
[Unit]
Description=${DISPLAY_NAME} tray
PartOf=graphical-session.target
After=graphical-session.target ${DAEMON}.service
Wants=${DAEMON}.service

[Service]
Type=simple
ExecStart=${BIN_DIR}/${TRAY}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
EOF
    fi

    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user enable --now "${DAEMON}.service" >/dev/null 2>&1 || true
    systemctl --user restart "${DAEMON}.service" >/dev/null 2>&1 || true
    if [ -x "${BIN_DIR}/${TRAY}" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
      systemctl --user enable --now "${TRAY}.service" >/dev/null 2>&1 || true
      systemctl --user restart "${TRAY}.service" >/dev/null 2>&1 || true
    fi
  fi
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

if [ -x "${BIN_DIR}/${INSTALLER}" ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
  cleanup
  trap - EXIT INT TERM
  exec "${BIN_DIR}/${INSTALLER}" --server "$SERVER" </dev/tty
fi

QUOTED_INSTALLER="$(sh_quote "${BIN_DIR}/${INSTALLER}")"
printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Run this in a terminal window to finish setup:"
printf '    %-10s %s --server %s\n\n' "" "$QUOTED_INSTALLER" "$QUOTED_SERVER"
