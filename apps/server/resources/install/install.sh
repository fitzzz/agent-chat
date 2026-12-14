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
CUSTOM_BIN_DIR=0
if [ -n "${AGENTCHAT_BIN_DIR:-}" ]; then
  BIN_DIR="$AGENTCHAT_BIN_DIR"
  CUSTOM_BIN_DIR=1
else
  BIN_DIR="${HOME}/.local/bin"
fi
SETUP=1
ALLOW_ORIGIN_CHANGE=0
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
    --allow-origin-change)
      ALLOW_ORIGIN_CHANGE=1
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
  # Reject userinfo credentials in authority.
  auth="$(printf '%s' "$url" | awk -F/ '{print $3}')"
  case "$auth" in
    ""|*@*) return 1 ;;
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

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS = "" }
    {
      if (NR > 1) printf "\\n"
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      printf "%s", $0
    }
  '
}

desktop_escape_arg() {
  # Freedesktop Desktop Entry Exec quoting: escape \, ", $, ` inside double quotes.
  printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\$/\\$/g; s/`/\\`/g')"
}

fetch_url() {
  url="$1"
  out="$2"
  case "$url" in
    https://*)
      if [ -n "$out" ]; then
        curl -fsSL --proto '=https' --proto-redir '=https' "$url" -o "$out"
      else
        curl -fsSL --proto '=https' --proto-redir '=https' "$url"
      fi
      ;;
    *)
      if [ -n "$out" ]; then
        curl -fsSL "$url" -o "$out"
      else
        curl -fsSL "$url"
      fi
      ;;
  esac
}

if ! validate_url "$SERVER"; then
  echo "invalid --server URL (must be credential-free https:// or loopback http://): $SERVER" >&2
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
  linux)  os_label="Linux" ;;
  darwin) os_label="macOS" ;;
  *) warn "System" "Unsupported OS: $os (use install.ps1 on Windows)."; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch="x86_64" ;;
  arm64|aarch64) arch="aarch64" ;;
  *) warn "System" "Unsupported CPU architecture: $arch."; exit 1 ;;
esac
row "System" "${os_label} ${arch}"

# PortablePaths uses etcetera XDG strategy on both Linux and macOS.
# Isolate state beside --bin-dir when targeting a custom/throwaway install directory.
if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
  STATE_DIR="${BIN_DIR}/.agentchat-state"
else
  STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/agent-chat"
fi

if [ -z "$RELEASES" ]; then
  warn "Installer" "This server publishes no release URL."
  exit 1
fi
if ! validate_url "$RELEASES"; then
  warn "Installer" "Release URL must use https:// (got ${RELEASES})."
  exit 1
fi
RELEASES="${RELEASES%/}"
RELEASES_ORIGIN="$(printf '%s' "$RELEASES" | awk -F/ '{print tolower($1 "//" $3)}')"

# Enforce TOFU release origin pin when an existing receipt is present.
if [ "$ALLOW_ORIGIN_CHANGE" -eq 0 ] && [ -f "${STATE_DIR}/install.json" ]; then
  PINNED_ORIGIN="$(awk -F'"' '/"releases_origin"[ \t]*:/ { print tolower($4); exit }' "${STATE_DIR}/install.json" 2>/dev/null || true)"
  if [ -n "$PINNED_ORIGIN" ] && [ "$PINNED_ORIGIN" != "$RELEASES_ORIGIN" ]; then
    warn "Verified" "Release origin changed from pinned ${PINNED_ORIGIN} to ${RELEASES_ORIGIN}."
    warn "Verified" "Re-run with --allow-origin-change if this migration is intentional."
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d)"
chmod 0700 "$TMP_DIR"
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

ARCHIVE="${CLI}-${os}-${arch}.tar.gz"
VER="$(fetch_url "${RELEASES}/version.txt" "" 2>/dev/null | awk '{print $1; exit}' || true)"

if ! fetch_url "${RELEASES}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"; then
  warn "Installer" "Could not download release checksums from ${RELEASES}."
  exit 1
fi
if ! fetch_url "${RELEASES}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"; then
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

WANT_SUM="$(awk -v f="$ARCHIVE" '{ n = $2; sub(/^\*/, "", n); sub(/^\.\//, "", n); if (n == f) { print tolower($1); exit } }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$WANT_SUM" ]; then
  warn "Verified" "Archive ${ARCHIVE} is missing from SHA256SUMS."
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  GOT_SUM="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  GOT_SUM="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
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

# Refuse archives with absolute paths, parent traversal, backslashes, or non-regular/non-dir entries.
if tar -tzf "${TMP_DIR}/${ARCHIVE}" | grep -E '^/|(^|/)\.\.(/|$)|\\' >/dev/null 2>&1; then
  warn "Verified" "The archive contains unsafe paths."
  exit 1
fi
if ! tar -tvzf "${TMP_DIR}/${ARCHIVE}" | awk 'substr($1, 1, 1) !~ /^[-d]$/ { exit 1 }'; then
  warn "Verified" "The archive contains unsupported links or special files."
  exit 1
fi

mkdir -p "${TMP_DIR}/unpack" "${TMP_DIR}/rollback"
chmod 0700 "${TMP_DIR}/unpack" "${TMP_DIR}/rollback"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack"

find_unique_bin() {
  name="$1"
  matches="${TMP_DIR}/matches.${name}"
  find "${TMP_DIR}/unpack" -maxdepth 2 -name "$name" ! -type d 2>/dev/null > "$matches" || true
  count="$(wc -l < "$matches" | tr -d ' ')"
  if [ "$count" -eq 0 ]; then
    return 1
  fi
  if [ "$count" -gt 1 ]; then
    warn "Verified" "Archive contains duplicate entries for ${name}."
    return 2
  fi
  hit="$(cat "$matches")"
  if [ -L "$hit" ] || [ ! -f "$hit" ]; then
    warn "Verified" "Archive entry ${name} must be a regular non-symlink file."
    return 2
  fi
  printf '%s' "$hit"
  return 0
}

# Validate every required executable (and reject duplicates/links on optional ones) BEFORE mutating anything.
for bin in $REQUIRED_BINS; do
  if ! find_unique_bin "$bin" >/dev/null; then
    warn "Installer" "Required executable ${bin} is missing or invalid in ${ARCHIVE}."
    exit 1
  fi
done
for bin in $OPTIONAL_BINS; do
  rc=0
  find_unique_bin "$bin" >/dev/null || rc=$?
  if [ "$rc" -eq 2 ]; then
    exit 1
  fi
done

mkdir -p "$BIN_DIR"
BIN_DIR="$(CDPATH= cd -- "$BIN_DIR" && pwd)"
IS_UPGRADE=0
if [ -x "${BIN_DIR}/${CLI}" ]; then
  IS_UPGRADE=1
fi

DELEGATED_UPGRADE=0
if [ "$IS_UPGRADE" -eq 1 ]; then
  UNPACKED_CLI="$(find_unique_bin "$CLI")"
  chmod 0755 "$UNPACKED_CLI" 2>/dev/null || true
  if [ -n "$VER" ]; then
    printf '%s\n' "${VER#v}" > "${TMP_DIR}/unpack/version.txt"
  fi
  if "$UNPACKED_CLI" update --help >/dev/null 2>&1; then
    if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
      if "$UNPACKED_CLI" update --from "${TMP_DIR}/unpack" --bin-dir "$BIN_DIR" --no-restart --force --yes --json >/dev/null 2>&1; then
        DELEGATED_UPGRADE=1
      fi
    else
      if "$UNPACKED_CLI" update --from "${TMP_DIR}/unpack" --bin-dir "$BIN_DIR" --force --yes --json >/dev/null 2>&1; then
        DELEGATED_UPGRADE=1
      fi
    fi
  fi
fi

INSTALLED_LIST=""
if [ "$DELEGATED_UPGRADE" -eq 0 ]; then
  # Stage all binaries on the destination filesystem before swapping any target.
  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    if src="$(find_unique_bin "$bin" 2>/dev/null)"; then
      if ! install -m 0755 "$src" "${BIN_DIR}/.${bin}.new.$$"; then
        for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
        warn "Installer" "Could not stage ${BIN_DIR}/${bin}."
        exit 1
      fi
    fi
  done

  PROMOTED=""
  rollback_swap() {
    for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
    for b2 in $PROMOTED; do
      if [ -f "${TMP_DIR}/rollback/${b2}" ]; then
        install -m 0755 "${TMP_DIR}/rollback/${b2}" "${BIN_DIR}/.${b2}.rb.$$" &&
          mv -f "${BIN_DIR}/.${b2}.rb.$$" "${BIN_DIR}/${b2}" || true
      else
        rm -f "${BIN_DIR}/${b2}" || true
      fi
    done
  }

  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    [ -f "${BIN_DIR}/.${bin}.new.$$" ] || continue
    if [ -f "${BIN_DIR}/${bin}" ] && [ ! -L "${BIN_DIR}/${bin}" ]; then
      cp "${BIN_DIR}/${bin}" "${TMP_DIR}/rollback/${bin}" 2>/dev/null || true
    fi
    if ! mv -f "${BIN_DIR}/.${bin}.new.$$" "${BIN_DIR}/${bin}"; then
      rollback_swap
      warn "Installer" "Could not install ${BIN_DIR}/${bin}; rolled back."
      exit 1
    fi
    PROMOTED="${PROMOTED} ${bin}"
    if [ -n "$INSTALLED_LIST" ]; then
      INSTALLED_LIST="${INSTALLED_LIST},\"${bin}\""
    else
      INSTALLED_LIST="\"${bin}\""
    fi
  done

  # Seed state_dir/server_url and state_dir/install.json receipt for offline self-update discovery.
  mkdir -p "$STATE_DIR"
  if [ -n "$SERVER" ]; then
    printf '%s\n' "$SERVER" > "${STATE_DIR}/.server_url.new.$$"
    chmod 0600 "${STATE_DIR}/.server_url.new.$$"
    mv -f "${STATE_DIR}/.server_url.new.$$" "${STATE_DIR}/server_url"
  fi
  INSTALLED_AT_MS=$(( $(date +%s) * 1000 ))
  J_BIN_DIR="$(json_escape "$BIN_DIR")"
  J_SERVER="$(json_escape "$SERVER")"
  J_RELEASES="$(json_escape "$RELEASES")"
  J_ORIGIN="$(json_escape "$RELEASES_ORIGIN")"
  J_VER="$(json_escape "$VER")"
  cat > "${STATE_DIR}/.install.json.new.$$" <<RECEIPT
{
  "receipt_version": 1,
  "channel": "script",
  "bin_dir": "${J_BIN_DIR}",
  "server_url": "${J_SERVER}",
  "releases_url": "${J_RELEASES}",
  "releases_origin": "${J_ORIGIN}",
  "installed_at_ms": ${INSTALLED_AT_MS},
  "current": {
    "version": "${J_VER}",
    "archive_sha256": "${GOT_SUM}"
  },
  "binaries": [${INSTALLED_LIST}]
}
RECEIPT
  chmod 0600 "${STATE_DIR}/.install.json.new.$$"
  mv -f "${STATE_DIR}/.install.json.new.$$" "${STATE_DIR}/install.json"
fi

# Unified safe updater wrapper:
# - Resolves sibling CLI relative to this script (no embedded BIN_DIR).
# - Probes `update --help` before running `update`, so updater refusals or `--check` exit codes
#   propagate directly and NEVER silently fall through to a remote reinstall.
# - Falls back to `/install/unix` only when the installed CLI predates `update` and `--check` was
#   not requested.
QUOTED_SERVER="$(sh_quote "$SERVER")"
cat > "${BIN_DIR}/.${UPDATER}.new.$$" <<EOF
#!/bin/sh
set -eu
SERVER=${QUOTED_SERVER}
SELF_DIR="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
CLI_BIN="\${SELF_DIR}/${CLI}"
if [ -x "\$CLI_BIN" ] && "\$CLI_BIN" update --help >/dev/null 2>&1; then
  exec "\$CLI_BIN" update "\$@"
fi
for arg in "\$@"; do
  case "\$arg" in
    --check)
      echo "Installed ${CLI} does not support 'update --check'; upgrade manually via \${SERVER}/install/unix." >&2
      exit 1
      ;;
  esac
done
TMP_SCRIPT="\$(mktemp)"
cleanup() { rm -f "\$TMP_SCRIPT"; }
trap cleanup EXIT INT TERM
case "\$SERVER" in
  https://*) curl -fsSL --proto '=https' --proto-redir '=https' "\${SERVER}/install/unix" -o "\$TMP_SCRIPT" ;;
  *) curl -fsSL "\${SERVER}/install/unix" -o "\$TMP_SCRIPT" ;;
esac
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
    if [ "$DELEGATED_UPGRADE" -eq 0 ]; then
      systemctl --user enable --now "${DAEMON}.service" >/dev/null 2>&1 || true
      systemctl --user restart "${DAEMON}.service" >/dev/null 2>&1 || true
      if [ -x "${BIN_DIR}/${TRAY}" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
        systemctl --user enable --now "${TRAY}.service" >/dev/null 2>&1 || true
        systemctl --user restart "${TRAY}.service" >/dev/null 2>&1 || true
      fi
    fi
  fi
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) PATH="${BIN_DIR}:${PATH}"; export PATH ;;
esac

if [ "$SETUP" -eq 0 ] || [ "$IS_UPGRADE" -eq 1 ]; then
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
