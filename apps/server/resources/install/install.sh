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
WANT_MANAGED=0
PROBE_ROOT="${AGENTCHAT_INSTALL_PROBE_ROOT:-}"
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
    --grokbot)
      WANT_MANAGED=1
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

systemd_escape_arg() {
  escaped="$(printf '%s' "$1" | awk '
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/%/, "%%")
      printf "%s", $0
    }
  ')"
  case "$1" in
    *" "*|*"	"*|*\"*|*\'*|*\\*) printf '"%s"' "$escaped" ;;
    *) printf '%s' "$escaped" ;;
  esac
}

desktop_escape_arg() {
  # Freedesktop Desktop Entry Exec quoting: escape \, ", $, `, % inside double quotes.
  printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\$/\\$/g; s/`/\\`/g; s/%/%%/g')"
}

xml_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS = "" }
    {
      if (NR > 1) printf "&#10;"
      gsub(/&/, "\\&amp;")
      gsub(/</, "\\&lt;")
      gsub(/>/, "\\&gt;")
      gsub(/"/, "\\&quot;")
      gsub(/\047/, "\\&apos;")
      printf "%s", $0
    }
  '
}

build_macos_launchd_path() {
  raw_path="${PATH:-}:$1:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:$HOME/.local/bin:$HOME/.local/share/mise/shims:$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  printf '%s' "$raw_path" | awk -F: '
    {
      out = ""
      for (i = 1; i <= NF; i++) {
        d = $i
        sub(/\/+$/, "", d)
        if (d == "" && $i ~ /^\/+$/) d = "/"
        if (d !~ /^\//) continue
        if (seen[d]) continue
        seen[d] = 1
        out = (out == "" ? d : out ":" d)
      }
      printf "%s", out
    }
  '
}

merge_receipt_metadata() {
  receipt_path="$1"
  r_channel="$2"
  r_server="$3"
  r_releases="$4"
  r_origin="$5"
  r_supervisor="$6"
  tmp_out="${receipt_path}.new.$$"
  [ -f "$receipt_path" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$receipt_path" "$tmp_out" "$r_channel" "$r_server" "$r_releases" "$r_origin" "$r_supervisor" <<'PY'
import json, sys
src, dst, ch, srv, rel, orig, sup = sys.argv[1:8]
with open(src, "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    sys.exit(1)
data["channel"] = ch
if srv:
    data["server_url"] = srv
if rel:
    data["releases_url"] = rel
if orig:
    data["releases_origin"] = orig
if sup:
    data["supervisor"] = sup
with open(dst, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
    then
      chmod 0600 "$tmp_out"
      mv -f "$tmp_out" "$receipt_path"
      return 0
    fi
    rm -f "$tmp_out" 2>/dev/null || true
  elif command -v node >/dev/null 2>&1; then
    if node - "$receipt_path" "$tmp_out" "$r_channel" "$r_server" "$r_releases" "$r_origin" "$r_supervisor" <<'JS'
const fs = require("node:fs");
const [src, dst, ch, srv, rel, orig, sup] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(src, "utf8"));
if (!data || typeof data !== "object" || Array.isArray(data)) process.exit(1);
data.channel = ch;
if (srv) data.server_url = srv;
if (rel) data.releases_url = rel;
if (orig) data.releases_origin = orig;
if (sup) data.supervisor = sup;
fs.writeFileSync(dst, JSON.stringify(data, null, 2) + "\n", "utf8");
JS
    then
      chmod 0600 "$tmp_out"
      mv -f "$tmp_out" "$receipt_path"
      return 0
    fi
    rm -f "$tmp_out" 2>/dev/null || true
  elif command -v jq >/dev/null 2>&1; then
    if jq --arg ch "$r_channel" --arg srv "$r_server" --arg rel "$r_releases" --arg orig "$r_origin" --arg sup "$r_supervisor" \
      '.channel = $ch | (if $srv != "" then .server_url = $srv else . end) | (if $rel != "" then .releases_url = $rel else . end) | (if $orig != "" then .releases_origin = $orig else . end) | (if $sup != "" then .supervisor = $sup else . end)' \
      "$receipt_path" > "$tmp_out" 2>/dev/null; then
      chmod 0600 "$tmp_out"
      mv -f "$tmp_out" "$receipt_path"
      return 0
    fi
    rm -f "$tmp_out" 2>/dev/null || true
  fi
  # Pure POSIX awk fallback for pretty-printed JSON receipts when python3/node/jq are absent.
  j_ch="$(json_escape "$r_channel")"
  j_srv="$(json_escape "$r_server")"
  j_rel="$(json_escape "$r_releases")"
  j_orig="$(json_escape "$r_origin")"
  if awk -v ch="$j_ch" -v srv="$j_srv" -v rel="$j_rel" -v orig="$j_orig" -v sup="$r_supervisor" '
    BEGIN { depth = 0; n = 0 }
    {
      line = $0
      if (NR == 1 && line ~ /^[ \t]*\{[ \t]*$/) {
        depth = 1
        next
      }
      if (depth == 1 && line ~ /^[ \t]*\}[ \t]*$/) {
        depth = 0
        next
      }
      if (depth == 1 && line ~ /^  "(channel|server_url|releases_url|releases_origin)"[ \t]*:/) {
        next
      }
      if (depth == 1 && sup != "" && line ~ /^  "supervisor"[ \t]*:/) {
        next
      }
      kept[++n] = line
    }
    END {
      if (n == 0) exit 1
      # Ensure last kept top-level field has no trailing comma.
      sub(/,[ \t]*$/, "", kept[n])
      print "{"
      printf "  \"channel\": \"%s\",\n", ch
      if (srv != "") printf "  \"server_url\": \"%s\",\n", srv
      if (rel != "") printf "  \"releases_url\": \"%s\",\n", rel
      if (orig != "") printf "  \"releases_origin\": \"%s\",\n", orig
      if (sup != "") printf "  \"supervisor\": \"%s\",\n", sup
      for (i = 1; i <= n; i++) print kept[i]
      print "}"
    }
  ' "$receipt_path" > "$tmp_out" 2>/dev/null && [ -s "$tmp_out" ]; then
    chmod 0600 "$tmp_out"
    mv -f "$tmp_out" "$receipt_path"
    return 0
  fi
  rm -f "$tmp_out" 2>/dev/null || true
  return 1
}

# Where the daemon keeps its settings and state. AGENTCHAT_HOME moves both and
# AGENTCHAT_PROFILE gives state a folder of its own, as in the daemon itself;
# host-profile.json describes the computer, so profiles share it.
choose_instance_dirs() {
  CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/agent-chat"
  DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/agent-chat"
  LIVE_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/agent-chat"
  if [ -n "${AGENTCHAT_HOME:-}" ]; then
    case "$AGENTCHAT_HOME/" in */../*) return 1 ;; /*) ;; *) return 1 ;; esac
    instance_root="${AGENTCHAT_HOME%/}"
    case "$instance_root" in */agent-chat) ;; *) instance_root="$instance_root/agent-chat" ;; esac
    CONFIG_DIR="$instance_root/config"
    DATA_DIR="$instance_root/data"
    LIVE_STATE_DIR="$instance_root/state"
  fi
  if [ -n "${AGENTCHAT_PROFILE:-}" ]; then
    case "$AGENTCHAT_PROFILE" in *[!a-z0-9_-]*|[!a-z0-9]*) return 1 ;; esac
    DATA_DIR="$DATA_DIR/profiles/$AGENTCHAT_PROFILE"
    LIVE_STATE_DIR="$LIVE_STATE_DIR/profiles/$AGENTCHAT_PROFILE"
  fi
}

canon_path() {
  p="$1"
  if [ -d "$p" ]; then
    (CDPATH= cd -- "$p" && pwd)
    return 0
  fi
  tail=""
  cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ ! -d "$cur" ]; do
    b=$(basename -- "$cur")
    if [ -n "$tail" ]; then
      tail="$b/$tail"
    else
      tail="$b"
    fi
    cur=$(dirname -- "$cur")
  done
  if [ -d "$cur" ]; then
    base=$(CDPATH= cd -- "$cur" && pwd)
    if [ "$base" = "/" ]; then
      printf '/%s\n' "$tail"
    elif [ -n "$tail" ]; then
      printf '%s/%s\n' "$base" "$tail"
    else
      printf '%s\n' "$base"
    fi
  else
    printf '%s\n' "$p"
  fi
}

# A managed bot container has no systemd and keeps its home and workspace on a
# volume of their own. A computer that runs systemd is never treated as one,
# whatever a flag, variable or copied file says. PROBE_ROOT is empty except in tests.
MANAGED_HOST=0
is_managed_host() {
  [ "$os" = "linux" ] || return 1
  wanted=$(printf '%s' "${AGENTCHAT_RUNTIME_PROFILE:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
  [ "$wanted" != "standard" ] || return 1
  [ ! -e "$PROBE_ROOT/run/systemd/system" ] || return 1
  if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -e "$XDG_RUNTIME_DIR/systemd/private" ]; then return 1; fi
  init=$(cat "$PROBE_ROOT/proc/1/comm" 2>/dev/null || true)
  case "$init" in ""|systemd) return 1 ;; esac

  if [ "$WANT_MANAGED" -eq 1 ] || [ "$wanted" = "grokbot" ]; then return 0; fi
  # Named twice, it is not a file we wrote, and the daemon refuses it too.
  pin="$CONFIG_DIR/host-profile.json"
  if [ ! -L "$pin" ] && [ "$(grep -o '"runtime_profile"' "$pin" 2>/dev/null | wc -l)" -eq 1 ] &&
    grep -q '"runtime_profile" *: *"grokbot"' "$pin" 2>/dev/null; then return 0; fi

  case "$init" in tini|docker-init|dumb-init) ;; *) return 1 ;; esac
  box="$PROBE_ROOT/home/box"
  work="$PROBE_ROOT/workspace"
  marks=0
  if [ "$HOME" = "$box" ] || { [ "$(id -un 2>/dev/null)" = "box" ] && [ -d "$box" ]; }; then
    marks=$(( marks + 1 ))
  fi
  seen=0
  if [ -e "$work/browser-cdp" ] || [ -e "$work/screenshots" ]; then seen=1; fi
  if [ -d "$work" ]; then
    work_dev=$(stat -c %d "$work" 2>/dev/null || true)
    if [ -n "$work_dev" ] &&
      [ "$work_dev" = "$(stat -c %d "$box" 2>/dev/null)" ] &&
      [ "$work_dev" != "$(stat -c %d "$PROBE_ROOT/" 2>/dev/null)" ]; then
      marks=$(( marks + 1 ))
    fi
  fi
  if [ "$seen" -eq 1 ] || [ -n "${GROKBOT_SANDBOX:-}${GROKBOT_BOX_ID:-}${XAI_BOT_ID:-}" ]; then
    marks=$(( marks + 1 ))
  fi
  [ "$marks" -ge 2 ]
}

# What keeps the daemon running: "systemd-user" on Linux, "launchd-user" in a
# macOS GUI session, or "on_demand" (started when it is needed). systemctl can
# be on disk with no user manager behind it, so only a manager that answers
# counts. An existing unit on a systemd computer still counts when its bus is
# out of reach, as over sudo.
has_user_systemd() {
  [ "$MANAGED_HOST" -eq 0 ] && command -v systemctl >/dev/null 2>&1 &&
    systemctl --user show-environment >/dev/null 2>&1
}
has_gui_launchd() {
  [ "$os" = "darwin" ] && command -v launchctl >/dev/null 2>&1 &&
    launchctl print "gui/$(id -u)" >/dev/null 2>&1
}
detect_supervisor() {
  if [ "$os" = "darwin" ]; then
    if [ "${AGENTCHAT_NO_LAUNCHD:-0}" != "1" ] && has_gui_launchd; then
      printf 'launchd-user'
    else
      printf 'on_demand'
    fi
  elif [ "$os" != "linux" ]; then
    :
  elif has_user_systemd; then
    printf 'systemd-user'
  elif [ "$MANAGED_HOST" -eq 0 ] && [ -d "$PROBE_ROOT/run/systemd/system" ] && [ -f "${SYSTEMD_DIR}/${DAEMON}.service" ]; then
    printf 'systemd-user'
  else
    printf 'on_demand'
  fi
}

write_host_profile() {
  (
    umask 077
    mkdir -p "$CONFIG_DIR" &&
      printf '{\n  "version": 1,\n  "runtime_profile": "grokbot"\n}\n' > "$CONFIG_DIR/.host-profile.json.new.$$" &&
      chmod 0600 "$CONFIG_DIR/.host-profile.json.new.$$" &&
      mv -f "$CONFIG_DIR/.host-profile.json.new.$$" "$CONFIG_DIR/host-profile.json"
  ) 2>/dev/null
}

# Start the daemon detached, with only the settings it needs: it outlives this
# shell and serves every bot here, so this shell's keys and tokens stay out.
start_daemon_detached() {
  daemon_bin="$1"
  set -- env -i
  for name in HOME USER LOGNAME SHELL PATH LANG LC_ALL TZ TMPDIR \
    XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR \
    XDG_CURRENT_DESKTOP DBUS_SESSION_BUS_ADDRESS DISPLAY WAYLAND_DISPLAY XAUTHORITY TERMINAL \
    SSL_CERT_FILE SSL_CERT_DIR \
    AGENTCHAT_HOME AGENTCHAT_PROFILE AGENTCHAT_RUNTIME_PROFILE AGENTCHAT_SECRET_STORE \
    AGENTCHAT_SERVER AGENTCHAT_ALLOW_INSECURE_HTTP AGENTCHAT_DEVICE_NAME AGENTCHAT_LOG AGENTCHAT_RELAY_ONLY \
    CODEX_HOME PASEO_HOME; do
    eval "value=\${$name:-}"
    if [ -n "$value" ]; then set -- "$@" "$name=$value"; fi
  done
  for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
    eval "value=\${$name:-}"
    case "$value" in ""|*@*) ;; *) set -- "$@" "$name=$value" ;; esac
  done
  # The daemon only asks whether these are set, so their values stay here.
  for name in GROKBOT_SANDBOX GROKBOT_BOX_ID XAI_BOT_ID; do
    eval "value=\${$name:-}"
    if [ -n "$value" ]; then set -- "$@" "$name=1"; fi
  done
  "$@" "$daemon_bin" --daemonize </dev/null >/dev/null 2>&1
}

# Whether the daemon listens, waiting up to two seconds. --daemonize returns
# before the daemon has opened its files, and a daemon that cannot open them stops.
daemon_listens() {
  tries=0
  while [ "$tries" -lt 20 ]; do
    socket=$(cat "$STATE_DIR/daemon.endpoint" 2>/dev/null || true)
    if [ -n "$socket" ] && [ -S "$socket" ]; then return 0; fi
    tries=$(( tries + 1 ))
    sleep 0.1 2>/dev/null || sleep 1
  done
  return 1
}

# Stop an ephemeral daemon started from the temporary staging folder. Matches
# only the exact unique staging binary path so no unrelated process is touched.
stop_staged_daemon() {
  target_bin="$1"
  [ -n "$target_bin" ] || return 0
  pids=$(ps -eo pid=,args= 2>/dev/null | awk -v bin="$target_bin" -v self="$$" '
    {
      pid = $1
      if (pid == self) next
      $1 = ""
      sub(/^[ \t]+/, "")
      if (index(" " $0 " ", " " bin " ") > 0) print pid
    }
  ' || true)
  [ -n "$pids" ] || return 0
  for p in $pids; do
    kill -TERM "$p" 2>/dev/null || true
  done
  tries=0
  while [ "$tries" -lt 30 ]; do
    alive=0
    for p in $pids; do
      if kill -0 "$p" 2>/dev/null; then
        alive=1
        break
      fi
    done
    [ "$alive" -eq 0 ] && return 0
    tries=$(( tries + 1 ))
    sleep 0.1 2>/dev/null || sleep 1
  done
  for p in $pids; do
    kill -KILL "$p" 2>/dev/null || true
  done
}

# Read-only check for whether this device is already signed in / configured.
# Returns 0 when configured (or when a legacy/stub CLI emits non-JSON output)
# and 1 when the CLI explicitly reports an unconfigured device.
is_device_configured() {
  cli_bin="$1"
  [ -x "$cli_bin" ] || return 1
  st_json=$("$cli_bin" status --json 2>/dev/null || true)
  case "$st_json" in
    *'"contract_version"'*) ;;
    *) return 0 ;;
  esac
  if printf '%s' "$st_json" | awk '{ s = s $0 } END { gsub(/[ \t\r\n]+/, "", s); exit((s ~ /"connected":true/ && s ~ /"server_url":"[^"]+"/) ? 0 : 1) }'; then
    return 0
  fi
  if printf '%s' "$st_json" | awk '{ s = s $0 } END { gsub(/[ \t\r\n]+/, "", s); exit((s ~ /"running":true/) ? 0 : 1) }'; then
    return 1
  fi
  if [ -f "$DATA_DIR/store.db" ] && [ -f "$STATE_DIR/server_url" ]; then
    return 0
  fi
  return 1
}

is_interactive_tty() {
  [ -t 1 ] && (exec </dev/tty) 2>/dev/null
}

print_path_hint() {
  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
      if [ "$os" = "darwin" ]; then
        if [ "$BIN_DIR" = "${HOME}/.local/bin" ]; then
          warn "PATH" "Add ~/.local/bin to your zsh PATH: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
        else
          warn "PATH" "Add ${BIN_DIR} to your zsh PATH: echo 'export PATH=\"${BIN_DIR}:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
        fi
      fi
      PATH="${BIN_DIR}:${PATH}"; export PATH
      ;;
  esac
}

stage_updater_wrapper() {
  out_path="$1"
  QUOTED_SERVER="$(sh_quote "$SERVER")"
  cat > "$out_path" <<EOF
#!/bin/sh
set -eu
SERVER=${QUOTED_SERVER}
SELF_DIR="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
CLI_BIN="\${SELF_DIR}/${CLI}"
if [ -x "\$CLI_BIN" ] && "\$CLI_BIN" update --help 2>&1 | grep -q -- '--from'; then
  exec "\$CLI_BIN" update "\$@"
fi
for arg in "\$@"; do
  case "\$arg" in
    --check|--rollback|--json)
      echo "Installed ${CLI} does not support 'update \$arg'; upgrade manually via \${SERVER}/install/unix." >&2
      exit 1
      ;;
  esac
done
TMP_SCRIPT="\$(mktemp)"
cleanup() { rm -f "\$TMP_SCRIPT"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM
case "\$SERVER" in
  https://*) curl -fsSL --proto '=https' --proto-redir '=https' "\${SERVER}/install/unix" -o "\$TMP_SCRIPT" ;;
  *) curl -fsSL "\${SERVER}/install/unix" -o "\$TMP_SCRIPT" ;;
esac
[ -s "\$TMP_SCRIPT" ]
rc=0
sh "\$TMP_SCRIPT" --server "\$SERVER" "\$@" || rc=\$?
rm -f "\$TMP_SCRIPT"
exit "\$rc"
EOF
  chmod 0755 "$out_path"
}

stage_linux_units() {
  out_dir="$1"
  mkdir -p "$out_dir"
  EXEC_CLI="$(desktop_escape_arg "${BIN_DIR}/${CLI}")"
  cat > "${out_dir}/${SLUG}-url-handler.desktop" <<EOF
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

  if has_user_systemd; then
    EXEC_DAEMON="$(systemd_escape_arg "${BIN_DIR}/${DAEMON}")"
    EXEC_TRAY="$(systemd_escape_arg "${BIN_DIR}/${TRAY}")"
    cat > "${out_dir}/${DAEMON}.service" <<EOF
[Unit]
Description=${DISPLAY_NAME} daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${EXEC_DAEMON}
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=default.target
EOF

    if [ -f "${TMP_DIR}/stage/${TRAY}" ]; then
      cat > "${out_dir}/${TRAY}.service" <<EOF
[Unit]
Description=${DISPLAY_NAME} tray
PartOf=graphical-session.target
After=graphical-session.target ${DAEMON}.service
Wants=${DAEMON}.service

[Service]
Type=simple
ExecStart=${EXEC_TRAY}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
EOF
    fi
  fi
}

stage_macos_plist() {
  out_plist="$1"
  XML_DAEMON="$(xml_escape "${BIN_DIR}/${DAEMON}")"
  LAUNCHD_PATH="$(build_macos_launchd_path "$BIN_DIR")"
  XML_PATH="$(xml_escape "$LAUNCHD_PATH")"
  XML_LOG="$(xml_escape "${STATE_DIR}/daemon.log")"
  cat > "$out_plist" <<PLIST_DAEMON
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.agentchat.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>$XML_DAEMON</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>2</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>$XML_PATH</string>
  </dict>
  <key>StandardErrorPath</key>
  <string>$XML_LOG</string>
  <key>StandardOutPath</key>
  <string>/dev/null</string>
</dict>
</plist>
PLIST_DAEMON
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
if ! choose_instance_dirs; then
  echo "AGENTCHAT_HOME must be a full path without \"..\", and AGENTCHAT_PROFILE a lowercase name" >&2
  exit 2
fi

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
if [ "$os" = "darwin" ] && [ "$arch" = "x86_64" ]; then
  if [ "$(sysctl -in hw.optional.arm64 2>/dev/null || true)" = "1" ] ||
     [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
    arch="aarch64"
  fi
fi
row "System" "${os_label} ${arch}"
if [ "$os" = "darwin" ]; then
  OPTIONAL_BINS=""
fi
if is_managed_host; then
  MANAGED_HOST=1
  OPTIONAL_BINS=""
elif [ "$WANT_MANAGED" -eq 1 ]; then
  printf '  %s·%s %s%-10s%s %s\n' "$M" "$R" "$M" "Service" "$R" "This computer manages its own services, so the regular setup is used."
fi

# PortablePaths uses etcetera XDG strategy on both Linux and macOS.
# Isolate state beside --bin-dir when targeting a custom/throwaway install directory.
if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
  STATE_DIR="${BIN_DIR}/.agentchat-state"
else
  STATE_DIR="$LIVE_STATE_DIR"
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
PRESERVE_ROLLBACK=0
CONSENT_DEFERRED=0
HAD_STATE=1
HAD_DATA=1
HAD_CONFIG=1
cleanup() {
  if [ "$CONSENT_DEFERRED" -eq 1 ] && [ -n "$TMP_DIR" ] && [ ! -f "${TMP_DIR}/committed" ]; then
    stop_staged_daemon "${TMP_DIR}/stage/${DAEMON}"
    if [ "$HAD_STATE" -eq 0 ] && [ -n "$STATE_DIR" ] && [ -e "$STATE_DIR" ]; then
      rm -rf "$STATE_DIR" 2>/dev/null || true
    fi
    if [ "$HAD_DATA" -eq 0 ] && [ -n "$DATA_DIR" ] && [ -e "$DATA_DIR" ]; then
      rm -rf "$DATA_DIR" 2>/dev/null || true
    fi
    if [ "$HAD_CONFIG" -eq 0 ] && [ -n "$CONFIG_DIR" ] && [ -e "$CONFIG_DIR" ]; then
      rm -rf "$CONFIG_DIR" 2>/dev/null || true
    fi
  fi
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    if [ "$PRESERVE_ROLLBACK" -eq 1 ] && [ -d "${TMP_DIR}/rollback" ]; then
      rm -rf "${TMP_DIR}/unpack" "${TMP_DIR}/stage" "${TMP_DIR}/meta" "${TMP_DIR}/SHA256SUMS" "${TMP_DIR}/update.stdout" "${TMP_DIR}/update.stderr" 2>/dev/null || true
    else
      rm -rf "$TMP_DIR"
    fi
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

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

mkdir -p "${TMP_DIR}/unpack" "${TMP_DIR}/stage" "${TMP_DIR}/rollback"
chmod 0700 "${TMP_DIR}/unpack" "${TMP_DIR}/stage" "${TMP_DIR}/rollback"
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

# Stage verified binaries flat into ${TMP_DIR}/stage before delegation or swap.
for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
  if src="$(find_unique_bin "$bin" 2>/dev/null)"; then
    cp "$src" "${TMP_DIR}/stage/${bin}"
    chmod 0755 "${TMP_DIR}/stage/${bin}"
  fi
done
if [ "$os" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    [ -f "${TMP_DIR}/stage/${bin}" ] || continue
    xattr -d com.apple.quarantine "${TMP_DIR}/stage/${bin}" 2>/dev/null || true
  done
fi
if [ -n "$VER" ]; then
  printf '%s\n' "${VER#v}" > "${TMP_DIR}/stage/version.txt"
fi

BIN_DIR="$(canon_path "$BIN_DIR")"
if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
  STATE_DIR="${BIN_DIR}/.agentchat-state"
fi

IS_UPGRADE=0
if [ -x "${BIN_DIR}/${CLI}" ]; then
  IS_UPGRADE=1
fi

# Fresh interactive installs stay consent-first: ZERO writes outside $TMP_DIR
# and ZERO background services until the user signs in and commits in the TUI.
if [ "$IS_UPGRADE" -eq 0 ] && [ "$SETUP" -eq 1 ] && [ "$MANAGED_HOST" -eq 0 ] && [ "$CUSTOM_BIN_DIR" -eq 0 ] && is_interactive_tty; then
  CONSENT_DEFERRED=1
  HAD_STATE=0; [ -e "$STATE_DIR" ] && HAD_STATE=1
  HAD_DATA=0; [ -e "$DATA_DIR" ] && HAD_DATA=1
  HAD_CONFIG=0; [ -e "$CONFIG_DIR" ] && HAD_CONFIG=1

  META="${TMP_DIR}/meta"
  mkdir -p "$META"
  chmod 0700 "$META"

  stage_updater_wrapper "${META}/${UPDATER}"
  COMMIT_SUPERVISOR="$(detect_supervisor)"
  if [ "$os" = "linux" ]; then
    stage_linux_units "$META"
  elif [ "$os" = "darwin" ] && [ "${AGENTCHAT_NO_LAUNCHD:-0}" != "1" ] && has_gui_launchd; then
    stage_macos_plist "${META}/dev.agentchat.daemon.plist"
  fi

  cat > "${TMP_DIR}/commit-env.sh" <<COMMIT_ENV
TMP_DIR=$(sh_quote "$TMP_DIR")
STAGE_DIR=$(sh_quote "${TMP_DIR}/stage")
META=$(sh_quote "$META")
BIN_DIR=$(sh_quote "$BIN_DIR")
STATE_DIR=$(sh_quote "$STATE_DIR")
SYSTEMD_DIR=$(sh_quote "$SYSTEMD_DIR")
APP_DIR=$(sh_quote "$APP_DIR")
OS_KIND=$(sh_quote "$os")
CLI=$(sh_quote "$CLI")
DAEMON=$(sh_quote "$DAEMON")
TRAY=$(sh_quote "$TRAY")
UPDATER=$(sh_quote "$UPDATER")
URL_SCHEME=$(sh_quote "$URL_SCHEME")
SLUG=$(sh_quote "$SLUG")
REQUIRED_BINS=$(sh_quote "$REQUIRED_BINS")
OPTIONAL_BINS=$(sh_quote "$OPTIONAL_BINS")
SERVER=$(sh_quote "$SERVER")
RELEASES=$(sh_quote "$RELEASES")
RELEASES_ORIGIN=$(sh_quote "$RELEASES_ORIGIN")
VER=$(sh_quote "$VER")
GOT_SUM=$(sh_quote "$GOT_SUM")
SUPERVISOR=$(sh_quote "$COMMIT_SUPERVISOR")
COMMIT_ENV
  chmod 0600 "${TMP_DIR}/commit-env.sh"

  cat > "${TMP_DIR}/commit-install.sh" <<'COMMIT_SCRIPT'
#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
. "${SCRIPT_DIR}/commit-env.sh"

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

stop_staged_daemon() {
  target_bin="$1"
  [ -n "$target_bin" ] || return 0
  pids=$(ps -eo pid=,args= 2>/dev/null | awk -v bin="$target_bin" -v self="$$" '
    {
      pid = $1
      if (pid == self) next
      $1 = ""
      sub(/^[ \t]+/, "")
      if (index(" " $0 " ", " " bin " ") > 0) print pid
    }
  ' || true)
  [ -n "$pids" ] || return 0
  for p in $pids; do
    kill -TERM "$p" 2>/dev/null || true
  done
  tries=0
  while [ "$tries" -lt 30 ]; do
    alive=0
    for p in $pids; do
      if kill -0 "$p" 2>/dev/null; then
        alive=1
        break
      fi
    done
    [ "$alive" -eq 0 ] && return 0
    tries=$(( tries + 1 ))
    sleep 0.1 2>/dev/null || sleep 1
  done
  for p in $pids; do
    kill -KILL "$p" 2>/dev/null || true
  done
}

start_daemon_detached() {
  daemon_bin="$1"
  set -- env -i
  for name in HOME USER LOGNAME SHELL PATH LANG LC_ALL TZ TMPDIR \
    XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR \
    XDG_CURRENT_DESKTOP DBUS_SESSION_BUS_ADDRESS DISPLAY WAYLAND_DISPLAY XAUTHORITY TERMINAL \
    SSL_CERT_FILE SSL_CERT_DIR \
    AGENTCHAT_HOME AGENTCHAT_PROFILE AGENTCHAT_RUNTIME_PROFILE AGENTCHAT_SECRET_STORE \
    AGENTCHAT_SERVER AGENTCHAT_ALLOW_INSECURE_HTTP AGENTCHAT_DEVICE_NAME AGENTCHAT_LOG AGENTCHAT_RELAY_ONLY \
    CODEX_HOME PASEO_HOME; do
    eval "value=\${$name:-}"
    if [ -n "$value" ]; then set -- "$@" "$name=$value"; fi
  done
  for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
    eval "value=\${$name:-}"
    case "$value" in ""|*@*) ;; *) set -- "$@" "$name=$value" ;; esac
  done
  for name in GROKBOT_SANDBOX GROKBOT_BOX_ID XAI_BOT_ID; do
    eval "value=\${$name:-}"
    if [ -n "$value" ]; then set -- "$@" "$name=1"; fi
  done
  "$@" "$daemon_bin" --daemonize </dev/null >/dev/null 2>&1
}

daemon_listens() {
  tries=0
  while [ "$tries" -lt 30 ]; do
    socket=$(cat "${STATE_DIR}/daemon.endpoint" 2>/dev/null || true)
    if [ -n "$socket" ] && [ -S "$socket" ]; then return 0; fi
    tries=$(( tries + 1 ))
    sleep 0.1 2>/dev/null || sleep 1
  done
  return 1
}

write_receipt() {
  r_sup="$1"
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
  SUPERVISOR_LINE=""
  if [ -n "$r_sup" ]; then
    SUPERVISOR_LINE="
  \"supervisor\": \"${r_sup}\","
  fi
  cat > "${STATE_DIR}/.install.json.new.$$" <<RECEIPT
{
  "receipt_version": 1,
  "channel": "script",
  "bin_dir": "${J_BIN_DIR}",
  "server_url": "${J_SERVER}",
  "releases_url": "${J_RELEASES}",
  "releases_origin": "${J_ORIGIN}",${SUPERVISOR_LINE}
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
}

stop_staged_daemon "${STAGE_DIR}/${DAEMON}"

mkdir -p "$BIN_DIR"
BIN_DIR="$(CDPATH= cd -- "$BIN_DIR" && pwd)"

for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
  if [ -f "${STAGE_DIR}/${bin}" ]; then
    if ! install -m 0755 "${STAGE_DIR}/${bin}" "${BIN_DIR}/.${bin}.new.$$"; then
      for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
      printf 'Could not stage %s/%s.\n' "$BIN_DIR" "$bin" >&2
      exit 1
    fi
  fi
done

PROMOTED=""
INSTALLED_LIST=""
for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
  [ -f "${BIN_DIR}/.${bin}.new.$$" ] || continue
  if ! mv -f "${BIN_DIR}/.${bin}.new.$$" "${BIN_DIR}/${bin}"; then
    for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
    for b2 in $PROMOTED; do rm -f "${BIN_DIR}/${b2}" 2>/dev/null || true; done
    printf 'Could not install %s/%s.\n' "$BIN_DIR" "$bin" >&2
    exit 1
  fi
  PROMOTED="${PROMOTED} ${bin}"
  if [ -n "$INSTALLED_LIST" ]; then
    INSTALLED_LIST="${INSTALLED_LIST},\"${bin}\""
  else
    INSTALLED_LIST="\"${bin}\""
  fi
done

if [ -f "${META}/${UPDATER}" ]; then
  install -m 0755 "${META}/${UPDATER}" "${BIN_DIR}/.${UPDATER}.new.$$"
  mv -f "${BIN_DIR}/.${UPDATER}.new.$$" "${BIN_DIR}/${UPDATER}"
fi

write_receipt "$SUPERVISOR"

if [ "$OS_KIND" = "linux" ]; then
  if [ -f "${META}/${SLUG}-url-handler.desktop" ]; then
    mkdir -p "$APP_DIR"
    cp "${META}/${SLUG}-url-handler.desktop" "${APP_DIR}/${SLUG}-url-handler.desktop"
    if command -v xdg-mime >/dev/null 2>&1; then
      xdg-mime default "${SLUG}-url-handler.desktop" "x-scheme-handler/${URL_SCHEME}" >/dev/null 2>&1 || true
    fi
  fi
  if [ -f "${META}/${DAEMON}.service" ]; then
    mkdir -p "$SYSTEMD_DIR"
    cp "${META}/${DAEMON}.service" "${SYSTEMD_DIR}/${DAEMON}.service"
    if [ -f "${META}/${TRAY}.service" ] && [ -x "${BIN_DIR}/${TRAY}" ]; then
      cp "${META}/${TRAY}.service" "${SYSTEMD_DIR}/${TRAY}.service"
    fi
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user enable --now "${DAEMON}.service" >/dev/null 2>&1 || true
    systemctl --user restart "${DAEMON}.service" >/dev/null 2>&1 || true
    if [ -x "${BIN_DIR}/${TRAY}" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
      systemctl --user enable --now "${TRAY}.service" >/dev/null 2>&1 || true
      systemctl --user restart "${TRAY}.service" >/dev/null 2>&1 || true
    fi
    daemon_listens || true
  elif [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
    start_daemon_detached "${BIN_DIR}/${DAEMON}" || true
    daemon_listens || true
  fi
elif [ "$OS_KIND" = "darwin" ] && [ -f "${META}/dev.agentchat.daemon.plist" ]; then
  PLIST_DIR="${HOME}/Library/LaunchAgents"
  PLIST="${PLIST_DIR}/dev.agentchat.daemon.plist"
  mkdir -p "$PLIST_DIR" "$STATE_DIR"
  cp "${META}/dev.agentchat.daemon.plist" "${PLIST}.new.$$"
  chmod 0644 "${PLIST}.new.$$"
  mv -f "${PLIST}.new.$$" "$PLIST"
  if [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
    mac_uid="$(id -u)"
    launchctl bootout "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1 || true
    boot_ok=0
    boot_tries=0
    while [ "$boot_tries" -lt 3 ]; do
      if launchctl bootstrap "gui/${mac_uid}" "$PLIST" >/dev/null 2>&1; then
        boot_ok=1
        break
      fi
      boot_tries=$(( boot_tries + 1 ))
      sleep 0.3 2>/dev/null || sleep 1
    done
    if [ "$boot_ok" -eq 1 ]; then
      launchctl enable "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1 || true
      launchctl kickstart -k "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1 || true
    else
      write_receipt "on_demand"
      start_daemon_detached "${BIN_DIR}/${DAEMON}" || true
    fi
    daemon_listens || true
  fi
elif [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
  start_daemon_detached "${BIN_DIR}/${DAEMON}" || true
  daemon_listens || true
fi

printf '1\n' > "${TMP_DIR}/committed"
COMMIT_SCRIPT
  chmod 0700 "${TMP_DIR}/commit-install.sh"

  inst_rc=0
  "${TMP_DIR}/stage/${INSTALLER}" \
    --agentchat-bin "${TMP_DIR}/stage/${CLI}" \
    --install-commit "${TMP_DIR}/commit-install.sh" \
    --installed-bin "${BIN_DIR}/${CLI}" \
    --server "$SERVER" </dev/tty || inst_rc=$?
  if [ -f "${TMP_DIR}/committed" ]; then
    print_path_hint
  fi
  exit "$inst_rc"
fi

mkdir -p "$BIN_DIR"
BIN_DIR="$(CDPATH= cd -- "$BIN_DIR" && pwd)"

DELEGATED_UPGRADE=0
if [ "$IS_UPGRADE" -eq 1 ]; then
  UNPACKED_CLI="${TMP_DIR}/stage/${CLI}"
  if "$UNPACKED_CLI" update --help 2>&1 | grep -q -- '--from'; then
    UPDATE_RC=0
    if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
      "$UNPACKED_CLI" update --from "${TMP_DIR}/stage" --bin-dir "$BIN_DIR" --no-restart --force --yes --json >"${TMP_DIR}/update.stdout" 2>"${TMP_DIR}/update.stderr" || UPDATE_RC=$?
    else
      "$UNPACKED_CLI" update --from "${TMP_DIR}/stage" --bin-dir "$BIN_DIR" --force --yes --json >"${TMP_DIR}/update.stdout" 2>"${TMP_DIR}/update.stderr" || UPDATE_RC=$?
    fi
    if [ "$UPDATE_RC" -ne 0 ]; then
      ERR_MSG=""
      if [ -s "${TMP_DIR}/update.stderr" ]; then
        ERR_MSG="$(head -n 5 "${TMP_DIR}/update.stderr" | tr '\n' ' ')"
      elif [ -s "${TMP_DIR}/update.stdout" ]; then
        ERR_MSG="$(head -n 5 "${TMP_DIR}/update.stdout" | tr '\n' ' ')"
      fi
      if [ -n "$ERR_MSG" ]; then
        warn "Installer" "Upgrade refused or rolled back (exit ${UPDATE_RC}): ${ERR_MSG}"
      else
        warn "Installer" "Upgrade refused or rolled back (exit ${UPDATE_RC})."
      fi
      exit 1
    fi
    DELEGATED_UPGRADE=1
  fi
fi

if [ "$DELEGATED_UPGRADE" -eq 1 ]; then
  mkdir -p "$STATE_DIR"
  if [ -n "$SERVER" ]; then
    printf '%s\n' "$SERVER" > "${STATE_DIR}/.server_url.new.$$"
    chmod 0600 "${STATE_DIR}/.server_url.new.$$"
    mv -f "${STATE_DIR}/.server_url.new.$$" "${STATE_DIR}/server_url"
  fi
  if [ -f "${STATE_DIR}/install.json" ]; then
    merge_receipt_metadata "${STATE_DIR}/install.json" "script" "$SERVER" "$RELEASES" "$RELEASES_ORIGIN" "$(detect_supervisor)" || true
  fi
  if [ -s "${TMP_DIR}/update.stdout" ]; then
    if awk '{ buf = buf $0 } END { gsub(/[ \t\r\n]+/, "", buf); exit((buf ~ /"status":"restart_pending"/ || buf ~ /"restart_pending":\["/) ? 0 : 1) }' "${TMP_DIR}/update.stdout"; then
      warn "Service" "Restart pending for ${DAEMON}; restart it when ready."
    fi
  fi
fi

INSTALLED_LIST=""
if [ "$DELEGATED_UPGRADE" -eq 0 ]; then
  # Stage all binaries on the destination filesystem before swapping any target.
  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    if [ -f "${TMP_DIR}/stage/${bin}" ]; then
      if ! install -m 0755 "${TMP_DIR}/stage/${bin}" "${BIN_DIR}/.${bin}.new.$$"; then
        for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
        warn "Installer" "Could not stage ${BIN_DIR}/${bin}."
        exit 1
      fi
    fi
  done

  # Back up every existing target (including symlinks) BEFORE promoting any file.
  ABSENT_LIST=""
  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    [ -f "${BIN_DIR}/.${bin}.new.$$" ] || continue
    if [ -e "${BIN_DIR}/${bin}" ] || [ -L "${BIN_DIR}/${bin}" ]; then
      if ! cp -P "${BIN_DIR}/${bin}" "${TMP_DIR}/rollback/${bin}"; then
        for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
        warn "Installer" "Could not back up existing ${BIN_DIR}/${bin}; aborted before modifying install."
        exit 1
      fi
    else
      ABSENT_LIST="${ABSENT_LIST} ${bin}"
    fi
  done

  PROMOTED=""
  rollback_swap() {
    rb_err=0
    for b2 in $REQUIRED_BINS $OPTIONAL_BINS; do rm -f "${BIN_DIR}/.${b2}.new.$$"; done
    for b2 in $PROMOTED; do
      case " ${ABSENT_LIST} " in
        *" ${b2} "*)
          rm -f "${BIN_DIR}/${b2}" || rb_err=1
          ;;
        *)
          if [ -L "${TMP_DIR}/rollback/${b2}" ]; then
            if ! (cp -P "${TMP_DIR}/rollback/${b2}" "${BIN_DIR}/.${b2}.rb.$$" && mv -f "${BIN_DIR}/.${b2}.rb.$$" "${BIN_DIR}/${b2}"); then
              rm -f "${BIN_DIR}/.${b2}.rb.$$" 2>/dev/null || true
              rb_err=1
            fi
          elif [ -f "${TMP_DIR}/rollback/${b2}" ]; then
            if ! (cp -P "${TMP_DIR}/rollback/${b2}" "${BIN_DIR}/.${b2}.rb.$$" && chmod 0755 "${BIN_DIR}/.${b2}.rb.$$" && mv -f "${BIN_DIR}/.${b2}.rb.$$" "${BIN_DIR}/${b2}"); then
              rm -f "${BIN_DIR}/.${b2}.rb.$$" 2>/dev/null || true
              rb_err=1
            fi
          else
            rb_err=1
          fi
          ;;
      esac
    done
    if [ "$rb_err" -ne 0 ]; then
      PRESERVE_ROLLBACK=1
      warn "Installer" "Rollback encountered errors; backups preserved in ${TMP_DIR}/rollback."
    fi
  }

  for bin in $REQUIRED_BINS $OPTIONAL_BINS; do
    [ -f "${BIN_DIR}/.${bin}.new.$$" ] || continue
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
  if [ -n "$INSTALLED_LIST" ]; then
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
    SUPERVISOR="$(detect_supervisor)"
    SUPERVISOR_LINE=""
    if [ -n "$SUPERVISOR" ]; then
      SUPERVISOR_LINE="
  \"supervisor\": \"${SUPERVISOR}\","
    fi
    cat > "${STATE_DIR}/.install.json.new.$$" <<RECEIPT
{
  "receipt_version": 1,
  "channel": "script",
  "bin_dir": "${J_BIN_DIR}",
  "server_url": "${J_SERVER}",
  "releases_url": "${J_RELEASES}",
  "releases_origin": "${J_ORIGIN}",${SUPERVISOR_LINE}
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
fi

# Unified safe updater wrapper:
# - Resolves sibling CLI relative to this script (no embedded BIN_DIR).
# - Probes `update --help` before running `update`, so updater refusals or `--check` exit codes
#   propagate directly and NEVER silently fall through to a remote reinstall.
# - Falls back to `/install/unix` only when the installed CLI predates `update` and `--check`,
#   `--rollback`, or `--json` were not requested.
QUOTED_SERVER="$(sh_quote "$SERVER")"
stage_updater_wrapper "${BIN_DIR}/.${UPDATER}.new.$$"
mv -f "${BIN_DIR}/.${UPDATER}.new.$$" "${BIN_DIR}/${UPDATER}"

if [ "$CUSTOM_BIN_DIR" -eq 0 ] && [ "$MANAGED_HOST" -eq 1 ]; then
  if ! write_host_profile; then
    warn "Service" "Could not write ${CONFIG_DIR}/host-profile.json."
  fi
  if [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
    if start_daemon_detached "${BIN_DIR}/${DAEMON}" && daemon_listens; then
      row "Service" "Running in the background"
    else
      warn "Service" "The background service did not start. See ${STATE_DIR}/daemon.log, then start it with: $(sh_quote "${BIN_DIR}/${DAEMON}") --daemonize"
    fi
  fi
elif [ "$CUSTOM_BIN_DIR" -eq 0 ] && [ "$os" = "linux" ]; then
  # Register the freedesktop URL scheme handler independently of systemd availability.
  mkdir -p "$APP_DIR"
  stage_linux_units "${TMP_DIR}/meta"
  cp "${TMP_DIR}/meta/${SLUG}-url-handler.desktop" "${APP_DIR}/${SLUG}-url-handler.desktop"
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default "${SLUG}-url-handler.desktop" "x-scheme-handler/${URL_SCHEME}" >/dev/null 2>&1 || true
  fi

  if [ -f "${TMP_DIR}/meta/${DAEMON}.service" ]; then
    mkdir -p "$SYSTEMD_DIR"
    cp "${TMP_DIR}/meta/${DAEMON}.service" "${SYSTEMD_DIR}/${DAEMON}.service"
    if [ -f "${TMP_DIR}/meta/${TRAY}.service" ] && [ -x "${BIN_DIR}/${TRAY}" ]; then
      cp "${TMP_DIR}/meta/${TRAY}.service" "${SYSTEMD_DIR}/${TRAY}.service"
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
  if [ ! -f /usr/share/polkit-1/actions/dev.agentchat.policy ] || ! grep -q 'dev.agentchat.approve-action' /usr/share/polkit-1/actions/dev.agentchat.policy 2>/dev/null; then
    POLKIT_CMD="p=\"\$($(sh_quote "${BIN_DIR}/${DAEMON}") print-polkit-policy)\" && [ -n \"\$p\" ] && printf '%s\\n' \"\$p\" | sudo tee /usr/share/polkit-1/actions/dev.agentchat.policy >/dev/null && sudo chmod 0644 /usr/share/polkit-1/actions/dev.agentchat.policy"
    printf '  %s·%s %s%-10s%s %s\n' "$M" "$R" "$M" "Polkit" "$R" "Optional OS confirmation policy is not installed yet."
    printf '    %-10s %s\n' "" "To confirm standing permission changes in the tray, run:"
    printf '    %-10s %s\n' "" "$POLKIT_CMD"
  fi
elif [ "$CUSTOM_BIN_DIR" -eq 0 ] && [ "$os" = "darwin" ]; then
  if [ "${AGENTCHAT_NO_LAUNCHD:-0}" != "1" ] && has_gui_launchd; then
    PLIST_DIR="${HOME}/Library/LaunchAgents"
    PLIST="${PLIST_DIR}/dev.agentchat.daemon.plist"
    SKIP_UNITS=0
    XML_DAEMON="$(xml_escape "${BIN_DIR}/${DAEMON}")"
    if [ "$CUSTOM_BIN_DIR" -eq 1 ] && [ -f "$PLIST" ]; then
      if ! grep -F -q "<string>${XML_DAEMON}</string>" "$PLIST" 2>/dev/null; then
        SKIP_UNITS=1
        printf '  %s·%s %s%-10s%s %s\n' "$M" "$R" "$M" "Service" "$R" "Skipped overwriting existing LaunchAgent pointing to another install."
      fi
    fi
    if [ "$SKIP_UNITS" -eq 0 ]; then
      mkdir -p "$PLIST_DIR" "$STATE_DIR"
      stage_macos_plist "${PLIST}.new.$$"
      chmod 0644 "${PLIST}.new.$$"
      mv -f "${PLIST}.new.$$" "$PLIST"
      if [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
        mac_uid="$(id -u)"
        launchctl bootout "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1 || true
        boot_ok=0
        boot_tries=0
        while [ "$boot_tries" -lt 3 ]; do
          if launchctl bootstrap "gui/${mac_uid}" "$PLIST" >/dev/null 2>&1; then
            boot_ok=1
            break
          fi
          boot_tries=$(( boot_tries + 1 ))
          sleep 0.3 2>/dev/null || sleep 1
        done
        if [ "$boot_ok" -eq 1 ]; then
          launchctl enable "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1 || true
          if launchctl kickstart -k "gui/${mac_uid}/dev.agentchat.daemon" >/dev/null 2>&1; then
            row "Service" "Running via LaunchAgent"
          else
            warn "Service" "The LaunchAgent did not start."
            printf '    %-10s %s\n' "" "Check it with: launchctl print gui/${mac_uid}/dev.agentchat.daemon"
          fi
        else
          warn "Service" "Could not load the LaunchAgent (Background Items may be disabled); falling back to on-demand start."
          merge_receipt_metadata "${STATE_DIR}/install.json" "script" "$SERVER" "$RELEASES" "$RELEASES_ORIGIN" "on_demand" || true
          if start_daemon_detached "${BIN_DIR}/${DAEMON}" && daemon_listens; then
            row "Service" "Running in the background"
          else
            warn "Service" "The background service did not start. See ${STATE_DIR}/daemon.log, then start it with: $(sh_quote "${BIN_DIR}/${DAEMON}") --daemonize"
          fi
        fi
      fi
    fi
  elif [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "${STATE_DIR}/daemon.disabled" ]; then
    if start_daemon_detached "${BIN_DIR}/${DAEMON}" && daemon_listens; then
      row "Service" "Running in the background"
    else
      warn "Service" "The background service did not start. See ${STATE_DIR}/daemon.log, then start it with: $(sh_quote "${BIN_DIR}/${DAEMON}") --daemonize"
    fi
  fi
fi

print_path_hint

if [ "$SETUP" -eq 0 ]; then
  row "Updated" "${VER:-latest} in ${BIN_DIR}"
  printf '\n'
  exit 0
fi

# No interactive setup here: a bot runs commands without a terminal, and the
# owner approves the sign-in from their own browser.
if [ "$MANAGED_HOST" -eq 1 ]; then
  if [ "$IS_UPGRADE" -eq 1 ]; then
    row "Updated" "${VER:-latest} in ${BIN_DIR}"
    printf '\n'
    exit 0
  fi
  printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Two steps finish the setup:"
  printf '    %-10s %s\n' "" "1. Run this, then open the link it prints in your own browser:"
  printf '    %-10s    %s setup --no-browser --server %s\n' "" "$(sh_quote "${BIN_DIR}/${CLI}")" "$QUOTED_SERVER"
  printf '    %-10s %s\n' "" "2. Add this as a stdio MCP server, with each bot's own name:"
  printf '    %-10s    %s --grokbot=<bot-name>\n\n' "" "$(sh_quote "${BIN_DIR}/${MCP}")"
  exit 0
fi

# Already installed AND configured/signed in: finish the upgrade smoothly
# without reopening the first-run wizard. If binaries exist on disk (e.g. from
# --no-setup) but the device is not signed in yet, continue to setup!
if [ "$IS_UPGRADE" -eq 1 ] && is_device_configured "${BIN_DIR}/${CLI}"; then
  row "Updated" "${VER:-latest} in ${BIN_DIR}"
  printf '\n'
  exit 0
fi

if [ -x "${BIN_DIR}/${INSTALLER}" ] && is_interactive_tty; then
  cleanup
  trap - EXIT INT TERM
  exec "${BIN_DIR}/${INSTALLER}" --server "$SERVER" </dev/tty
fi

QUOTED_INSTALLER="$(sh_quote "${BIN_DIR}/${INSTALLER}")"
printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Run this in a terminal window to finish setup:"
printf '    %-10s %s --server %s\n\n' "" "$QUOTED_INSTALLER" "$QUOTED_SERVER"
