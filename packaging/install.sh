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
#   --server <url>          offer this self-hosted server on the Sign in step
#   --from <dir>            install binaries already on this machine (no download)
#   --bin-dir <dir>         where to install (default: ~/.local/bin)
#   --releases <url>        where release archives are published
#   --allow-origin-change   allow changing the pinned release origin
#   --no-setup              install only; do not start the interactive setup
set -eu

BRAND="Agent Chat"
REQUIRED="agentchat agentchatd agentchat-mcp agentchat-install"
OPTIONAL="agentchat-tray"
RELEASES="${AGENTCHAT_RELEASES_URL:-https://github.com/fitzzz/agent-chat/releases/latest/download}"
BIN_DIR="${AGENTCHAT_BIN_DIR:-$HOME/.local/bin}"
CUSTOM_BIN_DIR=0
if [ -n "${AGENTCHAT_BIN_DIR:-}" ]; then
  CUSTOM_BIN_DIR=1
fi
FROM=""
SERVER=""
SETUP=1
ALLOW_ORIGIN_CHANGE=0
WANT_MANAGED=0
PROBE_ROOT="${AGENTCHAT_INSTALL_PROBE_ROOT:-}"

usage() {
  cat <<'USAGE'
Agent Chat installer for Linux and macOS.

  --server <url>          offer this self-hosted server on the Sign in step
  --from <dir>            install binaries already on this machine (no download)
  --bin-dir <dir>         where to install (default: ~/.local/bin)
  --releases <url>        where release archives are published
  --allow-origin-change   allow changing the pinned release origin
  --no-setup              install only; do not start the interactive setup
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --server)
      [ $# -ge 2 ] || { printf 'Missing value for --server\n' >&2; exit 2; }
      SERVER="$2"; shift 2 ;;
    --server=*) SERVER="${1#--server=}"; shift ;;
    --from)
      [ $# -ge 2 ] || { printf 'Missing value for --from\n' >&2; exit 2; }
      FROM="$2"; shift 2 ;;
    --from=*) FROM="${1#--from=}"; shift ;;
    --bin-dir)
      [ $# -ge 2 ] || { printf 'Missing value for --bin-dir\n' >&2; exit 2; }
      BIN_DIR="$2"; CUSTOM_BIN_DIR=1; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#--bin-dir=}"; CUSTOM_BIN_DIR=1; shift ;;
    --releases)
      [ $# -ge 2 ] || { printf 'Missing value for --releases\n' >&2; exit 2; }
      RELEASES="$2"; shift 2 ;;
    --releases=*) RELEASES="${1#--releases=}"; shift ;;
    --allow-origin-change) ALLOW_ORIGIN_CHANGE=1; shift ;;
    --no-setup) SETUP=0; shift ;;
    --grokbot) WANT_MANAGED=1; shift ;;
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
LOCK_DIR=""
LOCK_OWNED=0
PRESERVE_ROLLBACK=0
INSTALLED=0
CONSENT_DEFERRED=0
HAD_STATE=1
HAD_DATA=1
HAD_CONFIG=1
STAGED=""
STATE_DIR=""
DATA_DIR=""
CONFIG_DIR=""
cleanup() {
  if [ "$CONSENT_DEFERRED" -eq 1 ] && [ -n "$TMP" ] && [ ! -f "$TMP/committed" ]; then
    if [ -n "$STAGED" ]; then
      stop_staged_daemon "$STAGED/agentchatd"
    fi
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
  if [ "$LOCK_OWNED" -eq 1 ] && [ -n "$LOCK_DIR" ] && [ -d "$LOCK_DIR" ]; then
    LOCK_OWNED=0
    rmdir "$LOCK_DIR" 2>/dev/null || true
  fi
  if [ -n "$TMP" ] && [ -d "$TMP" ]; then
    if [ "$PRESERVE_ROLLBACK" -eq 1 ] && [ -d "$TMP/rollback" ]; then
      rm -rf "$TMP/unpack" "$TMP/staged" "$TMP/meta" "$TMP/SHA256SUMS" "$TMP/version.txt" "$TMP/update.stdout" "$TMP/update.stderr" 2>/dev/null || true
    else
      rm -rf "$TMP"
    fi
  fi
}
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

has_ctrl() {
  printf '%s' "$1" | LC_ALL=C awk '
    BEGIN { bad = 0 }
    {
      if (NR > 1) { bad = 1; exit }
      for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        if (c < " " || c == "\177") { bad = 1; exit }
      }
    }
    END { exit(bad ? 0 : 1) }
  '
}

sh_quote() {
  case "$1" in
    *[!A-Za-z0-9_./:@=+-]*|"")
      printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
      ;;
    *)
      printf '%s' "$1"
      ;;
  esac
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
  escaped=$(printf '%s' "$1" | awk '
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/%/, "%%")
      printf "%s", $0
    }
  ')
  case "$1" in
    *" "*|*"	"*|*\"*|*\'*|*\\*) printf '"%s"' "$escaped" ;;
    *) printf '%s' "$escaped" ;;
  esac
}

desktop_escape_arg() {
  escaped=$(printf '%s' "$1" | awk '
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\$/, "\\$")
      gsub(/`/, "\\`")
      gsub(/%/, "%%")
      printf "%s", $0
    }
  ')
  case "$1" in
    *" "*|*"	"*|*\"*|*\'*|*\\*|*\`*|*\$*|*\<*|*\>*|*\~*|*\|*|*\&*|*\;*|*\**|*\?*|*\#*|*\(*|*\)*) printf '"%s"' "$escaped" ;;
    *) printf '%s' "$escaped" ;;
  esac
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
  case "$1" in
    https://*)
      if have curl; then
        curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 -o "$2" "$1"
      elif have wget; then
        if wget --help 2>&1 | grep -q -- '--https-only'; then
          wget -q --https-only -O "$2" "$1"
        else
          wget -q --max-redirect=0 -O "$2" "$1"
        fi
      else
        return 127
      fi
      ;;
    file://*)
      fpath="${1#file://}"
      [ -f "$fpath" ] && [ ! -L "$fpath" ] || return 1
      cp "$fpath" "$2"
      ;;
    *)
      return 22
      ;;
  esac
}

validate_server_url() {
  s_url="$1"
  [ -n "$s_url" ] || return 1
  case "$s_url" in
    *[!A-Za-z0-9._~:/?#\[\]@%+=,-]*) return 1 ;;
  esac
  s_auth=$(printf '%s' "$s_url" | awk -F/ '{print $3}')
  case "$s_auth" in
    ""|*@*) return 1 ;;
  esac
  case "$s_url" in
    https://?*) return 0 ;;
    http://127.0.0.1|http://127.0.0.1:*|http://127.0.0.1/*) return 0 ;;
    http://localhost|http://localhost:*|http://localhost/*) return 0 ;;
    http://\[::1\]|http://\[::1\]:*|http://\[::1\]/*) return 0 ;;
    *) return 1 ;;
  esac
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

merge_receipt_metadata() {
  receipt_path="$1"
  r_channel="$2"
  r_server="$3"
  r_releases="$4"
  r_origin="$5"
  r_supervisor="$6"
  tmp_out="${receipt_path}.new.$$"
  [ -f "$receipt_path" ] || return 0
  if have python3; then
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
  elif have node; then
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
  elif have jq; then
    if jq --arg ch "$r_channel" --arg srv "$r_server" --arg rel "$r_releases" --arg orig "$r_origin" --arg sup "$r_supervisor" \
      '.channel = $ch | (if $srv != "" then .server_url = $srv else . end) | (if $rel != "" then .releases_url = $rel else . end) | (if $orig != "" then .releases_origin = $orig else . end) | (if $sup != "" then .supervisor = $sup else . end)' \
      "$receipt_path" > "$tmp_out" 2>/dev/null; then
      chmod 0600 "$tmp_out"
      mv -f "$tmp_out" "$receipt_path"
      return 0
    fi
    rm -f "$tmp_out" 2>/dev/null || true
  fi
  j_ch=$(json_escape "$r_channel")
  j_srv=$(json_escape "$r_server")
  j_rel=$(json_escape "$r_releases")
  j_orig=$(json_escape "$r_origin")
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
  elif [ "$MANAGED_HOST" -eq 0 ] && [ -d "$PROBE_ROOT/run/systemd/system" ] && [ -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/agentchatd.service" ]; then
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
  case ":$PATH:" in
    *":$BIN_DIR:"*)
      active_cli=$(command -v agentchat 2>/dev/null || true)
      if [ -n "$active_cli" ] && [ "$active_cli" != "$BIN_DIR/agentchat" ]; then
        warn "PATH" "$active_cli appears before $BIN_DIR/agentchat on PATH."
        more "Put $BIN_DIR earlier in PATH so the newly installed CLI is used."
      fi
      ;;
    *)
      if [ "$os" = "darwin" ]; then
        if [ "$BIN_DIR" = "$HOME/.local/bin" ]; then
          warn "PATH" "Add ~/.local/bin to your zsh PATH: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
        else
          warn "PATH" "Add $BIN_DIR to your zsh PATH: echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
        fi
      else
        warn "PATH" "Add $BIN_DIR to your PATH."
      fi
      ;;
  esac
}

stage_linux_units() {
  out_dir="$1"
  mkdir -p "$out_dir"
  EXEC_DAEMON=$(systemd_escape_arg "$BIN_DIR/agentchatd")
  EXEC_TRAY=$(systemd_escape_arg "$BIN_DIR/agentchat-tray")
  EXEC_CLI=$(desktop_escape_arg "$BIN_DIR/agentchat")

  cat > "$out_dir/agentchatd.service" <<UNIT_DAEMON
[Unit]
Description=Agent Chat daemon
Documentation=https://github.com/agent-chat/agent-chat
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$EXEC_DAEMON
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=default.target
UNIT_DAEMON

  cat > "$out_dir/agentchat-tray.service" <<UNIT_TRAY
[Unit]
Description=Agent Chat tray
PartOf=graphical-session.target
After=graphical-session.target agentchatd.service
Wants=agentchatd.service

[Service]
Type=simple
ExecStart=$EXEC_TRAY
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
UNIT_TRAY

  cat > "$out_dir/agentchat-url-handler.desktop" <<URL_HANDLER
[Desktop Entry]
Type=Application
Name=Agent Chat
Comment=Open Agent Chat share links
Exec=$EXEC_CLI open-url %u
Icon=agentchat-idle-symbolic
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/agentchat;
Categories=Network;Chat;
URL_HANDLER
}

stage_macos_plist() {
  out_plist="$1"
  XML_DAEMON=$(xml_escape "$BIN_DIR/agentchatd")
  LAUNCHD_PATH=$(build_macos_launchd_path "$BIN_DIR")
  XML_PATH=$(xml_escape "$LAUNCHD_PATH")
  XML_LOG=$(xml_escape "$STATE_DIR/daemon.log")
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

validate_releases_url() {
  case "$1" in
    https://*|file://*) ;;
    *) fail "Installer" "Release URL must start with https:// (or file:// for offline testing)." "Got $1" ;;
  esac
  if has_ctrl "$1"; then
    fail "Installer" "Release URL contains control characters."
  fi
}

# Validate server override before mutating anything on disk.
if [ -n "$SERVER" ]; then
  if has_ctrl "$SERVER"; then
    fail "Installer" "Server URL contains control characters."
  fi
  if ! validate_server_url "$SERVER"; then
    fail "Installer" "Server URL must use credential-free https:// (or loopback http://)." "Got $SERVER"
  fi
  SERVER="${SERVER%/}"
fi

if has_ctrl "$BIN_DIR"; then
  fail "Installer" "Install directory path contains control characters."
fi
if ! choose_instance_dirs; then
  fail "Installer" "AGENTCHAT_HOME must be a full path without \"..\", and AGENTCHAT_PROFILE a lowercase name."
fi

printf '\n  🤖 %s%s%s\n\n' "$B" "$BRAND" "$R"
pause 0.25

# 1. Which system is this?
OS=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$OS" in
  Linux)
    os="linux"; OS_NAME="Linux"
    ;;
  Darwin)
    os="darwin"; OS_NAME="macOS"
    ;;
  *) fail "System" "$OS is not supported by this installer." "On Windows, use install.ps1." ;;
esac
# PortablePaths uses etcetera XDG strategy on both Linux and macOS.
# Isolate secondary custom --bin-dir installs from an active live install's state dir
# while keeping first-time custom installs in an empty HOME using XDG state.
STATE_DIR="$LIVE_STATE_DIR"
ISOLATED_STATE=0
if [ "$CUSTOM_BIN_DIR" -eq 1 ]; then
  CANON_BIN=$(canon_path "$BIN_DIR")
  CANON_DEFAULT_BIN=$(canon_path "$HOME/.local/bin")
  if [ -f "$LIVE_STATE_DIR/install.json" ]; then
    LIVE_BIN=$(awk -F'"' '/"bin_dir"[ \t]*:/ { print $4; exit }' "$LIVE_STATE_DIR/install.json" 2>/dev/null || true)
    if [ -n "$LIVE_BIN" ]; then
      CANON_LIVE_BIN=$(canon_path "$LIVE_BIN")
      if [ "$CANON_LIVE_BIN" != "$CANON_BIN" ]; then
        STATE_DIR="$BIN_DIR/.agentchat-state"
        ISOLATED_STATE=1
      fi
    fi
  elif [ -e "$LIVE_STATE_DIR/ipc.cookie" ] || [ -e "$LIVE_STATE_DIR/daemon.endpoint" ]; then
    if [ "$CANON_BIN" != "$CANON_DEFAULT_BIN" ]; then
      STATE_DIR="$BIN_DIR/.agentchat-state"
      ISOLATED_STATE=1
    fi
  fi
fi
case "$ARCH" in
  x86_64|amd64) arch="x86_64" ;;
  arm64|aarch64) arch="aarch64" ;;
  *) fail "System" "$ARCH processors are not supported yet." ;;
esac
if [ "$os" = "darwin" ] && [ "$arch" = "x86_64" ]; then
  if [ "$(sysctl -in hw.optional.arm64 2>/dev/null || true)" = "1" ] ||
     [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
    arch="aarch64"
  fi
fi
row "System" "$OS_NAME $arch"
if [ "$os" = "darwin" ]; then
  OPTIONAL=""
fi
if is_managed_host; then
  MANAGED_HOST=1
  OPTIONAL=""
elif [ "$WANT_MANAGED" -eq 1 ]; then
  note "Service" "This computer manages its own services, so the regular setup is used."
fi
pause 0.3

# 2. Get the binaries: the release archive, or a folder already on this PC.
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t agentchat)
chmod 0700 "$TMP" 2>/dev/null || true
SRC="$TMP/unpack"
STAGED="$TMP/staged"
ROLLBACK="$TMP/rollback"
mkdir -p "$SRC" "$STAGED" "$ROLLBACK"

# Resolve one binary uniquely inside SRC as a regular non-symlink file.
# Writes result to RESOLVED_BIN directly (no subshell, so fail prints cleanly).
RESOLVED_BIN=""
resolve_bin() {
  RESOLVED_BIN=""
  name="$1"
  matches="$TMP/matches.txt"
  find "$SRC" -name "$name" ! -type d 2>/dev/null > "$matches" || true
  count=$(wc -l < "$matches" | tr -d ' ')
  if [ "$count" -eq 0 ]; then
    return 0
  fi
  if [ "$count" -gt 1 ]; then
    fail "Installer" "Multiple copies of $name were found in the release."
  fi
  hit=$(cat "$matches")
  if [ -L "$hit" ] || [ ! -f "$hit" ]; then
    fail "Verified" "$name must be a regular file, not a symlink or special file."
  fi
  RESOLVED_BIN="$hit"
}

lookup_sum() {
  sums_file="$1"
  rel_path="$2"
  base_name="$3"
  awk -v rel="$rel_path" -v base="$base_name" '
    {
      h = $1
      n = $2
      sub(/^\*/, "", n)
      sub(/^\.\//, "", n)
      if (n == rel || (rel == base && n == base)) {
        if (found && val != h) { print "AMBIGUOUS"; exit }
        found = 1
        val = h
      }
    }
    END { if (found) print val }
  ' "$sums_file"
}

CHANNEL="script"
ARCHIVE_SHA=""
VERSION_STR=""

if [ -n "$FROM" ]; then
  CHANNEL="local"
  [ -d "$FROM" ] || fail "Installer" "$FROM is not a folder."
  SRC=$(CDPATH= cd -- "$FROM" && pwd)
  if [ -f "$SRC/version.txt" ]; then
    VERSION_STR=$(awk '{print $1; exit}' "$SRC/version.txt" 2>/dev/null || true)
  fi
  total=0
  for bin in $REQUIRED $OPTIONAL; do
    resolve_bin "$bin"
    src="$RESOLVED_BIN"
    if [ -z "$src" ]; then
      case " $REQUIRED " in
        *" $bin "*) fail "Installer" "$bin is missing from $SRC." ;;
        *) continue ;;
      esac
    fi
    cp "$src" "$STAGED/$bin"
    chmod 0755 "$STAGED/$bin"
    printf '%s\n' "${src#"$SRC/"}" > "$STAGED/$bin.rel"
    total=$(( total + $(wc -c < "$STAGED/$bin" | tr -d ' ') ))
  done
  row "Installer" "$(megabytes "$total")"
  pause 0.3
  if [ -f "$SRC/SHA256SUMS" ]; then
    for bin in $REQUIRED $OPTIONAL; do
      [ -f "$STAGED/$bin" ] || continue
      rel=$(cat "$STAGED/$bin.rel")
      want=$(lookup_sum "$SRC/SHA256SUMS" "$rel" "$bin")
      got=$(sha256_of "$STAGED/$bin")
      if [ -z "$want" ] || [ "$want" = "AMBIGUOUS" ] || [ -z "$got" ] || [ "$want" != "$got" ]; then
        fail "Verified" "The checksum for $rel does not match."
      fi
    done
    row "Verified" "$(short_sum "$(sha256_of "$STAGED/agentchat-install")")"
  else
    note "Local" "From $SRC, no checksum list"
  fi
else
  validate_releases_url "$RELEASES"
  case "$RELEASES" in
    file://*) RELEASES_ORIGIN="$RELEASES" ;;
    *://*) RELEASES_ORIGIN=$(printf '%s' "$RELEASES" | awk -F/ '{print tolower($1 "//" $3)}') ;;
    *) RELEASES_ORIGIN="" ;;
  esac
  if [ "$ALLOW_ORIGIN_CHANGE" -eq 0 ] && [ -n "$RELEASES_ORIGIN" ] && [ -f "$STATE_DIR/install.json" ]; then
    PINNED_ORIGIN=$(awk -F'"' '/"releases_origin"[ \t]*:/ { print tolower($4); exit }' "$STATE_DIR/install.json" 2>/dev/null || true)
    if [ -n "$PINNED_ORIGIN" ] && [ "$PINNED_ORIGIN" != "$RELEASES_ORIGIN" ]; then
      fail "Verified" "Release origin changed from pinned $PINNED_ORIGIN to $RELEASES_ORIGIN." "Re-run with --allow-origin-change if this migration is intentional."
    fi
  fi
  case "$RELEASES" in
    https://*) have curl || have wget || fail "Installer" "This needs curl or wget." "Install one of them and run this again." ;;
  esac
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
  want=$(lookup_sum "$TMP/SHA256SUMS" "$ARCHIVE" "$ARCHIVE")
  got=$(sha256_of "$TMP/$ARCHIVE")
  [ -n "$got" ] || fail "Verified" "This needs sha256sum or shasum to check the download."
  [ -n "$want" ] && [ "$want" != "AMBIGUOUS" ] || fail "Verified" "The checksum list has no unique entry for $ARCHIVE."
  [ "$want" = "$got" ] || fail "Verified" "The download does not match its checksum." "Expected $want" "Got      $got"

  # Refuse an archive that tries to write outside its own folder or contains
  # symlinks, hardlinks, devices, or FIFOs.
  if tar -tzf "$TMP/$ARCHIVE" | grep -E '^/|(^|/)\.\.(/|$)|\\' >/dev/null 2>&1; then
    fail "Verified" "The archive contains unsafe paths."
  fi
  if tar -tvzf "$TMP/$ARCHIVE" | awk 'substr($1, 1, 1) !~ /^[-d]$/ { exit 1 }'; then
    :
  else
    fail "Verified" "The archive contains unsupported links or special files."
  fi
  ARCHIVE_SHA="$got"
  if fetch "$RELEASES/version.txt" "$TMP/version.txt" 2>/dev/null; then
    VERSION_STR=$(awk '{print $1; exit}' "$TMP/version.txt" 2>/dev/null || true)
  fi
  tar -xzf "$TMP/$ARCHIVE" -C "$SRC"
  for bin in $REQUIRED $OPTIONAL; do
    resolve_bin "$bin"
    src="$RESOLVED_BIN"
    if [ -z "$src" ]; then
      case " $REQUIRED " in
        *" $bin "*) fail "Installer" "$bin is missing from the release." ;;
        *) continue ;;
      esac
    fi
    cp "$src" "$STAGED/$bin"
    chmod 0755 "$STAGED/$bin"
  done
  row "Verified" "$(short_sum "$got")"
fi
if [ "$os" = "darwin" ] && have xattr; then
  for bin in $REQUIRED $OPTIONAL; do
    [ -f "$STAGED/$bin" ] || continue
    xattr -d com.apple.quarantine "$STAGED/$bin" 2>/dev/null || true
  done
fi
pause 0.3

RECEIPT_ORIGIN=""
RECEIPT_RELEASES=""
if [ "$CHANNEL" = "script" ]; then
  RECEIPT_RELEASES="$RELEASES"
  case "$RELEASES" in
    file://*) RECEIPT_ORIGIN="$RELEASES" ;;
    *://*) RECEIPT_ORIGIN=$(printf '%s' "$RELEASES" | awk -F/ '{print tolower($1 "//" $3)}') ;;
  esac
fi

BIN_DIR=$(canon_path "$BIN_DIR")
if [ "$ISOLATED_STATE" -eq 1 ]; then
  STATE_DIR="$BIN_DIR/.agentchat-state"
fi

IS_UPGRADE=0
if [ -x "$BIN_DIR/agentchat" ]; then
  IS_UPGRADE=1
fi

# Fresh interactive installs stay consent-first: ZERO writes outside $TMP and
# ZERO background services until the user signs in and commits in the TUI.
if [ "$IS_UPGRADE" -eq 0 ] && [ "$SETUP" -eq 1 ] && [ "$MANAGED_HOST" -eq 0 ] && [ "$ISOLATED_STATE" -eq 0 ] && is_interactive_tty; then
  CONSENT_DEFERRED=1
  HAD_STATE=0; [ -e "$STATE_DIR" ] && HAD_STATE=1
  HAD_DATA=0; [ -e "$DATA_DIR" ] && HAD_DATA=1
  HAD_CONFIG=0; [ -e "$CONFIG_DIR" ] && HAD_CONFIG=1

  META="$TMP/meta"
  mkdir -p "$META"
  chmod 0700 "$META"

  COMMIT_SUPERVISOR=$(detect_supervisor)
  if [ "$os" = "linux" ] && has_user_systemd; then
    stage_linux_units "$META"
  elif [ "$os" = "darwin" ] && [ "${AGENTCHAT_NO_LAUNCHD:-0}" != "1" ] && has_gui_launchd; then
    stage_macos_plist "$META/dev.agentchat.daemon.plist"
  fi

  cat > "$TMP/commit-env.sh" <<COMMIT_ENV
TMP=$(sh_quote "$TMP")
STAGED=$(sh_quote "$STAGED")
META=$(sh_quote "$META")
BIN_DIR=$(sh_quote "$BIN_DIR")
STATE_DIR=$(sh_quote "$STATE_DIR")
OS_KIND=$(sh_quote "$os")
REQUIRED=$(sh_quote "$REQUIRED")
OPTIONAL=$(sh_quote "$OPTIONAL")
CHANNEL=$(sh_quote "$CHANNEL")
SERVER=$(sh_quote "$SERVER")
RECEIPT_RELEASES=$(sh_quote "$RECEIPT_RELEASES")
RECEIPT_ORIGIN=$(sh_quote "$RECEIPT_ORIGIN")
VERSION_STR=$(sh_quote "$VERSION_STR")
ARCHIVE_SHA=$(sh_quote "$ARCHIVE_SHA")
SUPERVISOR=$(sh_quote "$COMMIT_SUPERVISOR")
CUSTOM_BIN_DIR=$(sh_quote "$CUSTOM_BIN_DIR")
COMMIT_ENV
  chmod 0600 "$TMP/commit-env.sh"

  cat > "$TMP/commit-install.sh" <<'COMMIT_SCRIPT'
#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/commit-env.sh"

LOCK_DIR=""
LOCK_OWNED=0
commit_cleanup() {
  if [ "$LOCK_OWNED" -eq 1 ] && [ -n "$LOCK_DIR" ] && [ -d "$LOCK_DIR" ]; then
    LOCK_OWNED=0
    rmdir "$LOCK_DIR" 2>/dev/null || true
  fi
}
trap commit_cleanup EXIT
trap 'commit_cleanup; exit 130' INT TERM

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
    socket=$(cat "$STATE_DIR/daemon.endpoint" 2>/dev/null || true)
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
    printf '%s\n' "$SERVER" > "$STATE_DIR/.server_url.new.$$"
    chmod 0600 "$STATE_DIR/.server_url.new.$$"
    mv -f "$STATE_DIR/.server_url.new.$$" "$STATE_DIR/server_url"
  fi
  INSTALLED_AT_MS=$(( $(date +%s) * 1000 ))
  J_CHANNEL=$(json_escape "$CHANNEL")
  J_BIN_DIR=$(json_escape "$BIN_DIR")
  J_SERVER=$(json_escape "$SERVER")
  J_RELEASES=$(json_escape "$RECEIPT_RELEASES")
  J_ORIGIN=$(json_escape "$RECEIPT_ORIGIN")
  J_VER=$(json_escape "$VERSION_STR")
  {
    printf '{\n'
    printf '  "receipt_version": 1,\n'
    printf '  "channel": "%s",\n' "$J_CHANNEL"
    printf '  "bin_dir": "%s",\n' "$J_BIN_DIR"
    if [ -n "$SERVER" ]; then
      printf '  "server_url": "%s",\n' "$J_SERVER"
    fi
    if [ -n "$RECEIPT_RELEASES" ]; then
      printf '  "releases_url": "%s",\n' "$J_RELEASES"
    fi
    if [ -n "$RECEIPT_ORIGIN" ]; then
      printf '  "releases_origin": "%s",\n' "$J_ORIGIN"
    fi
    if [ -n "$r_sup" ]; then
      printf '  "supervisor": "%s",\n' "$r_sup"
    fi
    printf '  "installed_at_ms": %s,\n' "$INSTALLED_AT_MS"
    if [ -n "$VERSION_STR" ] || [ -n "$ARCHIVE_SHA" ]; then
      printf '  "current": {\n'
      printf '    "version": "%s"' "$J_VER"
      if [ -n "$ARCHIVE_SHA" ]; then
        printf ',\n    "archive_sha256": "%s"\n' "$ARCHIVE_SHA"
      else
        printf '\n'
      fi
      printf '  },\n'
    fi
    printf '  "binaries": [%s]\n' "$INSTALLED_JSON"
    printf '}\n'
  } > "$STATE_DIR/.install.json.new.$$"
  chmod 0600 "$STATE_DIR/.install.json.new.$$"
  mv -f "$STATE_DIR/.install.json.new.$$" "$STATE_DIR/install.json"
}

stop_staged_daemon "$STAGED/agentchatd"

mkdir -p "$BIN_DIR"
BIN_DIR=$(CDPATH= cd -- "$BIN_DIR" && pwd)

LOCK_DIR="$BIN_DIR/.agentchat-install.lock"
lock_tries=0
while ! mkdir "$LOCK_DIR" 2>/dev/null; do
  lock_tries=$(( lock_tries + 1 ))
  if [ "$lock_tries" -ge 50 ]; then
    printf 'Another installation into %s is already running.\n' "$BIN_DIR" >&2
    exit 1
  fi
  sleep 0.1 2>/dev/null || true
done
LOCK_OWNED=1

for bin in $REQUIRED $OPTIONAL; do
  [ -f "$STAGED/$bin" ] || continue
  if [ -d "$BIN_DIR/$bin" ]; then
    printf '%s/%s is a directory, not a binary.\n' "$BIN_DIR" "$bin" >&2
    exit 1
  fi
done

for bin in $REQUIRED $OPTIONAL; do
  [ -f "$STAGED/$bin" ] || continue
  if ! cp "$STAGED/$bin" "$BIN_DIR/.$bin.new.$$" || ! chmod 0755 "$BIN_DIR/.$bin.new.$$"; then
    for b2 in $REQUIRED $OPTIONAL; do rm -f "$BIN_DIR/.$b2.new.$$"; done
    printf 'Could not stage %s/%s.\n' "$BIN_DIR" "$bin" >&2
    exit 1
  fi
done

PROMOTED=""
INSTALLED_JSON=""
for bin in $REQUIRED $OPTIONAL; do
  [ -f "$BIN_DIR/.$bin.new.$$" ] || continue
  if ! mv -f "$BIN_DIR/.$bin.new.$$" "$BIN_DIR/$bin"; then
    for b2 in $REQUIRED $OPTIONAL; do rm -f "$BIN_DIR/.$b2.new.$$"; done
    for b2 in $PROMOTED; do rm -f "$BIN_DIR/$b2" 2>/dev/null || true; done
    printf 'Could not write %s/%s.\n' "$BIN_DIR" "$bin" >&2
    exit 1
  fi
  PROMOTED="$PROMOTED $bin"
  if [ -n "$INSTALLED_JSON" ]; then
    INSTALLED_JSON="$INSTALLED_JSON,\"$bin\""
  else
    INSTALLED_JSON="\"$bin\""
  fi
done

write_receipt "$SUPERVISOR"

if [ "$OS_KIND" = "linux" ] && [ -f "$META/agentchatd.service" ]; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  mkdir -p "$UNIT_DIR" "$APP_DIR"
  cp "$META/agentchatd.service" "$UNIT_DIR/agentchatd.service"
  cp "$META/agentchat-tray.service" "$UNIT_DIR/agentchat-tray.service"
  cp "$META/agentchat-url-handler.desktop" "$APP_DIR/agentchat-url-handler.desktop"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable agentchatd.service >/dev/null 2>&1 || true
  systemctl --user restart agentchatd.service >/dev/null 2>&1 || true
  if [ -x "$BIN_DIR/agentchat-tray" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
    systemctl --user enable agentchat-tray.service >/dev/null 2>&1 || true
    systemctl --user restart agentchat-tray.service >/dev/null 2>&1 || true
  fi
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat >/dev/null 2>&1 || true
  fi
  daemon_listens || true
elif [ "$OS_KIND" = "darwin" ] && [ -f "$META/dev.agentchat.daemon.plist" ]; then
  PLIST_DIR="$HOME/Library/LaunchAgents"
  PLIST="$PLIST_DIR/dev.agentchat.daemon.plist"
  mkdir -p "$PLIST_DIR" "$STATE_DIR"
  cp "$META/dev.agentchat.daemon.plist" "$PLIST.new.$$"
  chmod 0644 "$PLIST.new.$$"
  mv -f "$PLIST.new.$$" "$PLIST"
  if [ ! -e "$STATE_DIR/daemon.disabled" ]; then
    mac_uid=$(id -u)
    launchctl bootout "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1 || true
    boot_ok=0
    boot_tries=0
    while [ "$boot_tries" -lt 3 ]; do
      if launchctl bootstrap "gui/$mac_uid" "$PLIST" >/dev/null 2>&1; then
        boot_ok=1
        break
      fi
      boot_tries=$(( boot_tries + 1 ))
      sleep 0.3 2>/dev/null || sleep 1
    done
    if [ "$boot_ok" -eq 1 ]; then
      launchctl enable "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1 || true
      launchctl kickstart -k "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1 || true
    else
      write_receipt "on_demand"
      start_daemon_detached "$BIN_DIR/agentchatd" || true
    fi
    daemon_listens || true
  fi
elif [ ! -e "$STATE_DIR/daemon.disabled" ]; then
  start_daemon_detached "$BIN_DIR/agentchatd" || true
  daemon_listens || true
fi

printf '1\n' > "$TMP/committed"
COMMIT_SCRIPT
  chmod 0700 "$TMP/commit-install.sh"

  set -- "$STAGED/agentchat-install" --agentchat-bin "$STAGED/agentchat" --install-commit "$TMP/commit-install.sh" --installed-bin "$BIN_DIR/agentchat"
  if [ -n "$SERVER" ]; then set -- "$@" --server "$SERVER"; fi
  inst_rc=0
  "$@" </dev/tty || inst_rc=$?
  if [ -f "$TMP/committed" ]; then
    print_path_hint
  fi
  exit "$inst_rc"
fi

# 3. Install for this user. Canonicalize BIN_DIR, acquire an exclusive lock,
# preflight all destinations, stage every new file on the destination
# filesystem, then promote with rollback on any error.
mkdir -p "$BIN_DIR" || fail "Installer" "Could not create $BIN_DIR."
BIN_DIR=$(CDPATH= cd -- "$BIN_DIR" && pwd)
if [ "$ISOLATED_STATE" -eq 1 ]; then
  STATE_DIR="$BIN_DIR/.agentchat-state"
fi

LOCK_DIR="$BIN_DIR/.agentchat-install.lock"
LOCK_OWNED=0
lock_tries=0
while ! mkdir "$LOCK_DIR" 2>/dev/null; do
  lock_tries=$(( lock_tries + 1 ))
  if [ "$lock_tries" -ge 50 ]; then
    fail "Installer" "Another installation into $BIN_DIR is already running."
  fi
  sleep 0.1 2>/dev/null || true
done
LOCK_OWNED=1

DELEGATED_UPGRADE=0
if [ -x "$BIN_DIR/agentchat" ] && [ -x "$STAGED/agentchat" ]; then
  if "$STAGED/agentchat" update --help 2>&1 | grep -q -- '--from'; then
    if [ -n "$VERSION_STR" ]; then
      printf '%s\n' "${VERSION_STR#v}" > "$STAGED/version.txt"
    fi
    UPDATE_RC=0
    if [ "$ISOLATED_STATE" -eq 1 ]; then
      "$STAGED/agentchat" update --from "$STAGED" --bin-dir "$BIN_DIR" --no-restart --force --yes --json >"$TMP/update.stdout" 2>"$TMP/update.stderr" || UPDATE_RC=$?
    else
      "$STAGED/agentchat" update --from "$STAGED" --bin-dir "$BIN_DIR" --force --yes --json >"$TMP/update.stdout" 2>"$TMP/update.stderr" || UPDATE_RC=$?
    fi
    if [ "$UPDATE_RC" -ne 0 ]; then
      ERR_MSG=""
      if [ -s "$TMP/update.stderr" ]; then
        ERR_MSG=$(head -n 5 "$TMP/update.stderr" | tr '\n' ' ')
      elif [ -s "$TMP/update.stdout" ]; then
        ERR_MSG=$(head -n 5 "$TMP/update.stdout" | tr '\n' ' ')
      fi
      if [ -n "$ERR_MSG" ]; then
        fail "Installer" "Upgrade refused or rolled back (exit $UPDATE_RC): $ERR_MSG"
      else
        fail "Installer" "Upgrade refused or rolled back (exit $UPDATE_RC)."
      fi
    fi
    DELEGATED_UPGRADE=1
    INSTALLED=1
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    if [ -d "$STATE_DIR" ]; then
      if [ -n "$SERVER" ]; then
        printf '%s\n' "$SERVER" > "$STATE_DIR/.server_url.new.$$" &&
          chmod 0600 "$STATE_DIR/.server_url.new.$$" &&
          mv -f "$STATE_DIR/.server_url.new.$$" "$STATE_DIR/server_url" ||
          rm -f "$STATE_DIR/.server_url.new.$$"
      fi
      if [ -f "$STATE_DIR/install.json" ]; then
        merge_receipt_metadata "$STATE_DIR/install.json" "$CHANNEL" "$SERVER" "$RECEIPT_RELEASES" "$RECEIPT_ORIGIN" "$(detect_supervisor)" || true
      fi
    fi
    if [ -s "$TMP/update.stdout" ]; then
      if awk '{ buf = buf $0 } END { gsub(/[ \t\r\n]+/, "", buf); exit((buf ~ /"status":"restart_pending"/ || buf ~ /"restart_pending":\["/) ? 0 : 1) }' "$TMP/update.stdout"; then
        warn "Service" "Daemon restart is pending; restart agentchatd when ready."
      fi
    fi
  fi
fi

INSTALLED_JSON=""
if [ "$DELEGATED_UPGRADE" -eq 0 ]; then
for bin in $REQUIRED $OPTIONAL; do
  [ -f "$STAGED/$bin" ] || continue
  if [ -d "$BIN_DIR/$bin" ]; then
    fail "Installer" "$BIN_DIR/$bin is a directory, not a binary."
  fi
done

# Stage all binaries on the destination filesystem before swapping any target.
for bin in $REQUIRED $OPTIONAL; do
  [ -f "$STAGED/$bin" ] || continue
  if ! cp "$STAGED/$bin" "$BIN_DIR/.$bin.new.$$" || ! chmod 0755 "$BIN_DIR/.$bin.new.$$"; then
    for b2 in $REQUIRED $OPTIONAL; do rm -f "$BIN_DIR/.$b2.new.$$"; done
    fail "Installer" "Could not stage $BIN_DIR/$bin."
  fi
done

# Snapshot every existing target (including symlinks) BEFORE promoting any file.
ABSENT_LIST=""
for bin in $REQUIRED $OPTIONAL; do
  [ -f "$BIN_DIR/.$bin.new.$$" ] || continue
  if [ -e "$BIN_DIR/$bin" ] || [ -L "$BIN_DIR/$bin" ]; then
    if ! cp -P "$BIN_DIR/$bin" "$ROLLBACK/$bin"; then
      for b2 in $REQUIRED $OPTIONAL; do rm -f "$BIN_DIR/.$b2.new.$$"; done
      fail "Installer" "Could not back up existing $BIN_DIR/$bin."
    fi
  else
    ABSENT_LIST="$ABSENT_LIST $bin"
  fi
done

PROMOTED=""
rollback_release() {
  rb_err=0
  for b2 in $REQUIRED $OPTIONAL; do rm -f "$BIN_DIR/.$b2.new.$$"; done
  for b2 in $PROMOTED; do
    case " $ABSENT_LIST " in
      *" $b2 "*)
        rm -f "$BIN_DIR/$b2" || rb_err=1
        ;;
      *)
        if [ -L "$ROLLBACK/$b2" ]; then
          if ! (cp -P "$ROLLBACK/$b2" "$BIN_DIR/.$b2.rb.$$" && mv -f "$BIN_DIR/.$b2.rb.$$" "$BIN_DIR/$b2"); then
            rm -f "$BIN_DIR/.$b2.rb.$$" 2>/dev/null || true
            rb_err=1
          fi
        elif [ -f "$ROLLBACK/$b2" ]; then
          if ! (cp -P "$ROLLBACK/$b2" "$BIN_DIR/.$b2.rb.$$" && chmod 0755 "$BIN_DIR/.$b2.rb.$$" && mv -f "$BIN_DIR/.$b2.rb.$$" "$BIN_DIR/$b2"); then
            rm -f "$BIN_DIR/.$b2.rb.$$" 2>/dev/null || true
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
    warn "Installer" "Rollback encountered errors; backups preserved in $ROLLBACK."
  fi
  INSTALLED=0
}

for bin in $REQUIRED $OPTIONAL; do
  [ -f "$BIN_DIR/.$bin.new.$$" ] || continue
  if ! mv -f "$BIN_DIR/.$bin.new.$$" "$BIN_DIR/$bin"; then
    rollback_release
    fail "Installer" "Could not write $BIN_DIR/$bin."
  fi
  PROMOTED="$PROMOTED $bin"
  INSTALLED=1
  if [ -n "$INSTALLED_JSON" ]; then
    INSTALLED_JSON="$INSTALLED_JSON,\"$bin\""
  else
    INSTALLED_JSON="\"$bin\""
  fi
done

# Seed state_dir/install.json receipt (and server_url when --server was passed)
# so `agentchat update` preserves install channel, release origin, and server URL.
if [ -n "$INSTALLED_JSON" ]; then
mkdir -p "$STATE_DIR" 2>/dev/null || true
if [ -d "$STATE_DIR" ]; then
  if [ -n "$SERVER" ]; then
    printf '%s\n' "$SERVER" > "$STATE_DIR/.server_url.new.$$" &&
      chmod 0600 "$STATE_DIR/.server_url.new.$$" &&
      mv -f "$STATE_DIR/.server_url.new.$$" "$STATE_DIR/server_url" ||
      rm -f "$STATE_DIR/.server_url.new.$$"
  fi
  INSTALLED_AT_MS=$(( $(date +%s) * 1000 ))
  J_CHANNEL=$(json_escape "$CHANNEL")
  J_BIN_DIR=$(json_escape "$BIN_DIR")
  J_SERVER=$(json_escape "$SERVER")
  J_RELEASES=$(json_escape "$RECEIPT_RELEASES")
  J_ORIGIN=$(json_escape "$RECEIPT_ORIGIN")
  J_VER=$(json_escape "$VERSION_STR")
  SUPERVISOR=$(detect_supervisor)
  {
    printf '{\n'
    printf '  "receipt_version": 1,\n'
    printf '  "channel": "%s",\n' "$J_CHANNEL"
    printf '  "bin_dir": "%s",\n' "$J_BIN_DIR"
    if [ -n "$SERVER" ]; then
      printf '  "server_url": "%s",\n' "$J_SERVER"
    fi
    if [ -n "$RECEIPT_RELEASES" ]; then
      printf '  "releases_url": "%s",\n' "$J_RELEASES"
    fi
    if [ -n "$RECEIPT_ORIGIN" ]; then
      printf '  "releases_origin": "%s",\n' "$J_ORIGIN"
    fi
    if [ -n "$SUPERVISOR" ]; then
      printf '  "supervisor": "%s",\n' "$SUPERVISOR"
    fi
    printf '  "installed_at_ms": %s,\n' "$INSTALLED_AT_MS"
    if [ -n "$VERSION_STR" ] || [ -n "$ARCHIVE_SHA" ]; then
      printf '  "current": {\n'
      printf '    "version": "%s"' "$J_VER"
      if [ -n "$ARCHIVE_SHA" ]; then
        printf ',\n    "archive_sha256": "%s"\n' "$ARCHIVE_SHA"
      else
        printf '\n'
      fi
      printf '  },\n'
    fi
    printf '  "binaries": [%s]\n' "$INSTALLED_JSON"
    printf '}\n'
  } > "$STATE_DIR/.install.json.new.$$" &&
    chmod 0600 "$STATE_DIR/.install.json.new.$$" &&
    mv -f "$STATE_DIR/.install.json.new.$$" "$STATE_DIR/install.json" ||
    rm -f "$STATE_DIR/.install.json.new.$$"
fi
fi
fi

# 4. Background service. On Linux with a systemd user session the daemon gets
# a user unit and is started now. Anywhere else the agentchat CLI starts
# agentchatd by itself the first time it is needed.
# An isolated trial install leaves the live daemon and its settings alone.
if [ "$ISOLATED_STATE" -eq 0 ] && [ "$MANAGED_HOST" -eq 1 ]; then
  if ! write_host_profile; then
    warn "Service" "Could not write $CONFIG_DIR/host-profile.json."
  fi
  if [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "$STATE_DIR/daemon.disabled" ]; then
    if start_daemon_detached "$BIN_DIR/agentchatd" && daemon_listens; then
      row "Service" "Running in the background"
    else
      warn "Service" "The background service did not start. See $STATE_DIR/daemon.log"
      more "Start it with: $(sh_quote "$BIN_DIR/agentchatd") --daemonize"
    fi
  fi
elif [ "$os" = "linux" ] && has_user_systemd; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  SKIP_UNITS=0
  if [ "$CUSTOM_BIN_DIR" -eq 1 ] && [ -f "$UNIT_DIR/agentchatd.service" ]; then
    EXISTING_EXEC=$(awk -F= '/^[ \t]*ExecStart=/ { v = $2 } END { print v }' "$UNIT_DIR/agentchatd.service" 2>/dev/null || true)
    case "$EXISTING_EXEC" in
      *"$BIN_DIR/agentchatd"*) ;;
      *)
        SKIP_UNITS=1
        note "Service" "Skipped overwriting existing systemd unit pointing to another install."
        ;;
    esac
  fi
  if [ "$SKIP_UNITS" -eq 0 ]; then
  mkdir -p "$UNIT_DIR" "$APP_DIR"
  stage_linux_units "$TMP/meta"
  cp "$TMP/meta/agentchatd.service" "$UNIT_DIR/agentchatd.service"
  cp "$TMP/meta/agentchat-tray.service" "$UNIT_DIR/agentchat-tray.service"
  cp "$TMP/meta/agentchat-url-handler.desktop" "$APP_DIR/agentchat-url-handler.desktop"

  if ! systemctl --user daemon-reload >/dev/null 2>&1; then
    warn "Service" "Could not reload systemd user units."
    more "Run: systemctl --user daemon-reload"
  fi
  if [ "$DELEGATED_UPGRADE" -eq 0 ]; then
    if systemctl --user enable agentchatd.service >/dev/null 2>&1 &&
       systemctl --user restart agentchatd.service >/dev/null 2>&1; then
      :
    else
      warn "Service" "The background service did not start."
      more "Check it with: systemctl --user status agentchatd"
    fi
    if [ -f "$STAGED/agentchat-tray" ] && [ -x "$BIN_DIR/agentchat-tray" ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
      if ! systemctl --user enable agentchat-tray.service >/dev/null 2>&1 ||
         ! systemctl --user restart agentchat-tray.service >/dev/null 2>&1; then
        warn "Tray" "The optional tray service did not start."
        more "Check it with: systemctl --user status agentchat-tray"
      fi
    fi
  fi
  if have xdg-mime; then
    if ! xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat >/dev/null 2>&1; then
      warn "Links" "Could not register the agentchat:// link handler."
      more "Run: xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat"
    fi
  fi
  if [ ! -f /usr/share/polkit-1/actions/dev.agentchat.policy ] || ! grep -q 'dev.agentchat.approve-action' /usr/share/polkit-1/actions/dev.agentchat.policy 2>/dev/null; then
    note "Polkit" "Optional OS confirmation policy is not installed yet."
    more "To confirm standing permission changes in the tray, run:"
    more "p=\"\$($(sh_quote "$BIN_DIR/agentchatd") print-polkit-policy)\" && [ -n \"\$p\" ] && printf '%s\\n' \"\$p\" | sudo tee /usr/share/polkit-1/actions/dev.agentchat.policy >/dev/null && sudo chmod 0644 /usr/share/polkit-1/actions/dev.agentchat.policy"
  fi
  fi
elif [ "$ISOLATED_STATE" -eq 0 ] && [ "$os" = "darwin" ]; then
  if [ "${AGENTCHAT_NO_LAUNCHD:-0}" != "1" ] && has_gui_launchd; then
    PLIST_DIR="$HOME/Library/LaunchAgents"
    PLIST="$PLIST_DIR/dev.agentchat.daemon.plist"
    SKIP_UNITS=0
    XML_DAEMON=$(xml_escape "$BIN_DIR/agentchatd")
    if [ "$CUSTOM_BIN_DIR" -eq 1 ] && [ -f "$PLIST" ]; then
      if ! grep -F -q "<string>$XML_DAEMON</string>" "$PLIST" 2>/dev/null; then
        SKIP_UNITS=1
        note "Service" "Skipped overwriting existing LaunchAgent pointing to another install."
      fi
    fi
    if [ "$SKIP_UNITS" -eq 0 ]; then
      mkdir -p "$PLIST_DIR" "$STATE_DIR"
      stage_macos_plist "$PLIST.new.$$"
      chmod 0644 "$PLIST.new.$$"
      mv -f "$PLIST.new.$$" "$PLIST"
      if [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "$STATE_DIR/daemon.disabled" ]; then
        mac_uid=$(id -u)
        launchctl bootout "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1 || true
        boot_ok=0
        boot_tries=0
        while [ "$boot_tries" -lt 3 ]; do
          if launchctl bootstrap "gui/$mac_uid" "$PLIST" >/dev/null 2>&1; then
            boot_ok=1
            break
          fi
          boot_tries=$(( boot_tries + 1 ))
          sleep 0.3 2>/dev/null || sleep 1
        done
        if [ "$boot_ok" -eq 1 ]; then
          launchctl enable "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1 || true
          if launchctl kickstart -k "gui/$mac_uid/dev.agentchat.daemon" >/dev/null 2>&1; then
            row "Service" "Running via LaunchAgent"
          else
            warn "Service" "The LaunchAgent did not start."
            more "Check it with: launchctl print gui/$mac_uid/dev.agentchat.daemon"
          fi
        else
          warn "Service" "Could not load the LaunchAgent (Background Items may be disabled); falling back to on-demand start."
          merge_receipt_metadata "$STATE_DIR/install.json" "$CHANNEL" "$SERVER" "$RECEIPT_RELEASES" "$RECEIPT_ORIGIN" "on_demand" || true
          if start_daemon_detached "$BIN_DIR/agentchatd" && daemon_listens; then
            row "Service" "Running in the background"
          else
            warn "Service" "The background service did not start. See $STATE_DIR/daemon.log"
            more "Start it with: $(sh_quote "$BIN_DIR/agentchatd") --daemonize"
          fi
        fi
      fi
    fi
  elif [ "$DELEGATED_UPGRADE" -eq 0 ] && [ ! -e "$STATE_DIR/daemon.disabled" ]; then
    if start_daemon_detached "$BIN_DIR/agentchatd" && daemon_listens; then
      row "Service" "Running in the background"
    else
      warn "Service" "The background service did not start. See $STATE_DIR/daemon.log"
      more "Start it with: $(sh_quote "$BIN_DIR/agentchatd") --daemonize"
    fi
  fi
fi

print_path_hint

# No interactive setup here: a bot runs commands without a terminal, and the
# owner approves the sign-in from their own browser.
if [ "$MANAGED_HOST" -eq 1 ]; then
  if [ "$SETUP" -eq 0 ] || [ "$DELEGATED_UPGRADE" -eq 1 ]; then
    printf '\n'
    exit 0
  fi
  setup_cmd="$(sh_quote "$BIN_DIR/agentchat") setup --no-browser"
  if [ -n "$SERVER" ]; then setup_cmd="$setup_cmd --server $(sh_quote "$SERVER")"; fi
  printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Two steps finish the setup:"
  more "1. Run this, then open the link it prints in your own browser:"
  more "   $setup_cmd"
  more "2. Add this as a stdio MCP server, with each bot's own name:"
  more "   $(sh_quote "$BIN_DIR/agentchat-mcp") --grokbot=<bot-name>"
  printf '\n'
  exit 0
fi

if [ "$SETUP" -eq 0 ]; then
  printf '\n'
  exit 0
fi

# Already installed AND configured/signed in: finish the upgrade smoothly
# without reopening the first-run wizard. If binaries exist on disk (e.g. from
# --no-setup) but the device is not signed in yet, continue to setup!
if [ "$IS_UPGRADE" -eq 1 ] && is_device_configured "$BIN_DIR/agentchat"; then
  row "Updated" "${VERSION_STR:-latest} in $BIN_DIR"
  printf '\n'
  exit 0
fi

# 5. Hand over to the interactive setup. Piped through sh, stdin is the
# script itself, so the setup reads the terminal directly. With no terminal
# (CI, a container build) it says what to run and stops, cleanly.
set -- "$BIN_DIR/agentchat-install"
if [ -n "$SERVER" ]; then set -- "$@" --server "$SERVER"; fi

if is_interactive_tty; then
  cleanup
  trap - EXIT INT TERM
  exec "$@" </dev/tty
fi

next_bin="agentchat-install"
active_inst=$(command -v agentchat-install 2>/dev/null || true)
if [ "$active_inst" != "$BIN_DIR/agentchat-install" ]; then
  next_bin=$(sh_quote "$BIN_DIR/agentchat-install")
fi
printf '\n  %s→%s %s%-10s%s %s\n' "$V" "$R" "$M" "Next step" "$R" "Run this in a terminal window to finish setup:"
if [ -n "$SERVER" ]; then
  more "$next_bin --server $(sh_quote "$SERVER")"
else
  more "$next_bin"
fi
printf '\n'
