#!/bin/sh
# Installs agent-chat for the current user on Linux (Omarchy and other systemd distros).
# Usage: packaging/linux/install.sh [BIN_DIR]   (defaults to ~/.local/bin)
# System-wide files (polkit policy) are printed, never installed silently.
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../.." && pwd)
bin_dir=${1:-"$HOME/.local/bin"}
config_home=${XDG_CONFIG_HOME:-"$HOME/.config"}
data_home=${XDG_DATA_HOME:-"$HOME/.local/share"}

if printf '%s' "$bin_dir" | LC_ALL=C awk '
  BEGIN { bad = 0 }
  {
    if (NR > 1) { bad = 1; exit }
    for (i = 1; i <= length($0); i++) {
      c = substr($0, i, 1)
      if (c < " " || c == "\177") { bad = 1; exit }
    }
  }
  END { exit(bad ? 0 : 1) }
'; then
  printf 'error: BIN_DIR must not contain control characters\n' >&2
  exit 2
fi

mkdir -p "$bin_dir" "$config_home/systemd/user" "$data_home/applications" \
  "$data_home/icons/hicolor/scalable/status"
bin_dir=$(CDPATH= cd -- "$bin_dir" && pwd)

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

replace_literal() {
  src_file="$1"
  dst_file="$2"
  needle="$3"
  replacement="$4"
  awk -v needle="$needle" -v rep="$replacement" '
    {
      out = ""
      line = $0
      while ((idx = index(line, needle)) > 0) {
        out = out substr(line, 1, idx - 1) rep
        line = substr(line, idx + length(needle))
      }
      print out line
    }
  ' "$src_file" > "$dst_file"
}

BINS="agentchatd agentchat-tray agentchat agentchat-mcp"
for bin in $BINS; do
  if [ -d "$bin_dir/$bin" ]; then
    printf 'error: %s is a directory, not a binary\n' "$bin_dir/$bin" >&2
    exit 1
  fi
  if [ ! -f "$repo/target/release/$bin" ]; then
    printf 'error: missing built binary %s (run cargo build --release first)\n' "$repo/target/release/$bin" >&2
    exit 1
  fi
done

for bin in $BINS; do
  install -m 0755 "$repo/target/release/$bin" "$bin_dir/.$bin.new.$$"
done
for bin in $BINS; do
  mv -f "$bin_dir/.$bin.new.$$" "$bin_dir/$bin"
done

replace_literal "$here/agentchatd.service" "$config_home/systemd/user/agentchatd.service" \
  "/usr/bin/agentchatd" "$(systemd_escape_arg "$bin_dir/agentchatd")"
replace_literal "$here/agentchat-tray.service" "$config_home/systemd/user/agentchat-tray.service" \
  "/usr/bin/agentchat-tray" "$(systemd_escape_arg "$bin_dir/agentchat-tray")"
replace_literal "$here/agentchat-url-handler.desktop" "$data_home/applications/agentchat-url-handler.desktop" \
  "/usr/bin/agentchat" "$(desktop_escape_arg "$bin_dir/agentchat")"

install -m 0644 "$repo"/assets/icons/*.svg "$data_home/icons/hicolor/scalable/status/"

systemctl --user daemon-reload
systemctl --user enable agentchatd.service agentchat-tray.service
systemctl --user restart agentchatd.service agentchat-tray.service
command -v xdg-mime >/dev/null && xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat
command -v update-desktop-database >/dev/null && update-desktop-database "$data_home/applications" || true

linger=$(loginctl show-user "$USER" -p Linger 2>/dev/null || true)
[ "$linger" = "Linger=yes" ] || echo "note: run 'loginctl enable-linger $USER' so agentchatd keeps answering after logout"

echo "optional (needs root): sudo install -m 0644 $here/dev.agentchat.policy /usr/share/polkit-1/actions/"
echo "optional Hyprland rules: $bin_dir/agentchatd print-hyprland-rules"
