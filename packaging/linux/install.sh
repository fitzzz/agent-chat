#!/bin/sh
# Installs agent-chat for the current user on Linux (Omarchy and other systemd distros).
# Usage: packaging/linux/install.sh [BIN_DIR]   (defaults to ~/.local/bin)
# System-wide files (polkit policy) are printed, never installed silently.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin_dir=${1:-"$HOME/.local/bin"}
config_home=${XDG_CONFIG_HOME:-"$HOME/.config"}
data_home=${XDG_DATA_HOME:-"$HOME/.local/share"}

mkdir -p "$bin_dir" "$config_home/systemd/user" "$data_home/applications" \
  "$data_home/icons/hicolor/scalable/status"

for bin in agentchatd agentchat-tray agentchat agentchat-mcp; do
  install -m 0755 "$repo/target/release/$bin" "$bin_dir/$bin"
done

for unit in agentchatd.service agentchat-tray.service; do
  sed "s#/usr/bin/#$bin_dir/#" "$here/$unit" > "$config_home/systemd/user/$unit"
done
sed "s#/usr/bin/#$bin_dir/#" "$here/agentchat-url-handler.desktop" \
  > "$data_home/applications/agentchat-url-handler.desktop"
install -m 0644 "$repo"/assets/icons/*.svg "$data_home/icons/hicolor/scalable/status/"

systemctl --user daemon-reload
systemctl --user enable --now agentchatd.service agentchat-tray.service
command -v xdg-mime >/dev/null && xdg-mime default agentchat-url-handler.desktop x-scheme-handler/agentchat
command -v update-desktop-database >/dev/null && update-desktop-database "$data_home/applications" || true

linger=$(loginctl show-user "$USER" -p Linger 2>/dev/null || true)
[ "$linger" = "Linger=yes" ] || echo "note: run 'loginctl enable-linger $USER' so agentchatd keeps answering after logout"

echo "optional (needs root): sudo install -m 0644 $here/dev.agentchat.policy /usr/share/polkit-1/actions/"
echo "optional Hyprland rules: $bin_dir/agentchatd print-hyprland-rules"
