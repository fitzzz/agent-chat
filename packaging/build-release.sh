#!/usr/bin/env bash
# Canonical repo-owned release builder and pre-publish version gate (Invariants U1, U12).
# Compiles fresh --release --locked binaries + Go installer, verifies exact --version lockstep
# on all 5 binaries, builds the platform archive, SHA256SUMS, release.json, and version.txt into
# the caller-provided output directory. Keeps all CDN credentials and upload logic outside Git.
set -euo pipefail

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "usage: $0 <output-dir>" >&2
  exit 2
fi

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$1"
BIN_DIR="$OUT_DIR/linux-x86_64"

VER="$(tr -d ' \t\r\n' < "$REPO/apps/installer/version.txt")"
case "$VER" in
  0.[0-9][0-9][0-9]) ;;
  *)
    echo "build-release: invalid apps/installer/version.txt: '$VER' (expected 0.NNN)" >&2
    exit 1
    ;;
esac

mkdir -p "$BIN_DIR"

(
  cd "$REPO"
  cargo build --release --locked \
    -p agentchat-cli \
    -p agentchat-daemon \
    -p agentchat-mcp \
    -p agentchat-tray
)

verify_bin_version() {
  bin_name="$1"
  bin_path="$2"
  if [ ! -x "$bin_path" ]; then
    echo "build-release: missing executable $bin_path" >&2
    exit 1
  fi
  got="$("$bin_path" --version 2>&1 || true)"
  case "$got" in
    *"$VER"*) ;;
    *)
      echo "build-release: version mismatch for $bin_name ($bin_path): expected $VER, got: $got" >&2
      exit 1
      ;;
  esac
}

for bin in agentchat agentchatd agentchat-mcp agentchat-tray; do
  src="$REPO/target/release/$bin"
  verify_bin_version "$bin" "$src"
  install -m 0755 "$src" "$BIN_DIR/$bin.new"
  mv -f "$BIN_DIR/$bin.new" "$BIN_DIR/$bin"
done

(
  cd "$REPO/apps/installer"
  if command -v mise >/dev/null 2>&1; then
    mise exec -- go build -trimpath -ldflags='-s -w' -o "$BIN_DIR/agentchat-install.new" .
  else
    go build -trimpath -ldflags='-s -w' -o "$BIN_DIR/agentchat-install.new" .
  fi
  chmod 0755 "$BIN_DIR/agentchat-install.new"
  verify_bin_version "agentchat-install" "$BIN_DIR/agentchat-install.new"
  mv -f "$BIN_DIR/agentchat-install.new" "$BIN_DIR/agentchat-install"
)

(
  cd "$BIN_DIR"
  sha256sum agentchat agentchatd agentchat-mcp agentchat-tray agentchat-install > SHA256SUMS.new
  mv -f SHA256SUMS.new SHA256SUMS
)

REV="$(git -C "$REPO" rev-parse --short HEAD)"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf 'v%s (%s %s)\n' "$VER" "$REV" "$STAMP" > "$OUT_DIR/version.txt.new"
mv -f "$OUT_DIR/version.txt.new" "$OUT_DIR/version.txt"

ARCHIVE="$OUT_DIR/agentchat-linux-x86_64.tar.gz"
tar -czf "$ARCHIVE.new" -C "$BIN_DIR" agentchat agentchatd agentchat-mcp agentchat-tray agentchat-install
mv -f "$ARCHIVE.new" "$ARCHIVE"

(
  cd "$OUT_DIR"
  sha256sum agentchat-linux-x86_64.tar.gz > SHA256SUMS.new
  mv -f SHA256SUMS.new SHA256SUMS
)

# Verify the packaged archive unpacks cleanly and every unpacked binary reports exact VER.
VERIFY_TMP="$(mktemp -d)"
trap 'rm -rf "$VERIFY_TMP"' EXIT
tar -xzf "$ARCHIVE" -C "$VERIFY_TMP"
for bin in agentchat agentchatd agentchat-mcp agentchat-tray agentchat-install; do
  verify_bin_version "$bin" "$VERIFY_TMP/$bin"
done

python3 - "$VER" "$STAMP" "$BIN_DIR" "$ARCHIVE" "$OUT_DIR/release.json.new" "$REPO/crates/brand/src/lib.rs" <<'PY'
import hashlib, json, os, re, sys
ver, stamp, bin_dir, archive_path, out_path, brand_rs = sys.argv[1:7]
brand_src = open(brand_rs, "r", encoding="utf-8").read()

def read_const(name):
    m = re.search(rf"pub const {name}\s*:\s*u32\s*=\s*(\d+)\s*;", brand_src)
    if not m:
        raise SystemExit(f"missing {name} in {brand_rs}")
    return int(m.group(1))

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

bins = {}
for name in ("agentchat", "agentchatd", "agentchat-mcp", "agentchat-tray", "agentchat-install"):
    bins[name] = sha256_file(os.path.join(bin_dir, name))

manifest = {
    "manifest_version": 1,
    "version": ver,
    "published_at": stamp,
    "shim_epoch": read_const("SHIM_EPOCH"),
    "min_required_shim_epoch": read_const("MIN_REQUIRED_SHIM_EPOCH"),
    "min_recommended_shim_epoch": read_const("MIN_RECOMMENDED_SHIM_EPOCH"),
    "targets": {
        "linux-x86_64": {
            "archive": "agentchat-linux-x86_64.tar.gz",
            "sha256": sha256_file(archive_path),
            "size": os.path.getsize(archive_path),
            "binaries": bins,
        }
    },
    "signatures": [],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
PY
mv -f "$OUT_DIR/release.json.new" "$OUT_DIR/release.json"

echo "Staged verified Agent Chat v$VER ($REV $STAMP) in $OUT_DIR"
