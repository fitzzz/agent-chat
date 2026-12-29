#!/usr/bin/env bash
# Canonical repo-owned release builder and pre-publish version gate (Invariants U1, U12).
# Compiles fresh --release --locked binaries + Go installer, verifies exact --version lockstep
# across all built binaries (when executable on the build host), builds the platform archive,
# per-target target-<target>.json fragment, SHA256SUMS, release.json, and version.txt into
# the caller-provided output directory. Keeps all CDN credentials and upload logic outside Git.
#
# Usage:
#   packaging/build-release.sh [--target <linux-x86_64|darwin-aarch64|darwin-x86_64>] [--with-tray|--no-tray] <output-dir>
#   packaging/build-release.sh <output-dir>   (auto-detects host target)
#
# Linux binaries must run on Debian 12 and newer: tools/check-linux-abi.mjs refuses anything that
# needs a newer glibc or extra libraries before an archive is written.
#
#   AGENTCHAT_LINUX_BUILD_BACKEND=docker  build Linux core binaries inside Debian 12
#                                         (packaging/linux/Dockerfile.release-core; default: native)
#   AGENTCHAT_RELEASE_SMOKE_DEBIAN=1      also run the shipped Linux binaries inside Debian 12
#   AGENTCHAT_CODESIGN_IDENTITY           macOS signing identity (default: "-" ad-hoc)
set -euo pipefail

usage() {
  echo "usage: $0 [--target <linux-x86_64|darwin-aarch64|darwin-x86_64>] [--with-tray|--no-tray] <output-dir>" >&2
  exit 2
}

OUT_DIR=""
TARGET=""
WITH_TRAY_OPT=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target)
      [ "$#" -ge 2 ] || usage
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#--target=}"
      shift
      ;;
    --with-tray)
      WITH_TRAY_OPT="1"
      shift
      ;;
    --no-tray)
      WITH_TRAY_OPT="0"
      shift
      ;;
    -h|--help)
      usage
      ;;
    -*)
      echo "build-release: unknown option: $1" >&2
      usage
      ;;
    *)
      if [ -n "$OUT_DIR" ]; then
        echo "build-release: unexpected extra argument: $1" >&2
        usage
      fi
      OUT_DIR="$1"
      shift
      ;;
  esac
done

[ -n "$OUT_DIR" ] || usage

HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"

if [ -z "$TARGET" ]; then
  case "$HOST_OS" in
    Linux)
      case "$HOST_ARCH" in
        x86_64|amd64) TARGET="linux-x86_64" ;;
        *)
          echo "build-release: unsupported Linux host arch: $HOST_ARCH" >&2
          exit 1
          ;;
      esac
      ;;
    Darwin)
      case "$HOST_ARCH" in
        arm64|aarch64) TARGET="darwin-aarch64" ;;
        x86_64|amd64)
          if [ "$(sysctl -in hw.optional.arm64 2>/dev/null || true)" = "1" ] ||
             [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
            TARGET="darwin-aarch64"
          else
            TARGET="darwin-x86_64"
          fi
          ;;
        *)
          echo "build-release: unsupported macOS host arch: $HOST_ARCH" >&2
          exit 1
          ;;
      esac
      ;;
    *)
      echo "build-release: unsupported host OS: $HOST_OS" >&2
      exit 1
      ;;
  esac
fi

case "$TARGET" in
  linux-x86_64)
    TARGET_OS="linux"
    TARGET_ARCH="x86_64"
    RUST_TARGET="x86_64-unknown-linux-gnu"
    GO_OS="linux"
    GO_ARCH="amd64"
    DEFAULT_WITH_TRAY="1"
    LIPO_ARCH=""
    ;;
  darwin-aarch64)
    TARGET_OS="darwin"
    TARGET_ARCH="aarch64"
    RUST_TARGET="aarch64-apple-darwin"
    GO_OS="darwin"
    GO_ARCH="arm64"
    DEFAULT_WITH_TRAY="0"
    LIPO_ARCH="arm64"
    ;;
  darwin-x86_64)
    TARGET_OS="darwin"
    TARGET_ARCH="x86_64"
    RUST_TARGET="x86_64-apple-darwin"
    GO_OS="darwin"
    GO_ARCH="amd64"
    DEFAULT_WITH_TRAY="0"
    LIPO_ARCH="x86_64"
    ;;
  *)
    echo "build-release: unsupported --target '$TARGET' (expected linux-x86_64, darwin-aarch64, or darwin-x86_64)" >&2
    exit 1
    ;;
esac

WITH_TRAY="${WITH_TRAY_OPT:-$DEFAULT_WITH_TRAY}"

if [ "$TARGET_OS" = "darwin" ]; then
  export MACOSX_DEPLOYMENT_TARGET=12.0
fi

can_exec_target() {
  if [ "$TARGET_OS" = "linux" ] && [ "$HOST_OS" = "Linux" ]; then
    case "$HOST_ARCH" in
      x86_64|amd64) [ "$TARGET_ARCH" = "x86_64" ] && return 0 ;;
    esac
    return 1
  fi
  if [ "$TARGET_OS" = "darwin" ] && [ "$HOST_OS" = "Darwin" ]; then
    if [ "$TARGET_ARCH" = "aarch64" ]; then
      case "$HOST_ARCH" in
        arm64|aarch64) return 0 ;;
        x86_64)
          [ "$(sysctl -in hw.optional.arm64 2>/dev/null || true)" = "1" ] && return 0
          ;;
      esac
      return 1
    fi
    if [ "$TARGET_ARCH" = "x86_64" ]; then
      case "$HOST_ARCH" in
        x86_64) return 0 ;;
        arm64|aarch64)
          if command -v arch >/dev/null 2>&1 && arch -x86_64 /usr/bin/true >/dev/null 2>&1; then
            return 0
          fi
          ;;
      esac
      return 1
    fi
  fi
  return 1
}

CAN_EXEC=0
if can_exec_target; then
  CAN_EXEC=1
fi

sha256_list() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "build-release: neither sha256sum nor shasum is installed" >&2
    exit 1
  fi
}

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH='' cd "$OUT_DIR" && pwd)"
BIN_DIR="$OUT_DIR/$TARGET"

VER="$(tr -d ' \t\r\n' < "$REPO/apps/installer/version.txt")"
case "$VER" in
  0.[0-9][0-9][0-9]) ;;
  *)
    echo "build-release: invalid apps/installer/version.txt: '$VER' (expected 0.NNN)" >&2
    exit 1
    ;;
esac

mkdir -p "$BIN_DIR"
BIN_DIR="$(CDPATH='' cd "$BIN_DIR" && pwd)"

build_core_in_docker() {
  rust_version="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$REPO/rust-toolchain.toml")"
  if [ -z "$rust_version" ]; then
    echo "build-release: no toolchain channel in rust-toolchain.toml" >&2
    exit 1
  fi
  image="agentchat-release-core:$rust_version"
  docker build --platform linux/amd64 --build-arg "RUST_VERSION=$rust_version" -t "$image" \
    - < "$REPO/packaging/linux/Dockerfile.release-core"
  mkdir -p "$REPO/target/linux-core"
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" \
    -v "$REPO:/src:ro" -v "$REPO/target/linux-core:/target" "$image"
}

if [ "$TARGET_OS" = "linux" ]; then
  BACKEND="${AGENTCHAT_LINUX_BUILD_BACKEND:-native}"
  case "$BACKEND" in
    native)
      CORE_DIR="$REPO/target/release"
      TRAY_DIR="$REPO/target/release"
      ;;
    docker)
      CORE_DIR="$REPO/target/linux-core/release"
      TRAY_DIR="$REPO/target/release"
      ;;
    *)
      echo "build-release: unknown AGENTCHAT_LINUX_BUILD_BACKEND '$BACKEND' (expected native or docker)" >&2
      exit 1
      ;;
  esac
  # The core binaries are built apart from the tray, so its GTK features never reach them.
  if [ "$BACKEND" = "docker" ]; then
    build_core_in_docker
  else
    (cd "$REPO" && cargo build --release --locked -p agentchat-cli -p agentchat-daemon -p agentchat-mcp)
  fi
else
  CORE_DIR="$REPO/target/$RUST_TARGET/release"
  TRAY_DIR="$REPO/target/$RUST_TARGET/release"
  if [ "$HOST_OS" = "Linux" ]; then
    # Cross-compile macOS Rust binaries from Linux using cargo-zigbuild + macOS SDK (zero CI).
    MACOS_SDK="${AGENTCHAT_MACOS_SDK:-${SDKROOT:-}}"
    if [ -z "$MACOS_SDK" ]; then
      for cand in "$HOME/.local/share/macos-sdk"/MacOSX*.sdk; do
        if [ -d "$cand" ]; then
          MACOS_SDK="$cand"
        fi
      done
    fi
    if [ -z "$MACOS_SDK" ] || [ ! -d "$MACOS_SDK" ]; then
      echo "build-release: macOS SDK not found (set AGENTCHAT_MACOS_SDK or install under ~/.local/share/macos-sdk/MacOSX*.sdk)" >&2
      exit 1
    fi
    export SDKROOT="$MACOS_SDK"
    export PATH="$HOME/.cargo/bin:$PATH"
    RUST_TARGET_UPPER="$(printf '%s' "$RUST_TARGET" | tr '[:lower:]-' '[:upper:]_')"
    RUST_TARGET_UNDERSCORE="$(printf '%s' "$RUST_TARGET" | tr '-' '_')"
    export "CARGO_TARGET_${RUST_TARGET_UPPER}_RUSTFLAGS=-L framework=${MACOS_SDK}/System/Library/Frameworks -L native=${MACOS_SDK}/usr/lib -C link-arg=-Wl,-headerpad_max_install_names"
    export "CFLAGS_${RUST_TARGET_UNDERSCORE}=-isysroot ${MACOS_SDK}"
    if cargo-zigbuild --version >/dev/null 2>&1 && zig version >/dev/null 2>&1; then
      (cd "$REPO" && cargo zigbuild --release --locked --target "$RUST_TARGET" -p agentchat-cli -p agentchat-daemon -p agentchat-mcp)
    elif command -v mise >/dev/null 2>&1; then
      (cd "$REPO" && mise x zig@0.16.0 cargo-zigbuild@0.25.1 -- cargo zigbuild --release --locked --target "$RUST_TARGET" -p agentchat-cli -p agentchat-daemon -p agentchat-mcp)
    else
      echo "build-release: cargo-zigbuild and zig are required to cross-compile $TARGET from Linux" >&2
      exit 1
    fi
  else
    (cd "$REPO" && cargo build --release --locked --target "$RUST_TARGET" -p agentchat-cli -p agentchat-daemon -p agentchat-mcp)
  fi
fi

verify_bin_version() {
  bin_name="$1"
  bin_path="$2"
  if [ ! -x "$bin_path" ]; then
    echo "build-release: missing executable $bin_path" >&2
    exit 1
  fi
  if [ "$CAN_EXEC" -ne 1 ]; then
    return 0
  fi
  if ! got="$("$bin_path" --version)"; then
    echo "build-release: $bin_name ($bin_path) --version failed" >&2
    exit 1
  fi
  case "${got%%$'\n'*}" in
    "$bin_name $VER" | "$bin_name $VER "*) ;;
    *)
      echo "build-release: version mismatch for $bin_name ($bin_path): expected $VER, got: $got" >&2
      exit 1
      ;;
  esac
}

stage_bin() {
  verify_bin_version "$1" "$2"
  install -m 0755 "$2" "$BIN_DIR/$1.new"
  mv -f "$BIN_DIR/$1.new" "$BIN_DIR/$1"
}

# Staged before the tray build, which may rebuild shared crates in the same target directory.
for bin in agentchat agentchatd agentchat-mcp; do
  stage_bin "$bin" "$CORE_DIR/$bin"
done

BUILT_BINS="agentchat agentchatd agentchat-mcp"
if [ "$WITH_TRAY" = "1" ]; then
  if [ "$TARGET_OS" = "linux" ]; then
    (cd "$REPO" && cargo build --release --locked -p agentchat-tray)
  else
    (cd "$REPO" && cargo build --release --locked --target "$RUST_TARGET" -p agentchat-tray)
  fi
  stage_bin agentchat-tray "$TRAY_DIR/agentchat-tray"
  BUILT_BINS="$BUILT_BINS agentchat-tray"
else
  rm -f "$BIN_DIR/agentchat-tray"
fi

# No VCS stamp: Go cannot read a git worktree's, and the version comes from version.txt.
(
  cd "$REPO/apps/installer"
  if command -v mise >/dev/null 2>&1; then
    mise exec -- env CGO_ENABLED=0 GOOS="$GO_OS" GOARCH="$GO_ARCH" go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$BIN_DIR/agentchat-install.new" .
  else
    CGO_ENABLED=0 GOOS="$GO_OS" GOARCH="$GO_ARCH" go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$BIN_DIR/agentchat-install.new" .
  fi
  chmod 0755 "$BIN_DIR/agentchat-install.new"
  verify_bin_version "agentchat-install" "$BIN_DIR/agentchat-install.new"
  mv -f "$BIN_DIR/agentchat-install.new" "$BIN_DIR/agentchat-install"
)
BUILT_BINS="$BUILT_BINS agentchat-install"

if [ "$TARGET_OS" = "linux" ]; then
  node "$REPO/tools/check-linux-abi.mjs" "$BIN_DIR"

  if [ "${AGENTCHAT_RELEASE_SMOKE_DEBIAN:-0}" = "1" ]; then
    # The variables belong to the shell inside the container.
    # shellcheck disable=SC2016
    docker run --rm --platform linux/amd64 --network none -v "$BIN_DIR:/release:ro" debian:bookworm-slim \
      sh -euc 'ver="$1"; shift
        for bin in "$@"; do
          got="$("/release/$bin" --version)"
          case "$got" in "$bin $ver" | "$bin $ver "*) ;; *) echo "build-release: $bin on Debian 12 reported: $got" >&2; exit 1 ;; esac
        done' smoke "$VER" agentchat agentchatd agentchat-mcp agentchat-install
  fi
elif [ "$TARGET_OS" = "darwin" ]; then
  SIGN_ID="${AGENTCHAT_CODESIGN_IDENTITY:--}"
  if [ "$HOST_OS" = "Darwin" ]; then
    for bin in $BUILT_BINS; do
      codesign --force --sign "$SIGN_ID" --identifier "dev.agentchat.${bin}" "$BIN_DIR/$bin"
      codesign --verify --strict "$BIN_DIR/$bin"
      got_archs="$(lipo -archs "$BIN_DIR/$bin")"
      if [ "$got_archs" != "$LIPO_ARCH" ]; then
        echo "build-release: unexpected lipo arch for $bin: got '$got_archs', expected '$LIPO_ARCH'" >&2
        exit 1
      fi
    done
  else
    if ! command -v rcodesign >/dev/null 2>&1; then
      echo "build-release: rcodesign (apple-codesign) is required to sign $TARGET Mach-O binaries on $HOST_OS" >&2
      exit 1
    fi
    for bin in $BUILT_BINS; do
      rcodesign sign --binary-identifier "dev.agentchat.${bin}" "$BIN_DIR/$bin"
      file_desc="$(file -b "$BIN_DIR/$bin")"
      case "$file_desc" in
        *"Mach-O 64-bit"*"$LIPO_ARCH"*) ;;
        *)
          echo "build-release: unexpected Mach-O type for $bin: got '$file_desc', expected $LIPO_ARCH" >&2
          exit 1
          ;;
      esac
    done
  fi
  if [ "$CAN_EXEC" -ne 1 ]; then
    echo "build-release: note: skipped --version execution for cross-compiled $TARGET binaries (host is $HOST_OS $HOST_ARCH)" >&2
  fi
fi

(
  cd "$BIN_DIR"
  # shellcheck disable=SC2086
  sha256_list $BUILT_BINS > SHA256SUMS.new
  mv -f SHA256SUMS.new SHA256SUMS
)

REV="$(git -C "$REPO" rev-parse --short HEAD)"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf 'v%s (%s %s)\n' "$VER" "$REV" "$STAMP" > "$OUT_DIR/version.txt.new"
mv -f "$OUT_DIR/version.txt.new" "$OUT_DIR/version.txt"

ARCHIVE_NAME="agentchat-${TARGET}.tar.gz"
ARCHIVE="$OUT_DIR/$ARCHIVE_NAME"
if [ "$TARGET_OS" = "darwin" ]; then
  # shellcheck disable=SC2086
  if ! COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "$ARCHIVE.new" -C "$BIN_DIR" $BUILT_BINS 2>/dev/null; then
    # shellcheck disable=SC2086
    COPYFILE_DISABLE=1 tar --format ustar -czf "$ARCHIVE.new" -C "$BIN_DIR" $BUILT_BINS
  fi
else
  # shellcheck disable=SC2086
  tar -czf "$ARCHIVE.new" -C "$BIN_DIR" $BUILT_BINS
fi
mv -f "$ARCHIVE.new" "$ARCHIVE"

# Hard-fail if the archive contains any AppleDouble (._*) or unexpected entries.
python3 - "$ARCHIVE" "$BUILT_BINS" <<'PY'
import os
import subprocess
import sys

archive_path, built_bins_str = sys.argv[1:3]
expected = set(built_bins_str.split())
proc = subprocess.run(["tar", "-tzf", archive_path], check=False, capture_output=True, text=True)
if proc.returncode != 0:
    raise SystemExit(f"build-release: tar -tzf failed on {archive_path}: {proc.stderr.strip()}")
entries = []
for raw in proc.stdout.splitlines():
    if not raw:
        continue
    norm = raw[2:] if raw.startswith("./") else raw
    base = os.path.basename(norm)
    if base.startswith("._") or "/._" in norm or norm.startswith("._"):
        raise SystemExit(f"build-release: AppleDouble entry found in archive: {raw!r}")
    entries.append(norm)
if len(entries) != len(set(entries)) or set(entries) != expected:
    raise SystemExit(
        f"build-release: archive entries ({sorted(entries)}) do not match expected binaries ({sorted(expected)})"
    )
PY

(
  cd "$OUT_DIR"
  sha256_list "$ARCHIVE_NAME" > SHA256SUMS.new
  mv -f SHA256SUMS.new SHA256SUMS
)

# Verify the packaged archive unpacks cleanly and every unpacked binary passes version/signature checks.
VERIFY_TMP="$(mktemp -d)"
trap 'rm -rf "$VERIFY_TMP"' EXIT
tar -xzf "$ARCHIVE" -C "$VERIFY_TMP"
for bin in $BUILT_BINS; do
  verify_bin_version "$bin" "$VERIFY_TMP/$bin"
  if [ "$TARGET_OS" = "darwin" ]; then
    if [ "$HOST_OS" = "Darwin" ]; then
      codesign --verify --strict "$VERIFY_TMP/$bin"
    else
      rcodesign print-signature-info "$VERIFY_TMP/$bin" >/dev/null
    fi
  fi
done

FRAGMENT_PATH="$OUT_DIR/target-${TARGET}.json"
python3 - "$VER" "$STAMP" "$TARGET" "$ARCHIVE_NAME" "$BIN_DIR" "$ARCHIVE" "$BUILT_BINS" "$FRAGMENT_PATH.new" "$OUT_DIR/release.json.new" "$REPO/crates/brand/src/lib.rs" <<'PY'
import hashlib, json, os, re, sys
ver, stamp, target, archive_name, bin_dir, archive_path, built_bins_str, frag_path, manifest_path, brand_rs = sys.argv[1:11]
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
for name in sorted(built_bins_str.split()):
    bins[name] = sha256_file(os.path.join(bin_dir, name))

archive_sha = sha256_file(archive_path)
archive_size = os.path.getsize(archive_path)

fragment = {
    "manifest_version": 1,
    "version": ver,
    "published_at": stamp,
    "target": target,
    "archive": archive_name,
    "sha256": archive_sha,
    "size": archive_size,
    "binaries": bins,
}
with open(frag_path, "w", encoding="utf-8") as f:
    json.dump(fragment, f, indent=2, sort_keys=True)
    f.write("\n")

manifest = {
    "manifest_version": 1,
    "version": ver,
    "published_at": stamp,
    "shim_epoch": read_const("SHIM_EPOCH"),
    "min_required_shim_epoch": read_const("MIN_REQUIRED_SHIM_EPOCH"),
    "min_recommended_shim_epoch": read_const("MIN_RECOMMENDED_SHIM_EPOCH"),
    "targets": {
        target: {
            "archive": archive_name,
            "sha256": archive_sha,
            "size": archive_size,
            "binaries": bins,
        }
    },
    "signatures": [],
}
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
PY
mv -f "$FRAGMENT_PATH.new" "$FRAGMENT_PATH"
mv -f "$OUT_DIR/release.json.new" "$OUT_DIR/release.json"

echo "Staged verified Agent Chat v$VER [$TARGET] ($REV $STAMP) in $OUT_DIR"
