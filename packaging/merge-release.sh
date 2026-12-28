#!/usr/bin/env bash
# Fail-closed multi-target release merger (Invariants U1, U12).
# Combines per-target target-<target>.json fragments and archives staged by
# packaging/build-release.sh into unified SHA256SUMS, release.json, and version.txt.
#
# Usage:
#   packaging/merge-release.sh <dist-dir> [--require linux-x86_64,darwin-aarch64]
set -euo pipefail

usage() {
  echo "usage: $0 <dist-dir> [--require target1,target2]" >&2
  exit 2
}

DIST_DIR=""
REQUIRED_TARGETS=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --require)
      [ "$#" -ge 2 ] || usage
      if [ -n "$REQUIRED_TARGETS" ]; then
        REQUIRED_TARGETS="${REQUIRED_TARGETS},$2"
      else
        REQUIRED_TARGETS="$2"
      fi
      shift 2
      ;;
    --require=*)
      val="${1#--require=}"
      if [ -n "$REQUIRED_TARGETS" ]; then
        REQUIRED_TARGETS="${REQUIRED_TARGETS},${val}"
      else
        REQUIRED_TARGETS="$val"
      fi
      shift
      ;;
    -h|--help)
      usage
      ;;
    -*)
      echo "merge-release: unknown option: $1" >&2
      usage
      ;;
    *)
      if [ -n "$DIST_DIR" ]; then
        echo "merge-release: unexpected extra argument: $1" >&2
        usage
      fi
      DIST_DIR="$1"
      shift
      ;;
  esac
done

[ -n "$DIST_DIR" ] || usage
if [ ! -d "$DIST_DIR" ]; then
  echo "merge-release: dist directory does not exist: $DIST_DIR" >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$(CDPATH='' cd "$DIST_DIR" && pwd)"

VER="$(tr -d ' \t\r\n' < "$REPO/apps/installer/version.txt")"
case "$VER" in
  0.[0-9][0-9][0-9]) ;;
  *)
    echo "merge-release: invalid apps/installer/version.txt: '$VER' (expected 0.NNN)" >&2
    exit 1
    ;;
esac

REV="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - "$DIST_DIR" "$VER" "$REV" "$STAMP" "$REQUIRED_TARGETS" "$REPO/crates/brand/src/lib.rs" <<'PY'
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile

dist_dir, expected_ver, rev, stamp, required_csv, brand_rs = sys.argv[1:7]

brand_src = open(brand_rs, "r", encoding="utf-8").read()


def read_const(name):
    m = re.search(rf"pub const {name}\s*:\s*u32\s*=\s*(\d+)\s*;", brand_src)
    if not m:
        raise SystemExit(f"merge-release: missing {name} in {brand_rs}")
    return int(m.group(1))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(65536), b""):
        h.update(chunk)
    return h.hexdigest()


fragment_paths = sorted(glob.glob(os.path.join(dist_dir, "target-*.json")))
if not fragment_paths:
    raise SystemExit(f"merge-release: no target-*.json fragments found in {dist_dir}")

REQUIRED_CORE_BINS = {"agentchat", "agentchatd", "agentchat-mcp", "agentchat-install"}
ALLOWED_ALL_BINS = REQUIRED_CORE_BINS | {"agentchat-tray"}

targets = {}
sums_rows = []
published_at = stamp

for frag_path in fragment_paths:
    with open(frag_path, "r", encoding="utf-8") as f:
        frag = json.load(f)
    if not isinstance(frag, dict):
        raise SystemExit(f"merge-release: fragment is not a JSON object: {frag_path}")
    if frag.get("manifest_version") != 1:
        raise SystemExit(f"merge-release: unsupported manifest_version in {frag_path}")
    frag_ver = frag.get("version")
    if frag_ver != expected_ver:
        raise SystemExit(
            f"merge-release: version mismatch in {frag_path}: got {frag_ver!r}, expected {expected_ver!r} (apps/installer/version.txt)"
        )
    target = frag.get("target")
    if not isinstance(target, str) or not re.fullmatch(r"[a-z0-9_-]+", target):
        raise SystemExit(f"merge-release: invalid target in {frag_path}: {target!r}")
    expected_frag_name = f"target-{target}.json"
    if os.path.basename(frag_path) != expected_frag_name:
        raise SystemExit(
            f"merge-release: fragment filename {os.path.basename(frag_path)} does not match target {target!r}"
        )
    if target in targets:
        raise SystemExit(f"merge-release: duplicate target {target!r}")

    archive = frag.get("archive")
    expected_archive = f"agentchat-{target}.tar.gz"
    if archive != expected_archive:
        raise SystemExit(
            f"merge-release: unexpected archive name in {frag_path}: got {archive!r}, expected {expected_archive!r}"
        )
    archive_path = os.path.join(dist_dir, archive)
    if not os.path.isfile(archive_path) or os.path.islink(archive_path):
        raise SystemExit(f"merge-release: missing or non-regular archive {archive_path}")

    expected_sha = frag.get("sha256")
    if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise SystemExit(f"merge-release: invalid sha256 in {frag_path}")
    actual_sha = sha256_file(archive_path)
    if actual_sha != expected_sha:
        raise SystemExit(
            f"merge-release: SHA-256 mismatch for {archive}: fragment={expected_sha}, actual={actual_sha}"
        )

    actual_size = os.path.getsize(archive_path)
    if frag.get("size") != actual_size:
        raise SystemExit(
            f"merge-release: size mismatch for {archive}: fragment={frag.get('size')}, actual={actual_size}"
        )

    binaries = frag.get("binaries")
    if not isinstance(binaries, dict) or not binaries:
        raise SystemExit(f"merge-release: missing binaries map in {frag_path}")
    bin_names = set(binaries.keys())
    if not REQUIRED_CORE_BINS.issubset(bin_names):
        missing_bins = sorted(REQUIRED_CORE_BINS - bin_names)
        raise SystemExit(f"merge-release: {frag_path} missing required binaries: {missing_bins}")
    extra_bins = sorted(bin_names - ALLOWED_ALL_BINS)
    if extra_bins:
        raise SystemExit(f"merge-release: {frag_path} lists unexpected binaries: {extra_bins}")
    for bname, bsha in binaries.items():
        if not isinstance(bsha, str) or not re.fullmatch(r"[0-9a-f]{64}", bsha):
            raise SystemExit(f"merge-release: invalid binary sha256 for {bname} in {frag_path}")

    # Verify via system tar -tzf that there are zero AppleDouble (._*) or unexpected entries.
    tar_list = subprocess.run(
        ["tar", "-tzf", archive_path],
        check=False,
        capture_output=True,
        text=True,
    )
    if tar_list.returncode != 0:
        raise SystemExit(f"merge-release: tar -tzf failed for {archive}: {tar_list.stderr.strip()}")
    raw_entries = [line for line in tar_list.stdout.splitlines() if line]
    normalized_tar_entries = []
    for raw_entry in raw_entries:
        if raw_entry.startswith("/") or "\\" in raw_entry or ".." in raw_entry.split("/"):
            raise SystemExit(f"merge-release: unsafe tar entry {raw_entry!r} in {archive}")
        norm = raw_entry[2:] if raw_entry.startswith("./") else raw_entry
        base = os.path.basename(norm)
        if base.startswith("._") or "/._" in norm or norm.startswith("._"):
            raise SystemExit(f"merge-release: AppleDouble entry {raw_entry!r} in {archive}")
        normalized_tar_entries.append(norm)
    if len(normalized_tar_entries) != len(set(normalized_tar_entries)):
        raise SystemExit(f"merge-release: duplicate entries in {archive}: {normalized_tar_entries}")
    if set(normalized_tar_entries) != bin_names:
        raise SystemExit(
            f"merge-release: tar entries in {archive} ({sorted(normalized_tar_entries)}) != declared binaries ({sorted(bin_names)})"
        )

    # Also inspect archive members directly with tarfile to enforce regular files and exact binary hashes.
    seen_members = set()
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                raise SystemExit(f"merge-release: unsafe archive member {name!r} in {archive}")
            norm = name[2:] if name.startswith("./") else name
            base = os.path.basename(norm)
            if base.startswith("._") or norm.startswith("._"):
                raise SystemExit(f"merge-release: AppleDouble member {name!r} in {archive}")
            if not member.isfile():
                raise SystemExit(f"merge-release: non-regular member {name!r} in {archive}")
            if norm not in bin_names:
                raise SystemExit(f"merge-release: unexpected member {name!r} in {archive}")
            if norm in seen_members:
                raise SystemExit(f"merge-release: duplicate member {name!r} in {archive}")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise SystemExit(f"merge-release: unreadable member {name!r} in {archive}")
            got_bin_sha = sha256_stream(extracted)
            if got_bin_sha != binaries[norm]:
                raise SystemExit(
                    f"merge-release: binary SHA-256 mismatch for {norm} in {archive}: fragment={binaries[norm]}, actual={got_bin_sha}"
                )
            seen_members.add(norm)
    if seen_members != bin_names:
        raise SystemExit(
            f"merge-release: missing members in {archive}: {sorted(bin_names - seen_members)}"
        )

    targets[target] = {
        "archive": archive,
        "sha256": actual_sha,
        "size": actual_size,
        "binaries": dict(sorted(binaries.items())),
    }
    sums_rows.append((archive, actual_sha))

required = [t.strip() for t in required_csv.split(",") if t.strip()]
missing_required = [t for t in required if t not in targets]
if missing_required:
    raise SystemExit(
        f"merge-release: missing required target(s): {', '.join(missing_required)} (present: {', '.join(sorted(targets))})"
    )

sums_rows.sort(key=lambda row: row[0])
sums_tmp = os.path.join(dist_dir, "SHA256SUMS.new")
with open(sums_tmp, "w", encoding="utf-8") as f:
    for archive, sha in sums_rows:
        f.write(f"{sha}  {archive}\n")
os.replace(sums_tmp, os.path.join(dist_dir, "SHA256SUMS"))

manifest = {
    "manifest_version": 1,
    "version": expected_ver,
    "published_at": published_at,
    "shim_epoch": read_const("SHIM_EPOCH"),
    "min_required_shim_epoch": read_const("MIN_REQUIRED_SHIM_EPOCH"),
    "min_recommended_shim_epoch": read_const("MIN_RECOMMENDED_SHIM_EPOCH"),
    "targets": dict(sorted(targets.items())),
    "signatures": [],
}
manifest_tmp = os.path.join(dist_dir, "release.json.new")
with open(manifest_tmp, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(manifest_tmp, os.path.join(dist_dir, "release.json"))

version_tmp = os.path.join(dist_dir, "version.txt.new")
with open(version_tmp, "w", encoding="utf-8") as f:
    f.write(f"v{expected_ver} ({rev} {published_at})\n")
os.replace(version_tmp, os.path.join(dist_dir, "version.txt"))

print(
    f"Merged verified Agent Chat v{expected_ver} ({', '.join(sorted(targets))}) in {dist_dir}"
)
PY
