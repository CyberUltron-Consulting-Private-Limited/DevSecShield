#!/usr/bin/env bash
# Builds the self-contained Windows Server 2019 offline deployment kit:
#   dist/scan-node/scan-node-win2019-<version>.zip
# Bundles:
#   - Dockerfile.windows + PowerShell scripts for Path A (Windows Docker) & Path B (Windows Service)
#   - zs_scan_node Python package (clean, no __pycache__)
#   - All 36 win_amd64 cp311 wheels from requirements-windows.txt
#   - Official Python 3.11.9 Windows 64-bit installer and embeddable zip (SHA-256 verified)
#   - Official get-pip.py with its bundled pip wheel (SHA-256 verified, no PyPI at install time)
#   - Official Docker Engine CE 27.5.1 static Windows binaries (SHA-256 verified)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WIN_DIR="$ROOT_DIR/scan_node/windows"
OUT_DIR="$ROOT_DIR/dist/scan-node"
VERSION="${1:-1.0.10}"
COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"

PYTHON_URL="https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe"
PYTHON_SHA256="5ee42c4eee1e6b4464bb23722f90b45303f79442df63083f05322f1785f5fdde"
EMBED_URL="https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"
EMBED_SHA256="009d6bf7e3b2ddca3d784fa09f90fe54336d5b60f0e0f305c37f400bf83cfd3b"
GETPIP_URL="https://bootstrap.pypa.io/get-pip.py"
GETPIP_SHA256="5e94c07a6edd97b0253953e677990add4f01a9ae5a56ee3ff00fbfa17156985f"

DOCKER_URL="https://download.docker.com/win/static/stable/x86_64/docker-27.5.1.zip"
DOCKER_SHA256="a573be076030c8babe34ffcd89c7ad6e720cfb4f876a0f8412dba7ecdd368926"

CACHE_DIR="${TMPDIR:-/tmp}/zs-win2019-cache"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zs-win2019-stage.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$CACHE_DIR/wheels" "$OUT_DIR"

echo "==> [1/4] Fetching / verifying Python 3.11.9 win64 installer"
if [[ ! -f "$CACHE_DIR/python-3.11.9-amd64.exe" ]]; then
  if [[ -f "/tmp/python-3.11.9-amd64.exe" ]]; then
    cp "/tmp/python-3.11.9-amd64.exe" "$CACHE_DIR/python-3.11.9-amd64.exe"
  else
    curl -fsSL -o "$CACHE_DIR/python-3.11.9-amd64.exe" "$PYTHON_URL"
  fi
fi
echo "$PYTHON_SHA256  $CACHE_DIR/python-3.11.9-amd64.exe" | sha256sum -c -
if [[ ! -f "$CACHE_DIR/python-3.11.9-embed-amd64.zip" ]]; then
  curl -fsSL -o "$CACHE_DIR/python-3.11.9-embed-amd64.zip" "$EMBED_URL"
fi
echo "$EMBED_SHA256  $CACHE_DIR/python-3.11.9-embed-amd64.zip" | sha256sum -c -
if [[ ! -f "$CACHE_DIR/get-pip.py" ]]; then
  curl -fsSL -o "$CACHE_DIR/get-pip.py" "$GETPIP_URL"
fi
echo "$GETPIP_SHA256  $CACHE_DIR/get-pip.py" | sha256sum -c -

echo "==> [2/4] Fetching / verifying Docker CE 27.5.1 static Windows binaries"
if [[ ! -f "$CACHE_DIR/docker-27.5.1.zip" ]]; then
  if [[ -f "/tmp/docker-27.5.1.zip" ]]; then
    cp "/tmp/docker-27.5.1.zip" "$CACHE_DIR/docker-27.5.1.zip"
  else
    curl -fsSL -o "$CACHE_DIR/docker-27.5.1.zip" "$DOCKER_URL"
  fi
fi
echo "$DOCKER_SHA256  $CACHE_DIR/docker-27.5.1.zip" | sha256sum -c -

echo "==> [3/4] Downloading win_amd64 cp311 offline wheels"
rm -rf "$CACHE_DIR/wheels" && mkdir -p "$CACHE_DIR/wheels"
if [[ -d "/tmp/zs_win_wheels" ]] && [[ "$(ls -1 /tmp/zs_win_wheels/*.whl 2>/dev/null | wc -l)" -ge 30 ]]; then
  cp /tmp/zs_win_wheels/*.whl "$CACHE_DIR/wheels/"
else
  uv run --no-project --python 3.11 --with pip python -m pip download \
    --dest "$CACHE_DIR/wheels" \
    --only-binary=:all: \
    --platform win_amd64 \
    --python-version 311 \
    --implementation cp \
    -r "$WIN_DIR/requirements-windows.txt"
fi

echo "==> [4/4] Assembling bundle"
BUNDLE_ROOT="$STAGE_DIR/zs-scan-node-win2019-$VERSION"
mkdir -p "$BUNDLE_ROOT/vendor" "$BUNDLE_ROOT/wheels"

cp "$WIN_DIR/Dockerfile.windows" \
   "$WIN_DIR/requirements-windows.txt" \
   "$WIN_DIR/1-install-windows-docker.ps1" \
   "$WIN_DIR/2-build-and-run-docker.ps1" \
   "$WIN_DIR/install-windows-service.ps1" \
   "$WIN_DIR/install-python.ps1" \
   "$WIN_DIR/uninstall-windows-service.ps1" \
   "$WIN_DIR/README-WINDOWS.txt" \
   "$BUNDLE_ROOT/"

printf '%s\n' "$COMMIT" > "$BUNDLE_ROOT/BUILD_COMMIT.txt"
cp "$CACHE_DIR/python-3.11.9-amd64.exe" "$BUNDLE_ROOT/vendor/"
cp "$CACHE_DIR/python-3.11.9-embed-amd64.zip" "$BUNDLE_ROOT/vendor/"
cp "$CACHE_DIR/get-pip.py" "$BUNDLE_ROOT/vendor/"
cp "$CACHE_DIR/docker-27.5.1.zip" "$BUNDLE_ROOT/vendor/"
cp "$CACHE_DIR/wheels"/*.whl "$BUNDLE_ROOT/wheels/"

rsync -a --exclude '__pycache__' --exclude '*.pyc' \
  "$ROOT_DIR/scan_node/zs_scan_node/" "$BUNDLE_ROOT/zs_scan_node/"

OUT_ZIP="$OUT_DIR/scan-node-win2019-$VERSION.zip"
rm -f "$OUT_ZIP"
python3 - "$STAGE_DIR" "zs-scan-node-win2019-$VERSION" "$OUT_ZIP" <<'PY'
import os, sys, zipfile
stage, root_name, out_zip = sys.argv[1], sys.argv[2], sys.argv[3]
base = os.path.join(stage, root_name)
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            arc = os.path.relpath(full, stage)
            zf.write(full, arc)
PY
sha256sum "$OUT_ZIP" > "$OUT_ZIP.sha256"

echo ""
echo "Built: $OUT_ZIP"
ls -lh "$OUT_ZIP" "$OUT_ZIP.sha256"
cat "$OUT_ZIP.sha256"
