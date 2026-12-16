#!/bin/sh
# Installs the compiled scan node. The zip contains this script and the binary.
# Nothing in the zip is Python source.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
bin="$here/zs-scan-node"
state=${ZS_STATE_DIR:-/var/lib/zs-node}

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root so the discovery sweep can send SYN packets." >&2
  exit 1
fi
if [ ! -x "$bin" ]; then
  echo "Missing $bin" >&2
  exit 1
fi
install -d -m 0700 "$state"
if [ -n "${ZS_DOCKER_VOLUME:-}" ] && [ ! -f "$state/node.json" ] && command -v docker >/dev/null 2>&1; then
  cid=$(docker create -v "${ZS_DOCKER_VOLUME}:/var/lib/zs-node" alpine:3.20 true)
  docker cp "$cid":/var/lib/zs-node/. "$state/" || true
  docker rm "$cid" >/dev/null
fi
export ZS_STATE_DIR="$state"
export ZS_NODE_VERSION="${ZS_NODE_VERSION:-1.0.10}"
exec "$bin"
