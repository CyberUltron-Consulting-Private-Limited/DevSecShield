#!/usr/bin/env bash
# build-bundle.sh - build the DevSecShield on-prem bundle on a connected machine (docs/onprem/INSTALL.md "Build").
#
#   scripts/onprem/build-bundle.sh --api-url https://<api host>[:port] --out <dir outside this checkout> [options]
#
# 1. the product images (scripts/deploy/build_images.sh, with its no-secret-files check), the frontend for --api-url
# 2. the MinIO image from deploy/local/minio
# 3. the infrastructure images of deploy/onprem/images.lock, pulled by digest and retagged <prefix>/<name>:<tag>-<v>
# 4. the scan-node downloads (image file, Helm chart, OVA/AMI kits) as staging.sh node-artifacts makes them
# 5. one `docker save --platform linux/amd64` of every image, gzip'd (pigz when present)
# 6. the single Alembic head of the backend image
# 7. the host scripts, compose files, nginx, overlay, offline data and INSTALL.md
# 8. bundle.env, MANIFEST.json, SHA256SUMS (scripts/onprem/lib/manifest.py: digests read from the archive itself)
# 9. the outer devsecshield-onprem-<v>.tar + .tar.sha256 (publish that SHA-256 out of band: the root of trust)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${HERE}/../.." && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=build-bundle
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: scripts/onprem/build-bundle.sh --api-url https://<api host>[:port] --out <dir> [options]

Builds devsecshield-onprem-<version>/ (and its .tar + .tar.sha256) in --out, for one API URL: the frontend inlines it.

  --api-url <url>         https://<api host>[:port] the installs of this bundle serve the API on (required)
  --out <dir>             where the bundle goes (required; not inside this checkout)
  --version <v>           bundle version (default <UTC YYYY.MM.DD>-<12-character commit>)
  --image-prefix <p>      image repository prefix, localhost/... (default localhost/devsecshield-onprem)
  --node-image <name>     the scan-node image name, localhost/... (default localhost/zeroshield/cbom-scan-node);
                          refused when <name>:<scan-node version> already exists on this machine
  --grype-db <file>       ship this Grype database archive as offline-data/grype-db.tar.zst
  --allow-dirty           build from a tree with uncommitted changes (the images then claim no commit)
  --no-archive            skip the outer .tar
  -h, --help              this help

Needs Docker with the containerd image store, buildx, git, python3, sha256sum, tar and gzip (pigz is used when present).
EOF
}

API_URL=""
OUT=""
VERSION=""
PREFIX=localhost/devsecshield-onprem
NODE_IMAGE=localhost/zeroshield/cbom-scan-node
GRYPE_DB=""
ALLOW_DIRTY=0
ARCHIVE=1
while (($#)); do
  case "$1" in
    --api-url) [[ -n "${2:-}" ]] || die "--api-url needs a value"; API_URL=$2; shift 2 ;;
    --out) [[ -n "${2:-}" ]] || die "--out needs a value"; OUT=$2; shift 2 ;;
    --version) [[ -n "${2:-}" ]] || die "--version needs a value"; VERSION=$2; shift 2 ;;
    --image-prefix) [[ -n "${2:-}" ]] || die "--image-prefix needs a value"; PREFIX=$2; shift 2 ;;
    --node-image) [[ -n "${2:-}" ]] || die "--node-image needs a value"; NODE_IMAGE=$2; shift 2 ;;
    --grype-db) [[ -n "${2:-}" ]] || die "--grype-db needs a value"; GRYPE_DB=$2; shift 2 ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --no-archive) ARCHIVE=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# ------------------------------------------------------------------------------------------------ preflight
STARTED=${SECONDS}
NAME_RE='^localhost(/[a-z0-9]+([._-][a-z0-9]+)*)+$'
[[ -n "${API_URL}" ]] || die "--api-url is required (see --help)"
[[ "${API_URL}" =~ ${API_URL_RE} ]] || die "--api-url must be https://<host>[:port] (lower case, no path): ${API_URL}"
url_host_port "${API_URL}" >/dev/null
[[ -n "${OUT}" ]] || die "--out is required (see --help)"
OUT="$(realpath -m -- "${OUT}")"
[[ "${OUT}" != "${REPO_ROOT}" && "${OUT}" != "${REPO_ROOT}/"* ]] ||
  die "--out ${OUT} is inside this checkout: bundles are never written into the repository"
[[ "${PREFIX}" =~ ${NAME_RE} ]] || die "--image-prefix must be localhost/<path> (a name no public registry resolves)"
[[ "${NODE_IMAGE}" =~ ${NAME_RE} ]] || die "--node-image must be localhost/<path>"
[[ -z "${GRYPE_DB}" || -f "${GRYPE_DB}" ]] || die "--grype-db ${GRYPE_DB} is not a file"
for t in git python3 sha256sum tar gzip docker; do
  command -v "${t}" >/dev/null 2>&1 || die "${t} is not installed"
done
SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null)" || die "${REPO_ROOT} is not a git checkout"
REF="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
DIRTY=0
if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain --untracked-files=normal)" ]]; then
  ((ALLOW_DIRTY)) || die "the checkout has uncommitted or untracked changes: commit them, or pass --allow-dirty"
  DIRTY=1
  warn "building from a dirty tree: the images report build \"unknown\""
fi
if [[ -z "${VERSION}" ]]; then
  VERSION="$(date -u +%Y.%m.%d)-${SHA:0:12}"
  if ((DIRTY)); then VERSION="${VERSION}-dirty"; fi
fi
[[ "${VERSION}" =~ ${VERSION_RE} ]] || die "--version must be 1-64 letters, digits, dots, dashes or underscores"
[[ "$(image_store_kind)" == containerd ]] ||
  die "this machine's Docker uses the classic image store: the bundle needs the containerd image store" \
    "(\"features\": {\"containerd-snapshotter\": true} in /etc/docker/daemon.json), which keeps image digests"
NODE_VERSION="$(sed -n -E 's/^VERSION = "([^"]+)"$/\1/p' "${REPO_ROOT}/scan_node/zs_scan_node/__init__.py")"
[[ -n "${NODE_VERSION}" ]] || die "cannot read the scan-node VERSION from scan_node/zs_scan_node/__init__.py"
if docker image inspect "${NODE_IMAGE}:${NODE_VERSION}" >/dev/null 2>&1; then
  die "${NODE_IMAGE}:${NODE_VERSION} already exists on this machine and may belong to someone else: remove it" \
    "yourself, or pass --node-image <another localhost/ name>"
fi
B="${OUT}/devsecshield-onprem-${VERSION}"
[[ ! -e "${B}" ]] || die "${B} exists already"
LOCK="${REPO_ROOT}/deploy/onprem/images.lock"
mkdir -p "${B}"/{lib,compose/nginx,images,node-artifacts,offline-data,docs}
NODE_TAGGED=0 # 1 while the scan-node tag this run builds exists
cleanup() { # EXIT trap: a failed build leaves no half-written bundle behind (only what this run created)
  local rc=$?
  if ((rc != 0)); then
    rm -rf "${B}"
    rm -f "${OUT}/devsecshield-onprem-${VERSION}.tar.part"
    if ((NODE_TAGGED)); then docker image rm "${NODE_IMAGE}:${NODE_VERSION}" >/dev/null 2>&1 || true; fi
    log "the build FAILED (output above); removed the partial ${B}"
  fi
}
trap cleanup EXIT
log "bundle ${VERSION} for ${API_URL} in ${B} (commit ${SHA:0:12}${REF:+ on ${REF}})"

# ------------------------------------------------------------------------------------------------ 1. 2. 3. images
build_args=(DSS_IMAGE_PREFIX="${PREFIX}" DSS_TAG="${VERSION}" NEXT_PUBLIC_BACKEND_URL="${API_URL}")
if ((DIRTY == 0)); then build_args+=(DSS_BUILD_SHA="${SHA}"); fi
env "${build_args[@]}" "${REPO_ROOT}/scripts/deploy/build_images.sh" >&2
log "building ${PREFIX}/devsecshield-minio:${VERSION} (deploy/local/minio)"
docker buildx build --load --provenance=false --label "org.opencontainers.image.version=${VERSION}" \
  -t "${PREFIX}/devsecshield-minio:${VERSION}" "${REPO_ROOT}/deploy/local/minio" >&2
declare -A REF_OF=(
  [BACKEND]="${PREFIX}/devsecshield-backend:${VERSION}" [FRONTEND]="${PREFIX}/devsecshield-frontend:${VERSION}"
  [SCAN_WORKER]="${PREFIX}/scan-worker:${VERSION}" [DAST_WORKER]="${PREFIX}/dast-worker:${VERSION}"
  [MINIO]="${PREFIX}/devsecshield-minio:${VERSION}"
)
declare -A UPSTREAM_OF=()
while read -r name upstream rest; do
  [[ -n "${name}" && "${name}" != \#* ]] || continue
  [[ -z "${rest}" && "${name}" =~ ^[a-z0-9-]+$ && "${upstream}" =~ ^([a-z0-9./_-]+):([A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})$ ]] ||
    die "images.lock: malformed line for ${name}"
  repo=${BASH_REMATCH[1]}
  tag=${BASH_REMATCH[2]}
  digest=${BASH_REMATCH[3]}
  key="$(tr 'a-z-' 'A-Z_' <<<"${name}")"
  [[ " ${IMAGE_KEYS[*]} " == *" ${key} "* ]] || die "images.lock: ${name} is not an image of the bundle"
  # by digest only (repo@digest): pulling <repo>:<tag>@<digest> could move this machine's <repo>:<tag>
  log "pulling ${repo}@${digest} (${name} ${tag})"
  docker pull --platform linux/amd64 "${repo}@${digest}" >&2
  docker tag "${repo}@${digest}" "${PREFIX}/${name}:${tag}-${VERSION}"
  REF_OF[${key}]="${PREFIX}/${name}:${tag}-${VERSION}"
  UPSTREAM_OF[${key}]="${upstream}"
done <"${LOCK}"
for key in "${IMAGE_KEYS[@]}"; do
  [[ -n "${REF_OF[${key}]:-}" ]] || die "no image for ${key} (images.lock)"
done

# ------------------------------------------------------------------------------------------------ 4. scan node
log "scan-node downloads ${NODE_VERSION} (${NODE_IMAGE}:${NODE_VERSION})"
NODE_TAGGED=1
SCAN_NODE_IMAGE="${NODE_IMAGE}" OUT_DIR="${B}/node-artifacts" "${REPO_ROOT}/scripts/release/scan_node_image.sh" \
  build "${NODE_VERSION}" >&2
node_build="$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' \
  "${NODE_IMAGE}:${NODE_VERSION}" 2>/dev/null || true)"
[[ "${node_build}" =~ ^[0-9a-f]{40}$ ]] || {
  warn "the node image carries no commit: the server cannot tell which nodes are out of date"
  node_build=""
}
python3 -I "${REPO_ROOT}/scripts/release/node_artifacts.py" --version "${NODE_VERSION}" \
  --image-ref "${NODE_IMAGE}:${NODE_VERSION}" --out "${B}/node-artifacts" --build "${node_build}" >&2
docker image rm "${NODE_IMAGE}:${NODE_VERSION}" >/dev/null # only the tag this run created (refused above otherwise)
NODE_TAGGED=0

# ------------------------------------------------------------------------------------------------ 5. 6. archive, head
IMAGES_ARCHIVE="images/devsecshield-images-${VERSION}.tar.gz"
refs=()
for key in "${IMAGE_KEYS[@]}"; do refs+=("${REF_OF[${key}]}"); done
if command -v pigz >/dev/null 2>&1; then compress=(pigz -1); else compress=(gzip -1); fi
log "docker save --platform linux/amd64 of ${#refs[@]} images | ${compress[0]} -1 (several minutes)"
docker save --platform linux/amd64 "${refs[@]}" | "${compress[@]}" >"${B}/${IMAGES_ARCHIVE}.part"
mv -f "${B}/${IMAGES_ARCHIVE}.part" "${B}/${IMAGES_ARCHIVE}"
HEAD="$(alembic_heads "${REF_OF[BACKEND]}")"
BACKEND_VERSION="$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "${REF_OF[BACKEND]}" |
  sed -n 's/^DSS_BUILD_VERSION=//p')"
log "Alembic head ${HEAD}; backend version ${BACKEND_VERSION:-?}"

# ------------------------------------------------------------------------------------------------ 7. files
for f in install.sh upgrade.sh backup.sh restore.sh dss.sh; do
  install -m 755 "${HERE}/${f}" "${B}/${f}"
done
install -m 644 "${HERE}/lib/common.sh" "${B}/lib/common.sh"
for f in docker-compose.yml docker-compose.intranet.yml env.template backend.env.template; do
  install -m 644 "${REPO_ROOT}/deploy/onprem/${f}" "${B}/compose/${f}"
done
install -m 755 "${REPO_ROOT}/deploy/onprem/nginx/40-dss-site.sh" "${B}/compose/nginx/40-dss-site.sh"
install -m 644 "${REPO_ROOT}/deploy/onprem/nginx/https.conf.template" "${B}/compose/nginx/https.conf.template"
cp -R "${REPO_ROOT}/compose/aibom-config-overlay" "${B}/compose/aibom-config-overlay"
if [[ -f "${REPO_ROOT}/docs/onprem/INSTALL.md" ]]; then
  install -m 644 "${REPO_ROOT}/docs/onprem/INSTALL.md" "${B}/docs/INSTALL.md"
else
  rmdir "${B}/docs"
  warn "docs/onprem/INSTALL.md is missing: the bundle ships without it"
fi
install -m 644 "${REPO_ROOT}/backend/utilities/cbom_sources/data/crypto_kb.json" "${B}/offline-data/crypto_kb.json"
install -m 644 "${REPO_ROOT}/aibom/src/aibom/cbom/data/osv_snapshot.json" "${B}/offline-data/osv_snapshot.json"
if [[ -n "${GRYPE_DB}" ]]; then install -m 644 "${GRYPE_DB}" "${B}/offline-data/grype-db.tar.zst"; fi
chmod -R u=rwX,go=rX "${B}"
chmod 755 "${B}"/*.sh "${B}/compose/nginx/40-dss-site.sh"

# ------------------------------------------------------------------------------------------------ 8. manifest
margs=(--bundle "${B}" --archive "${IMAGES_ARCHIVE}" --version "${VERSION}" --api-url "${API_URL}"
  --alembic-head "${HEAD}" --build-sha "${SHA}" --build-ref "${REF}" --backend-version "${BACKEND_VERSION}"
  --docker-version "$(docker version -f '{{.Server.Version}}' 2>/dev/null || true)" --scan-node-version "${NODE_VERSION}")
if ((DIRTY)); then margs+=(--dirty); fi
for key in "${IMAGE_KEYS[@]}"; do
  margs+=(--image "${key}=${REF_OF[${key}]}")
  if [[ -n "${UPSTREAM_OF[${key}]:-}" ]]; then margs+=(--upstream "${key}=${UPSTREAM_OF[${key}]}"); fi
done
python3 -I "${HERE}/lib/manifest.py" "${margs[@]}" >&2
chmod 644 "${B}/MANIFEST.json" "${B}/SHA256SUMS" "${B}/bundle.env"
verify_bundle "${B}" # what install.sh will check first

# ------------------------------------------------------------------------------------------------ 9. outer archive
OUTER=""
if ((ARCHIVE)); then
  OUTER="${OUT}/devsecshield-onprem-${VERSION}.tar"
  log "writing ${OUTER}"
  tar -C "${OUT}" --owner=0 --group=0 --numeric-owner -cf "${OUTER}.part" "devsecshield-onprem-${VERSION}"
  mv -f "${OUTER}.part" "${OUTER}"
  (cd "${OUT}" && sha256sum "${OUTER##*/}" >"${OUTER##*/}.sha256")
fi
trap - EXIT

# ------------------------------------------------------------------------------------------------ 10. report
size() { du -sh "$1" | cut -f1; }
printf 'bundle %s (%s) for %s\n' "${VERSION}" "${B}" "${API_URL}"
printf '  images archive:   %s\n' "$(size "${B}/${IMAGES_ARCHIVE}")"
printf '  node-artifacts:   %s\n' "$(size "${B}/node-artifacts")"
printf '  bundle directory: %s\n' "$(size "${B}")"
if [[ -n "${OUTER}" ]]; then
  printf '  outer tar:        %s %s\n' "$(size "${OUTER}")" "${OUTER}"
  printf '  outer SHA-256:    %s\n' "$(cut -d' ' -f1 "${OUTER}.sha256")"
fi
printf '  MANIFEST.json:    sha256 %s\n' "$(sha256sum "${B}/MANIFEST.json" | cut -d' ' -f1)"
printf '  elapsed:          %d s\n' "$((SECONDS - STARTED))"
