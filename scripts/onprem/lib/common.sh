#!/usr/bin/env bash
# lib/common.sh - shared by the DevSecShield on-prem scripts: install.sh, upgrade.sh, backup.sh, restore.sh, dss.sh
# (in a bundle and in <install dir>/bin) and scripts/onprem/build-bundle.sh. Sourced, never run.
#
# The air-gapped host needs bash, coreutils, sed, awk, find, tar, gzip, openssl and docker (with compose v2.20+); no
# python. Nothing here prints a secret or puts one in a command line: generated values go from openssl to a file, and
# containers read their passwords from their own environment.
set -euo pipefail
export LC_ALL=C # sort, comm, awk and the regexes below behave the same on every host

DSS_LOG_TAG="${DSS_LOG_TAG:-onprem}"
log() { printf '[%s %s] %s\n' "${DSS_LOG_TAG}" "$(date -u +%H:%M:%S)" "$*" >&2; }
warn() { log "WARNING: $*"; }
die() {
  printf '[%s] ERROR: %s\n' "${DSS_LOG_TAG}" "$*" >&2
  exit 1
}

# Strict shapes of the bundle.env values (plan section f) and of what the scripts write.
# shellcheck disable=SC2034 # used by the scripts that source this file
REF_RE='^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]{1,128}@sha256:[0-9a-f]{64}$'
VERSION_RE='^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$'
API_URL_RE='^https://[a-z0-9.-]+(:[0-9]{1,5})?$'
DIGEST_RE='^sha256:[0-9a-f]{64}$'
REVISION_RE='^[0-9A-Za-z_]{1,64}$'
# The bundle's images: DSS_IMAGE_<KEY> (ref@digest) and DSS_CONFIG_<KEY> (config digest) in bundle.env and .env.
IMAGE_KEYS=(POSTGRES MONGO RABBITMQ MINIO MAILPIT NGINX BACKEND FRONTEND SCAN_WORKER DAST_WORKER)
ALEMBIC_INI=/prod_database_migrations/alembic.ini
BACKEND_PYTHON=/backend/.venv/bin/python
# Stateful infrastructure (kept running by backup --offline) and the one-shots.
INFRA_SERVICES=" postgres mongo rabbitmq minio mailpit "
ONESHOT_SERVICES=" migrate minio-init "
# The generated secrets (KEY=change-me in the templates) and the account names they belong to: what restore.sh
# brings back from a backup, so the restored data and its keys match.
# shellcheck disable=SC2034 # used by restore.sh
SECRET_ENV_KEYS=(PG_USER PG_USER_PASS PG_DB MONGO_INITDB_ROOT_USERNAME MONGO_INITDB_ROOT_PASSWORD RABBIT_ADMIN_USERNAME
  RABBIT_ADMIN_PASSWORD AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY)
# shellcheck disable=SC2034 # used by restore.sh
SECRET_BACKEND_KEYS=(JWT_SECRET_KEY JWT_REFRESH_SECRET_KEY ENCRYPTION_KEY CERTIN_HMAC_SECRET)

# ------------------------------------------------------------------------------------------------ env files
env_get() { # <file> <KEY> [default]: the value of KEY=... in <file> without sourcing it (values are never executed)
  local file=$1 key=$2 v=""
  [[ "${key}" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "env_get: bad key ${key}"
  if [[ -f "${file}" ]]; then
    v="$(sed -n -E "s/^${key}=[\"']?([^\"']*)[\"']?[[:space:]]*$/\1/p" "${file}" | tail -n 1)"
  fi
  printf '%s\n' "${v:-${3:-}}"
}

set_env_line() { # <file> <KEY> <value>: set one KEY=value line (added when missing); the caller checks the value
  local file=$1 key=$2 value=$3 line tmp found=0
  [[ "${key}" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "set_env_line: bad key ${key}"
  [[ "${value}" != *$'\n'* ]] || die "set_env_line: ${key}: a value cannot hold a newline"
  tmp="$(mktemp "${file}.XXXXXX")"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ "${line}" == "${key}="* ]]; then
      if ((found == 0)); then printf '%s=%s\n' "${key}" "${value}"; fi
      found=1
    else
      printf '%s\n' "${line}"
    fi
  done <"${file}" >"${tmp}"
  if ((found == 0)); then printf '%s=%s\n' "${key}" "${value}" >>"${tmp}"; fi
  chmod --reference="${file}" "${tmp}"
  mv -f "${tmp}" "${file}"
}

secret_for() { # <KEY>: a fresh random value of the shape KEY needs (to a file only, never printed to a terminal)
  case "$1" in
    ENCRYPTION_KEY) openssl rand -base64 32 | tr '+/' '-_' ;; # Fernet: urlsafe base64 of 32 random bytes
    JWT_SECRET_KEY | JWT_REFRESH_SECRET_KEY | CERTIN_HMAC_SECRET) openssl rand -hex 32 ;;
    AWS_ACCESS_KEY_ID) openssl rand -hex 10 ;; # 20 hex characters: the MinIO root user
    AWS_SECRET_ACCESS_KEY) openssl rand -hex 20 ;;
    *) openssl rand -hex 24 ;; # postgres, mongo and rabbitmq passwords
  esac
}

render_env() { # <template> <out>: the template with every KEY=change-me replaced by a fresh value (mode 600)
  local template=$1 out=$2 line tmp
  [[ -f "${template}" ]] || die "missing ${template}"
  tmp="$(mktemp "${out}.XXXXXX")"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ "${line}" =~ ^([A-Z][A-Z0-9_]*)=change-me$ ]]; then
      printf '%s=%s\n' "${BASH_REMATCH[1]}" "$(secret_for "${BASH_REMATCH[1]}")"
    else
      printf '%s\n' "${line}"
    fi
  done <"${template}" >"${tmp}"
  if grep -q '=change-me$' "${tmp}"; then
    rm -f "${tmp}"
    die "a change-me placeholder is left in ${out}"
  fi
  chmod 600 "${tmp}"
  mv -f "${tmp}" "${out}"
}

append_missing_keys() { # <template> <env file>: add the keys a newer template has (a change-me key gets a fresh value)
  local template=$1 file=$2 line key value
  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ "${line}" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || continue
    key=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    if grep -q "^${key}=" "${file}"; then continue; fi
    if [[ "${value}" == change-me ]]; then value="$(secret_for "${key}")"; fi
    printf '%s=%s\n' "${key}" "${value}" >>"${file}"
    log "added ${key} to ${file##*/} (new in this release)"
  done <"${template}"
}

# ------------------------------------------------------------------------------------------------ the bundle
require_bundle_root() { # <dir>: install/upgrade run only from an extracted bundle
  local root=$1 f
  for f in MANIFEST.json SHA256SUMS bundle.env lib/common.sh; do
    [[ -f "${root}/${f}" && ! -L "${root}/${f}" ]] ||
      die "${root} is not an extracted DevSecShield bundle (no ${f}): run this script from the extracted devsecshield-onprem-<version>/ directory"
  done
}

names_of() { # <list, one per line>: the list on one line, space-separated
  paste -sd' ' - <<<"$1"
}

verify_tree() { # <dir> <what> <required file>...: SHA256SUMS lists exactly the regular files of <dir>, and they match
  local root=$1 what=$2 odd bad listed found missing extra out f
  shift 2
  [[ -d "${root}" ]] || die "${what} check failed: ${root} is not a directory"
  # 1. No symlink, FIFO, socket or device anywhere: sha256sum would follow a link out of the tree or block on a FIFO.
  odd="$(find "${root}" -mindepth 1 ! -type f ! -type d -printf '%P\n' | sort)"
  [[ -z "${odd}" ]] || die "${what} check failed: not a regular file: $(names_of "${odd}")"
  [[ -f "${root}/SHA256SUMS" ]] || die "${what} check failed: SHA256SUMS is missing"
  # 2. One "<sha256>  <relative path>" line per file, plain path characters, no . or .. segments, no duplicates.
  bad="$(grep -nvE '^[0-9a-f]{64}  [A-Za-z0-9_][A-Za-z0-9._+/-]*$' "${root}/SHA256SUMS" | cut -d: -f1 | head -n 5 || true)"
  [[ -z "${bad}" ]] || die "${what} check failed: SHA256SUMS line(s) $(names_of "${bad}") are not '<sha256>  <path>'"
  listed="$(cut -c67- "${root}/SHA256SUMS" | sort)"
  bad="$(grep -E '(^|/)\.\.?(/|$)|//|/$' <<<"${listed}" || true)"
  [[ -z "${bad}" ]] || die "${what} check failed: SHA256SUMS names a path outside the ${what}: $(names_of "${bad}")"
  bad="$(uniq -d <<<"${listed}")"
  [[ -z "${bad}" ]] || die "${what} check failed: SHA256SUMS lists twice: $(names_of "${bad}")"
  for f in "$@"; do
    grep -qxF -- "${f}" <<<"${listed}" || die "${what} check failed: ${f} is not listed in SHA256SUMS"
  done
  # 3. Exactly the listed files, in both directions.
  found="$(find "${root}" -mindepth 1 -type f -printf '%P\n' | grep -vxF SHA256SUMS | sort || true)"
  missing="$(comm -23 <(printf '%s\n' "${listed}") <(printf '%s\n' "${found}"))"
  [[ -z "${missing}" ]] || die "${what} check failed: listed in SHA256SUMS but missing: $(names_of "${missing}")"
  extra="$(comm -13 <(printf '%s\n' "${listed}") <(printf '%s\n' "${found}"))"
  [[ -z "${extra}" ]] || die "${what} check failed: not listed in SHA256SUMS: $(names_of "${extra}")"
  # 4. Every hash.
  if ! out="$(cd "${root}" && sha256sum --strict --quiet -c SHA256SUMS 2>&1)"; then
    bad="$(sed -n -E 's/^(.*): FAILED.*$/\1/p' <<<"${out}")"
    die "${what} check failed: checksum mismatch: $(names_of "${bad:-${out}}")"
  fi
}

check_bundle_env() { # <bundle.env>: KEY=VALUE lines only, known keys only, every value of its strict shape
  local file=$1 line key value re n=0 k
  local -A seen=()
  while IFS= read -r line || [[ -n "${line}" ]]; do
    n=$((n + 1))
    [[ "${line}" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || die "bundle check failed: bundle.env line ${n} is not KEY=VALUE"
    key=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    [[ -z "${seen[${key}]:-}" ]] || die "bundle check failed: bundle.env sets ${key} twice"
    seen[${key}]=1
    case "${key}" in
      DSS_BUNDLE_VERSION) re=${VERSION_RE} ;;
      DSS_API_URL) re=${API_URL_RE} ;;
      DSS_ALEMBIC_HEAD) re=${REVISION_RE} ;;
      DSS_IMAGE_* | DSS_CONFIG_*)
        k=${key#DSS_IMAGE_}
        k=${k#DSS_CONFIG_}
        [[ " ${IMAGE_KEYS[*]} " == *" ${k} "* ]] || die "bundle check failed: bundle.env has an unknown image ${key}"
        if [[ "${key}" == DSS_IMAGE_* ]]; then re=${REF_RE}; else re=${DIGEST_RE}; fi
        ;;
      *) die "bundle check failed: bundle.env has an unknown key ${key}" ;;
    esac
    [[ "${value}" =~ ${re} ]] || die "bundle check failed: bundle.env ${key} is malformed (expected ${re})"
  done <"${file}"
  for key in DSS_BUNDLE_VERSION DSS_API_URL DSS_ALEMBIC_HEAD; do
    [[ -n "${seen[${key}]:-}" ]] || die "bundle check failed: bundle.env has no ${key}"
  done
  for k in "${IMAGE_KEYS[@]}"; do
    [[ -n "${seen[DSS_IMAGE_${k}]:-}" && -n "${seen[DSS_CONFIG_${k}]:-}" ]] ||
      die "bundle check failed: bundle.env has no DSS_IMAGE_${k} / DSS_CONFIG_${k}"
  done
}

verify_bundle() { # <root>: plan section (f) step 3, before anything is loaded
  local root=$1
  log "checking the bundle: every file against SHA256SUMS"
  verify_tree "${root}" bundle MANIFEST.json bundle.env
  check_bundle_env "${root}/bundle.env"
  log "bundle $(env_get "${root}/bundle.env" DSS_BUNDLE_VERSION): every file matches SHA256SUMS"
}

# ------------------------------------------------------------------------------------------------ host checks
version_ge() { # <have> <want>: dotted numeric versions, have >= want
  local have want i
  IFS=. read -r -a have <<<"$1"
  IFS=. read -r -a want <<<"$2"
  for ((i = 0; i < ${#want[@]}; i++)); do
    if ((10#${have[i]:-0} > 10#${want[i]})); then return 0; fi
    if ((10#${have[i]:-0} < 10#${want[i]})); then return 1; fi
  done
  return 0
}

image_store_kind() { # containerd (Docker's containerd image store) or classic
  local status
  status="$(docker info -f '{{.DriverStatus}}' 2>/dev/null)" || die "docker info failed"
  if [[ "${status}" == *io.containerd.snapshotter.v1* ]]; then echo containerd; else echo classic; fi
}

toml_root() { # <containerd config>: its top-level root, if readable and set
  [[ -r "$1" ]] || return 0
  awk -F'"' '/^root[[:space:]]*=/ { print $2; exit }' "$1"
}

image_store_dir() { # where `docker load` writes: containerd's root (containerd store) or Docker's root (classic)
  local root r="${DSS_CONTAINERD_ROOT:-}" own=/var/run/docker/containerd/containerd.toml
  root="$(docker info -f '{{.DockerRootDir}}')" || return 1
  if [[ "$(image_store_kind)" != containerd ]]; then
    printf '%s\n' "${root}"
    return 0
  fi
  [[ -n "${r}" ]] || r="$(toml_root "${own}")"
  if [[ -z "${r}" && -e "${own}" ]]; then r="${root}/containerd/daemon"; fi
  [[ -n "${r}" ]] || r="$(toml_root /etc/containerd/config.toml)"
  printf '%s\n' "${r:-/var/lib/containerd}"
}

fs_avail_kib() { # <path>: free KiB on the filesystem that holds <path> (or its nearest existing parent)
  local p=$1
  while [[ ! -e "${p}" && "${p}" != / ]]; do p="$(dirname "${p}")"; done
  df -Pk "${p}" | awk 'NR == 2 { print $4 }'
}

kib_h() { # <KiB>: human readable
  awk -v k="$1" 'BEGIN { if (k >= 1048576) printf "%.1f GiB\n", k / 1048576; else printf "%.1f MiB\n", k / 1024 }'
}

preflight() { # <image archive>: refuse what cannot work, warn about what would be slow (plan section f step 4)
  local archive=$1 v store kib need avail cpu mem t
  command -v docker >/dev/null 2>&1 || die "docker is not installed"
  docker info -f '{{.ServerVersion}}' >/dev/null 2>&1 ||
    die "the Docker daemon does not answer (docker info failed): start it, or run this as root or a docker group member"
  v="$(docker compose version --short 2>/dev/null)" || die "the docker compose plugin (v2.20 or newer) is not installed"
  v="$(grep -oE '^[0-9]+(\.[0-9]+)*' <<<"${v#v}" || true)"
  version_ge "${v:-0}" 2.20 || die "docker compose ${v:-?} is too old: 2.20 or newer is needed"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
  v="$(openssl version 2>/dev/null || true)"
  if ! [[ "${v}" =~ ^OpenSSL\ ([0-9]+\.[0-9]+\.[0-9]+) ]] || ! version_ge "${BASH_REMATCH[1]}" 1.1.1; then
    die "OpenSSL 1.1.1 or newer is needed (found: ${v:-none})"
  fi
  for t in sha256sum tar gzip; do
    command -v "${t}" >/dev/null 2>&1 || die "${t} is not installed"
  done
  store="$(image_store_dir)" || die "cannot tell where Docker stores images (docker info failed)"
  kib=$((($(stat -c %s "${archive}") + 1023) / 1024))
  need="$(awk -v a="${kib}" 'BEGIN { printf "%d\n", a * 3.3 + 20 * 1048576 }')"
  avail="$(fs_avail_kib "${store}")"
  [[ "${avail}" =~ ^[0-9]+$ ]] || die "cannot read the free disk space of ${store} (df)"
  ((avail >= need)) || die "not enough disk where Docker stores images (${store}): $(kib_h "${avail}") free," \
    "$(kib_h "${need}") needed (3.3 x the $(kib_h "${kib}") image archive + 20 GiB); nothing was loaded"
  read -r cpu mem < <(docker info -f '{{.NCPU}} {{.MemTotal}}' 2>/dev/null || echo "0 0")
  if [[ "${cpu}" =~ ^[0-9]+$ ]] && ((cpu < 8)); then
    warn "this host has ${cpu} CPUs; 8 is the minimum for the full platform (16 recommended)"
  fi
  if [[ "${mem}" =~ ^[0-9]+$ ]] && ((mem < 15 * 1024 * 1024 * 1024)); then
    warn "this host has $((mem / 1048576)) MiB of memory; 16 GB is the minimum for the full platform (32 recommended)"
  fi
}

ip_to_int() { # <a.b.c.d>
  local a b c d
  IFS=. read -r a b c d <<<"$1"
  printf '%s\n' "$(((10#${a} << 24) | (10#${b} << 16) | (10#${c} << 8) | 10#${d}))"
}

int_to_ip() { # <n>
  printf '%d.%d.%d.%d\n' $((($1 >> 24) & 255)) $((($1 >> 16) & 255)) $((($1 >> 8) & 255)) $(($1 & 255))
}

cidr_valid() { # <a.b.c.d/len>: an IPv4 network address with a prefix of 16 to 26 bits (room for every container)
  local o len ip mask
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1:4}"; do
    ((10#${o} <= 255)) || return 1
  done
  len=$((10#${BASH_REMATCH[5]}))
  ((len >= 16 && len <= 26)) || return 1
  ip="$(ip_to_int "${1%/*}")"
  mask=$(((0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF))
  (((ip & mask) == ip))
}

cidrs_overlap() { # <cidr> <cidr>: 0 when the two IPv4 networks share an address
  local al=${1#*/} bl=${2#*/} l m
  l=$((al < bl ? al : bl))
  m=$(((0xFFFFFFFF << (32 - l)) & 0xFFFFFFFF))
  ((($(ip_to_int "${1%/*}") & m) == ($(ip_to_int "${2%/*}") & m)))
}

proxy_ip_of() { # <cidr>: nginx's fixed address, the .10 of the network
  int_to_ip $(($(ip_to_int "${1%/*}") + 10))
}

upper_half_of() { # <cidr>: the network's upper half (Docker's ip_range for dynamic addresses: never the .10)
  local len=$((10#${1#*/}))
  printf '%s/%s\n' "$(int_to_ip $(($(ip_to_int "${1%/*}") + (1 << (31 - len)))))" $((len + 1))
}

check_subnets_free() { # <cidr>...: refuse a subnet that overlaps a Docker network of this host
  local ids nets net c
  ids="$(docker network ls -q)" || die "docker network ls failed"
  [[ -n "${ids}" ]] || return 0
  # shellcheck disable=SC2086 # one argument per network id
  nets="$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' ${ids})" ||
    die "docker network inspect failed"
  for net in ${nets}; do
    [[ "${net}" =~ ^[0-9.]+/[0-9]+$ ]] || continue # IPv6
    for c in "$@"; do
      if cidrs_overlap "${c}" "${net}"; then
        die "subnet ${c} overlaps the Docker network ${net} on this host: choose another (--internal-subnet / --edge-subnet)"
      fi
    done
  done
}

confirm() { # <question> <answer>: go on only when the operator types <answer>, or --yes was given (YES=1)
  [[ "${YES:-0}" != 1 ]] || return 0
  [[ -t 0 ]] || die "$1 Pass --yes to confirm (there is no terminal to ask on)."
  local reply=""
  printf '%s Type %s to continue: ' "$1" "$2" >&2
  IFS= read -r reply || true
  [[ "${reply}" == "$2" ]] || die "not confirmed; nothing was changed"
}

# ------------------------------------------------------------------------------------------------ images
image_tag_of() { # <ref@digest>: the tag part
  printf '%s\n' "${1%@*}"
}

remove_bundle_images() { # <bundle root>: untag the images this bundle defines (never any other)
  local root=$1 key ref
  for key in "${IMAGE_KEYS[@]}"; do
    ref="$(env_get "${root}/bundle.env" "DSS_IMAGE_${key}")"
    [[ -n "${ref}" ]] || continue
    docker image rm "$(image_tag_of "${ref}")" >/dev/null 2>&1 || true
  done
}

load_and_verify_images() { # <bundle root>: docker load, then check every image is the one bundle.env names (step 5, 6)
  local root=$1 archive kind key ref tag config id bad=""
  archive="${root}/images/devsecshield-images-$(env_get "${root}/bundle.env" DSS_BUNDLE_VERSION).tar.gz"
  [[ -f "${archive}" ]] || die "the bundle has no ${archive#"${root}/"}"
  log "loading the images (docker load: several minutes)"
  docker load -i "${archive}" >&2 || die "docker load failed (output above)"
  kind="$(image_store_kind)"
  for key in "${IMAGE_KEYS[@]}"; do
    ref="$(env_get "${root}/bundle.env" "DSS_IMAGE_${key}")"
    tag="$(image_tag_of "${ref}")"
    if [[ "${kind}" == containerd ]]; then
      docker image inspect "${ref}" >/dev/null 2>&1 || bad+=" ${tag}"
    else
      config="$(env_get "${root}/bundle.env" "DSS_CONFIG_${key}")"
      id="$(docker image inspect -f '{{.Id}}' "${tag}" 2>/dev/null || true)"
      [[ "${id}" == "${config}" ]] || bad+=" ${tag}"
    fi
  done
  if [[ -n "${bad}" ]]; then
    remove_bundle_images "${root}"
    die "these loaded images are not the ones the bundle names:${bad}; the bundle's images were removed again"
  fi
  if [[ "${kind}" == containerd ]]; then
    log "every image matches its digest (containerd image store: the compose file pins <tag>@<digest>)"
  else
    warn "classic image store: every image's id matches the bundle's config digest, but the classic store cannot pin" \
      "digests, so the compose file names tags; enable the containerd image store to pin them"
  fi
}

image_ref_for() { # <bundle.env> <KEY> <containerd|classic>: what .env names the image by
  local ref
  ref="$(env_get "$1" "DSS_IMAGE_$2")"
  if [[ "$3" == containerd ]]; then printf '%s\n' "${ref}"; else image_tag_of "${ref}"; fi
}

alembic_offline() { # <backend image> <alembic args...>: Alembic commands that need no database
  local image=$1
  shift
  docker run --rm --network none --entrypoint "${BACKEND_PYTHON}" "${image}" -m alembic --config "${ALEMBIC_INI}" "$@"
}

alembic_heads() { # <backend image>: its one migration head (dies on none or several)
  local out heads n
  out="$(alembic_offline "$1" heads)" || die "cannot read the Alembic heads of $1 (output above)"
  heads="$(awk 'NF { print $1 }' <<<"${out}" | sort -u)"
  n="$(grep -c . <<<"${heads}" || true)"
  [[ "${n}" == 1 ]] || die "$1 has ${n} Alembic heads ($(names_of "${heads}")); exactly one is required"
  [[ "${heads}" =~ ${REVISION_RE} ]] || die "$1 reports a malformed Alembic head"
  printf '%s\n' "${heads}"
}

knows_revision() { # <backend image> <revision>: 0 when the image's migrations contain it
  alembic_offline "$1" show "$2" >/dev/null 2>&1
}

# ------------------------------------------------------------------------------------------------ the install
# DIR is the install directory (the caller sets it).
dss_compose() { # docker compose for the install in DIR: its project, .env, intranet override and mailpit profile
  local env="${DIR}/.env" project key
  local -a files=(-f "${DIR}/docker-compose.yml") profiles=() clean=(-u COMPOSE_PROFILES -u COMPOSE_FILE)
  project="$(env_get "${env}" COMPOSE_PROJECT_NAME)"
  [[ -n "${project}" ]] || die "${env} has no COMPOSE_PROJECT_NAME"
  if [[ "$(env_get "${env}" DSS_INTRANET)" == 1 ]]; then files+=(-f "${DIR}/docker-compose.intranet.yml"); fi
  if [[ "$(env_get "${env}" DSS_MAILPIT)" == 1 ]]; then profiles+=(--profile mailpit); fi
  # Compose prefers the caller's environment over --env-file for ${...}: .env must win (an AWS key or a port exported
  # in the operator's shell must not reach the stack).
  while IFS= read -r key; do clean+=(-u "${key}"); done < <(sed -n -E 's/^([A-Z][A-Z0-9_]*)=.*/\1/p' "${env}" | sort -u)
  env "${clean[@]}" docker compose --project-directory "${DIR}" -p "${project}" --env-file "${env}" "${files[@]}" \
    "${profiles[@]}" "$@"
}

wait_healthy() { # [compose up options] [service...]: start, and wait until healthy (one-shots: exited 0)
  dss_compose up -d --wait --wait-timeout "${DSS_WAIT_TIMEOUT:-900}" "$@"
}

app_services() { # every service of the install but the stateful infrastructure and the one-shots
  local s
  for s in $(dss_compose config --services); do
    if [[ "${INFRA_SERVICES}${ONESHOT_SERVICES}" != *" ${s} "* ]]; then printf '%s\n' "${s}"; fi
  done
}

db_revision() { # the database's Alembic revision(s), space-separated; empty when Alembic never ran on it
  # Starts postgres when it is not running; never recreates it.
  dss_compose up -d --no-recreate --wait postgres >&2 || return 1
  # shellcheck disable=SC2016 # expanded by the shell inside the postgres container
  dss_compose exec -T postgres sh -c 'exec psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL' |
SELECT to_regclass('alembic_version') IS NOT NULL AS has_alembic \gset
\if :has_alembic
SELECT version_num FROM alembic_version ORDER BY version_num;
\endif
SQL
    paste -sd' ' -
}

volume_of() { # <volume>: the docker volume of this install's compose project
  local project v
  project="$(env_get "${DIR}/.env" COMPOSE_PROJECT_NAME)"
  v="$(docker volume ls -q --filter "label=com.docker.compose.project=${project}" \
    --filter "label=com.docker.compose.volume=$1")" || die "docker volume ls failed"
  [[ -n "${v}" && "${v}" != *$'\n'* ]] || die "no single volume $1 for the compose project ${project}"
  printf '%s\n' "${v}"
}

backend_run() { # <python args...>: a backend-image one-shot with the backend env (the migrate service, no ports)
  dss_compose run --rm --no-deps -T --entrypoint "${BACKEND_PYTHON}" migrate "$@"
}

put_file() { # <src> <dst> <mode>: copy into place, keeping an existing file's inode (a single-file bind mount follows)
  cp -- "$1" "$2"
  chmod "$3" "$2"
}

put_tree() { # <src dir> <dst dir>: the dst directory's contents become src's (the directory itself stays: bind mounts)
  local src=$1 dst=$2
  mkdir -p "${dst}"
  find "${dst}" -mindepth 1 -delete
  cp -R -- "${src}/." "${dst}/"
  chmod -R u=rwX,go=rX "${dst}"
}

install_release_files() { # <bundle root> <install dir>: compose files, nginx, overlay, node downloads, host scripts
  local src=$1 dst=$2 f
  for f in docker-compose.yml docker-compose.intranet.yml env.template backend.env.template; do
    put_file "${src}/compose/${f}" "${dst}/${f}" 644
  done
  mkdir -p "${dst}/nginx"
  chmod 755 "${dst}/nginx"
  put_file "${src}/compose/nginx/40-dss-site.sh" "${dst}/nginx/40-dss-site.sh" 755
  put_file "${src}/compose/nginx/https.conf.template" "${dst}/nginx/https.conf.template" 644
  put_tree "${src}/compose/aibom-config-overlay" "${dst}/aibom-config-overlay"
  put_tree "${src}/node-artifacts" "${dst}/node-artifacts"
  mkdir -p "${dst}/bin/lib"
  chmod 755 "${dst}/bin" "${dst}/bin/lib"
  for f in upgrade.sh backup.sh restore.sh dss.sh; do
    put_file "${src}/${f}" "${dst}/bin/${f}" 755
  done
  put_file "${src}/lib/common.sh" "${dst}/bin/lib/common.sh" 644
}

record_state() { # <bundle root> <install dir> <alembic head> <event>: state/VERSION, MANIFEST.json, alembic-head, history
  local src=$1 dst=$2 head=$3 event=$4 version
  version="$(env_get "${src}/bundle.env" DSS_BUNDLE_VERSION)"
  mkdir -p "${dst}/state"
  chmod 750 "${dst}/state"
  printf '%s\n' "${version}" >"${dst}/state/VERSION"
  put_file "${src}/MANIFEST.json" "${dst}/state/MANIFEST.json" 640
  printf '%s\n' "${head}" >"${dst}/state/alembic-head"
  chmod 640 "${dst}/state/VERSION" "${dst}/state/alembic-head"
  history_add "${dst}" "${event} ${version} head ${head}"
}

history_add() { # <install dir> <words...>: one line of state/history.log
  local dst=$1
  shift
  mkdir -p "${dst}/state"
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"${dst}/state/history.log"
  chmod 640 "${dst}/state/history.log"
}

estate_backfill_and_heal() { # the CBOM estate backfill and agility heal, as staging.sh deploy runs them (warn only)
  if backend_run -m backend.utilities.cbom_sources.estate backfill >&2; then
    log "estate backfill done"
  else
    warn "estate backfill FAILED (output above); the release is running; run it again with: bin/dss.sh compose run" \
      "--rm --no-deps -T --entrypoint ${BACKEND_PYTHON} migrate -m backend.utilities.cbom_sources.estate backfill"
  fi
  if backend_run -m backend.utilities.cbom_sources.agility_store heal >&2; then
    log "agility heal done"
  else
    warn "agility heal FAILED (output above); the release is running; run it again with: bin/dss.sh compose run" \
      "--rm --no-deps -T --entrypoint ${BACKEND_PYTHON} migrate -m backend.utilities.cbom_sources.agility_store heal"
  fi
}

# ------------------------------------------------------------------------------------------------ TLS
openssl_cnf() { # <file> <CN> [extension lines...]: a request configuration independent of the host's openssl.cnf;
  # with extension lines, `req -x509` adds them (section v3)
  local file=$1 cn=$2
  shift 2
  if (($#)); then
    printf '%s\n' "[req]" "distinguished_name = dn" "prompt = no" "x509_extensions = v3" "[dn]" "CN = ${cn}" "[v3]" \
      "$@" >"${file}"
  else
    printf '%s\n' "[req]" "distinguished_name = dn" "prompt = no" "[dn]" "CN = ${cn}" >"${file}"
  fi
}

tls_leaf() { # <tls dir> <ui host> <api host>: a new leaf key and certificate from the local CA (397 days, both hosts)
  local d=$1 ui=$2 api=$3 tmp cn=$2
  ((${#cn} <= 64)) || cn=devsecshield
  tmp="$(mktemp -d "${d}/.leaf.XXXXXX")"
  openssl_cnf "${tmp}/req.cnf" "${cn}"
  printf '%s\n' "basicConstraints = critical,CA:FALSE" "keyUsage = critical,digitalSignature" \
    "extendedKeyUsage = serverAuth" "subjectAltName = DNS:${ui},DNS:${api}" "subjectKeyIdentifier = hash" \
    "authorityKeyIdentifier = keyid" >"${tmp}/leaf.ext"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${tmp}/privkey.pem" 2>/dev/null ||
    die "openssl could not generate the TLS key"
  openssl req -new -config "${tmp}/req.cnf" -key "${tmp}/privkey.pem" -out "${tmp}/leaf.csr" 2>/dev/null ||
    die "openssl could not write the certificate request"
  openssl x509 -req -in "${tmp}/leaf.csr" -CA "${d}/ca.crt" -CAkey "${d}/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 397 -sha256 -extfile "${tmp}/leaf.ext" \
    -out "${tmp}/leaf.crt" >/dev/null 2>&1 || die "openssl could not sign the TLS certificate"
  cat "${tmp}/leaf.crt" "${d}/ca.crt" >"${tmp}/fullchain.pem"
  put_file "${tmp}/privkey.pem" "${d}/privkey.pem" 600
  put_file "${tmp}/fullchain.pem" "${d}/fullchain.pem" 644
  rm -rf "${tmp}"
}

tls_generate() { # <tls dir> <ui host> <api host>: a local ECDSA P-256 CA (10 years) and a leaf for both hosts
  local d=$1 tmp
  mkdir -p "${d}"
  chmod 700 "${d}"
  tmp="$(mktemp -d "${d}/.ca.XXXXXX")"
  openssl_cnf "${tmp}/ca.cnf" "DevSecShield on-prem CA $(openssl rand -hex 4)" "basicConstraints = critical,CA:TRUE" \
    "keyUsage = critical,keyCertSign,cRLSign" "subjectKeyIdentifier = hash"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${tmp}/ca.key" 2>/dev/null ||
    die "openssl could not generate the CA key"
  openssl req -x509 -new -config "${tmp}/ca.cnf" -key "${tmp}/ca.key" -sha256 -days 3650 \
    -set_serial "0x$(openssl rand -hex 16)" -out "${tmp}/ca.crt" 2>/dev/null || die "openssl could not write the CA"
  put_file "${tmp}/ca.key" "${d}/ca.key" 600
  put_file "${tmp}/ca.crt" "${d}/ca.crt" 644
  rm -rf "${tmp}"
  tls_leaf "${d}" "$2" "$3"
}

san_covers() { # <host> <SAN DNS names, one per line>: 0 when one of the names (or a one-label wildcard) is <host>
  local host=$1 n
  while IFS= read -r n; do
    [[ -n "${n}" ]] || continue
    if [[ "${n}" == "${host}" ]]; then return 0; fi
    if [[ "${n}" == '*.'* && "${host}" == *.* && "${host#*.}" == "${n#*.}" ]]; then return 0; fi
  done <<<"$2"
  return 1
}

cert_dns_names() { # <cert>: its subjectAltName DNS names, one per line, lower case
  openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' |
    sed -n -E 's/^[[:space:]]*DNS:([^[:space:]]+)[[:space:]]*$/\1/p' | tr 'A-Z' 'a-z'
}

tls_check_customer() { # <cert> <key> <ca or ""> <ui host> <api host>: the customer's certificate can serve both hosts
  local cert=$1 key=$2 ca=$3 a b names h
  [[ -f "${cert}" ]] || die "--tls-cert ${cert} is not a file"
  [[ -f "${key}" ]] || die "--tls-key ${key} is not a file"
  a="$(openssl x509 -in "${cert}" -noout -pubkey 2>/dev/null)" || die "--tls-cert ${cert} is not a PEM certificate"
  b="$(openssl pkey -in "${key}" -pubout -passin pass: 2>/dev/null)" ||
    die "--tls-key ${key} is not a readable PEM private key (a passphrase-protected key cannot be used)"
  [[ -n "${a}" && "${a}" == "${b}" ]] || die "--tls-key does not belong to --tls-cert (their public keys differ)"
  openssl x509 -in "${cert}" -noout -checkend 0 >/dev/null 2>&1 || die "--tls-cert has expired"
  names="$(cert_dns_names "${cert}")"
  for h in "$4" "$5"; do
    san_covers "${h}" "${names}" ||
      die "--tls-cert does not name ${h} in its subjectAltName (it names: $(names_of "${names:-nothing}"))"
  done
  if [[ -n "${ca}" ]]; then
    [[ -f "${ca}" ]] || die "--tls-ca ${ca} is not a file"
    openssl verify -CAfile "${ca}" -untrusted "${cert}" "${cert}" >/dev/null 2>&1 ||
      die "--tls-cert does not chain to --tls-ca"
  fi
  if ! openssl x509 -in "${cert}" -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
    warn "--tls-cert expires within 30 days"
  fi
}

tls_install_customer() { # <tls dir> <cert> <key> <ca or "">
  local d=$1
  mkdir -p "${d}"
  chmod 700 "${d}"
  put_file "$2" "${d}/fullchain.pem" 644
  put_file "$3" "${d}/privkey.pem" 600
  if [[ -n "$4" ]]; then put_file "$4" "${d}/ca.crt" 644; fi
}

tls_renew_if_due() { # <tls dir> <ui host> <api host>: a generated certificate gets a new leaf when < 30 days remain
  local d=$1
  [[ -f "${d}/ca.key" ]] || return 0 # the customer's certificate: theirs to renew
  if openssl x509 -in "${d}/fullchain.pem" -noout -checkend $((30 * 86400)) >/dev/null 2>&1 &&
    san_covers "$2" "$(cert_dns_names "${d}/fullchain.pem")" && san_covers "$3" "$(cert_dns_names "${d}/fullchain.pem")"; then
    return 0
  fi
  log "the TLS certificate expires within 30 days (or does not name both hosts): issuing a new one from the local CA"
  tls_leaf "${d}" "$2" "$3"
}

url_host_port() { # <https://host[:port]>: "host port" (443 without a port)
  local rest=${1#https://} host port
  host=${rest%%:*}
  if [[ "${rest}" == *:* ]]; then port=${rest##*:}; else port=443; fi
  ((10#${port} >= 1 && 10#${port} <= 65535)) || die "bad port in ${1}"
  printf '%s %s\n' "${host}" "$((10#${port}))"
}
