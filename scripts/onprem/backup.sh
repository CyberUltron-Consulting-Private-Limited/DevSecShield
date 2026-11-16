#!/usr/bin/env bash
# backup.sh - back up a DevSecShield on-prem install (docs/onprem/INSTALL.md "Backup and restore"); install.sh puts it
# in <install dir>/bin/, and upgrade.sh runs it before switching releases.
#
#   backup.sh [--dir <install dir>] [--out <dir>] [--offline]
#
# Writes <out>/<UTC time>-<version>/ (mode 700, every file 600):
#   postgres.dump        pg_dump -Fc
#   mongo.archive.gz     mongodump --archive --gzip (the password reaches mongodump through a 0600 --config file inside
#                        the container, never a command line)
#   objects.tar.gz       the MinIO volume, read-only through a one-off container of the MinIO image
#   backend-data.tar.gz  the backend's data volume
#   config.tar.gz        .env, backend.env and tls/: the install's SECRETS (keep the backup as safe as the host)
#   BACKUP_MANIFEST.json version, Alembic revision and the SHA-256 of each file; SHA256SUMS of every file
# An online backup is crash-consistent; --offline stops the application services (not the databases) while it runs
# and starts them again. Prints the backup directory on stdout.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=backup
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: backup.sh [--dir <install dir>] [--out <dir>] [--offline]

  --dir <dir>   the install (default: the directory above this script's, else /opt/devsecshield)
  --out <dir>   where the backup directory goes (default <install dir>/backups)
  --offline     stop the application services during the backup (consistent); default: online, crash-consistent
  -h, --help    this help
EOF
}

DIR=""
OUT=""
OFFLINE=0
while (($#)); do
  case "$1" in
    --dir) [[ -n "${2:-}" ]] || die "--dir needs a value"; DIR=$2; shift 2 ;;
    --out) [[ -n "${2:-}" ]] || die "--out needs a value"; OUT=$2; shift 2 ;;
    --offline) OFFLINE=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
if [[ -z "${DIR}" ]]; then
  if [[ -f "${HERE}/../.env" ]]; then DIR="${HERE}/.."; else DIR=/opt/devsecshield; fi
fi
DIR="$(realpath -m -- "${DIR}")"
[[ -f "${DIR}/.env" && -f "${DIR}/backend.env" ]] || die "${DIR} holds no install (no .env / backend.env)"
VERSION="$(cat "${DIR}/state/VERSION" 2>/dev/null || true)"
[[ "${VERSION}" =~ ${VERSION_RE} ]] || die "${DIR}/state/VERSION is missing or malformed"
OUT="$(realpath -m -- "${OUT:-${DIR}/backups}")"
mkdir -p "${OUT}"
if [[ "${OUT}" == "${DIR}/backups" ]]; then chmod 700 "${OUT}"; fi
NAME="$(date -u +%Y%m%dT%H%M%SZ)-${VERSION}"
B="${OUT}/${NAME}"
mkdir "${B}" || die "${B} exists"
chmod 700 "${B}"
MODE=online
if ((OFFLINE)); then MODE=offline; fi
log "backing up ${DIR} (${VERSION}, ${MODE}) to ${B}"

REVISION="$(db_revision)" || die "cannot read the database's Alembic revision (postgres; output above)"
[[ -z "${REVISION}" || "${REVISION}" =~ ^[0-9A-Za-z_]+( [0-9A-Za-z_]+)*$ ]] || die "unexpected Alembic revision"

STOPPED=""
restart_apps() { # EXIT trap of --offline: the application services run again, whatever happened
  if [[ -n "${STOPPED}" ]]; then
    log "starting the application services again"
    # shellcheck disable=SC2086 # one argument per service
    wait_healthy ${STOPPED} >&2 || warn "the application services did not all become healthy: see bin/dss.sh status"
    STOPPED=""
  fi
}
if ((OFFLINE)); then
  STOPPED="$(app_services | paste -sd' ' -)"
  trap restart_apps EXIT
  log "stopping the application services: ${STOPPED}"
  # shellcheck disable=SC2086 # one argument per service
  dss_compose stop ${STOPPED} >&2
fi

log "postgres.dump (pg_dump -Fc)"
# shellcheck disable=SC2016 # expanded by the shell inside the container
dss_compose exec -T postgres sh -c 'exec pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >"${B}/postgres.dump" ||
  die "pg_dump failed (output above)"
log "mongo.archive.gz (mongodump)"
# shellcheck disable=SC2016 # expanded by the shell inside the container
dss_compose exec -T mongo sh -c 'umask 077; f="$(mktemp)"; printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD" >"$f";
  mongodump --quiet --host 127.0.0.1 --username "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin \
    --config "$f" --archive --gzip --nsExclude "admin.*"; rc=$?; rm -f "$f"; exit $rc' >"${B}/mongo.archive.gz" ||
  die "mongodump failed (output above)"
volume_tar() { # <volume> <image> <out> [tar options...]: a read-only tar of a volume, through a one-off container
  local volume=$1 image=$2 out=$3 rc=0
  shift 3
  docker run --rm --network none -v "${volume}:/data:ro" --entrypoint tar "${image}" -C /data -czf - "$@" . >"${out}" ||
    rc=$?
  # GNU tar exits 1 when a file changed while it was read (an online backup of a live store): crash-consistent
  if ((rc == 1)); then warn "${out##*/}: some files changed while they were read (online backup)"; rc=0; fi
  ((rc == 0)) || die "the backup of the volume ${volume} failed (output above)"
}
log "objects.tar.gz (the MinIO volume)"
volume_tar "$(volume_of miniodata)" "$(env_get "${DIR}/.env" DSS_IMAGE_MINIO)" "${B}/objects.tar.gz" \
  --exclude=./.minio.sys/tmp --exclude=./.minio.sys/multipart
log "backend-data.tar.gz (the backend's data volume)"
volume_tar "$(volume_of backend-data)" "$(env_get "${DIR}/.env" DSS_IMAGE_BACKEND)" "${B}/backend-data.tar.gz"
log "config.tar.gz (.env, backend.env, tls/: secrets)"
tar -C "${DIR}" -czf "${B}/config.tar.gz" .env backend.env tls
restart_apps

json_files() { # the "files" list of BACKUP_MANIFEST.json
  local f sep=""
  for f in postgres.dump mongo.archive.gz objects.tar.gz backend-data.tar.gz config.tar.gz; do
    printf '%s    {"path": "%s", "sha256": "%s", "size": %s}' "${sep}" "${f}" \
      "$(sha256sum "${B}/${f}" | cut -d' ' -f1)" "$(stat -c %s "${B}/${f}")"
    sep=$',\n'
  done
  printf '\n'
}
{
  printf '{\n'
  printf '  "schema": "devsecshield.onprem-backup/1",\n'
  printf '  "created_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "bundle_version": "%s",\n' "${VERSION}"
  printf '  "alembic_revision": "%s",\n' "${REVISION}"
  printf '  "project": "%s",\n' "$(env_get "${DIR}/.env" COMPOSE_PROJECT_NAME)"
  if ((OFFLINE)); then printf '  "offline": true,\n'; else printf '  "offline": false,\n'; fi
  printf '  "files": [\n'
  json_files
  printf '  ]\n'
  printf '}\n'
} >"${B}/BACKUP_MANIFEST.json"
(cd "${B}" && sha256sum postgres.dump mongo.archive.gz objects.tar.gz backend-data.tar.gz config.tar.gz \
  BACKUP_MANIFEST.json >SHA256SUMS)
chmod 600 "${B}"/*
history_add "${DIR}" "backup ${NAME}"
log "backup done: $(du -sh "${B}" | cut -f1) in ${B}"
printf '%s\n' "${B}"
