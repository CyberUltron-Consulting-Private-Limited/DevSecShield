#!/usr/bin/env bash
# restore.sh - restore a DevSecShield on-prem install from a backup that backup.sh made (docs/onprem/INSTALL.md
# "Backup and restore"); install.sh puts it in <install dir>/bin/.
#
#   restore.sh <backup dir> [--dir <install dir>] [--yes]
#
# 1. Checks the backup (SHA256SUMS: every file, nothing else, no symlink); nothing is stopped before that passes.
# 2. Refuses a backup whose Alembic revision the installed release does not know (a backup of a newer release).
# 3. Asks you to type restore, unless --yes.
# 4. compose down -v of this install's compose project only: its current data is replaced.
# 5. Brings back the backup's secret keys (.env, backend.env) and tls/, so the data and its keys match; the image refs,
#    version, host names and ports stay the install's own.
# 6. Starts postgres and mongo and restores them (pg_restore --no-owner, mongorestore --drop), then the MinIO objects
#    (as MinIO's own uid, 10002) and the backend's data, before MinIO and the backend start.
# 7. compose up --wait: migrate upgrades a backup made by an older release.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=restore
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: restore.sh <backup dir> [--dir <install dir>] [--yes]

  <backup dir>  a directory backup.sh wrote (<install dir>/backups/<UTC time>-<version>)
  --dir <dir>   the install (default: the directory above this script's, else /opt/devsecshield)
  --yes         do not ask (restore replaces ALL data of the install)
  -h, --help    this help
EOF
}

BACKUP=""
DIR=""
YES=0
# shellcheck disable=SC2034 # YES is read by lib/common.sh (confirm)
while (($#)); do
  case "$1" in
    --dir) [[ -n "${2:-}" ]] || die "--dir needs a value"; DIR=$2; shift 2 ;;
    --yes) YES=1; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) die "unknown argument: $1 (see --help)" ;;
    *) [[ -z "${BACKUP}" ]] || die "one backup directory only (see --help)"; BACKUP=$1; shift ;;
  esac
done
[[ -n "${BACKUP}" ]] || die "usage: restore.sh <backup dir> [--dir <install dir>] [--yes]"
BACKUP="$(realpath -e -- "${BACKUP}" 2>/dev/null)" || die "no backup directory ${BACKUP}"
if [[ -z "${DIR}" ]]; then
  if [[ -f "${HERE}/../.env" ]]; then DIR="${HERE}/.."; else DIR=/opt/devsecshield; fi
fi
DIR="$(realpath -m -- "${DIR}")"
[[ -f "${DIR}/.env" && -f "${DIR}/backend.env" ]] || die "${DIR} holds no install (no .env / backend.env)"
FILES=(BACKUP_MANIFEST.json postgres.dump mongo.archive.gz objects.tar.gz backend-data.tar.gz config.tar.gz)

# 1. the backup is the one backup.sh wrote
verify_tree "${BACKUP}" backup "${FILES[@]}"
[[ "$(grep -c . "${BACKUP}/SHA256SUMS")" == "${#FILES[@]}" ]] ||
  die "backup check failed: SHA256SUMS lists other files than backup.sh writes"
manifest_get() { # <key>: a string value of BACKUP_MANIFEST.json (one per line, as backup.sh writes it)
  sed -n -E "s/^  \"$1\": \"([^\"]*)\",?$/\1/p" "${BACKUP}/BACKUP_MANIFEST.json" | head -n 1
}
[[ "$(manifest_get schema)" == devsecshield.onprem-backup/1 ]] || die "backup check failed: not a backup of backup.sh"
REVISION="$(manifest_get alembic_revision)"
[[ -z "${REVISION}" || "${REVISION}" =~ ^[0-9A-Za-z_]+( [0-9A-Za-z_]+)*$ ]] ||
  die "backup check failed: malformed alembic_revision in BACKUP_MANIFEST.json"
entries="$(tar -tzf "${BACKUP}/config.tar.gz")" || die "backup check failed: config.tar.gz is not readable"
bad="$(grep -vE '^(\./)?(\.env|backend\.env|tls/?|tls/[A-Za-z0-9._-]+)$' <<<"${entries}" || true)"
[[ -z "${bad}" ]] || die "backup check failed: config.tar.gz holds unexpected entries: $(names_of "${bad}")"
bad="$(tar -tvzf "${BACKUP}/config.tar.gz" | grep -vE '^[-d]' || true)"
[[ -z "${bad}" ]] || die "backup check failed: config.tar.gz holds links or special files"
log "backup ${BACKUP##*/}: every file matches SHA256SUMS"

# 2. the installed release knows the backup's database revision
BACKEND_IMAGE="$(env_get "${DIR}/.env" DSS_IMAGE_BACKEND)"
for rev in ${REVISION}; do
  knows_revision "${BACKEND_IMAGE}" "${rev}" ||
    die "the backup's database is at Alembic revision ${rev}, which the installed release" \
      "($(cat "${DIR}/state/VERSION" 2>/dev/null || echo '?')) does not know: it was made by a newer release." \
      "Upgrade this install to that release (or newer) first; nothing was changed"
done

# 3. ask
PROJECT="$(env_get "${DIR}/.env" COMPOSE_PROJECT_NAME)"
confirm "restore REPLACES all data of the install in ${DIR} (compose project ${PROJECT}) with the backup ${BACKUP##*/} (release $(manifest_get bundle_version), made $(manifest_get created_at))." restore

# 4. this project's containers and volumes go
log "compose down -v (compose project ${PROJECT})"
dss_compose down -v --remove-orphans >&2

# 5. the backup's secret keys and TLS files
TMP="$(mktemp -d "${DIR}/.restore.XXXXXX")"
trap 'rm -rf "${TMP}"' EXIT
tar -C "${TMP}" --no-same-owner -xzf "${BACKUP}/config.tar.gz"
restore_keys() { # <backup env file> <install env file> <KEY>...
  local from=$1 to=$2 key value
  shift 2
  for key in "$@"; do
    value="$(env_get "${from}" "${key}")"
    [[ "${value}" =~ ^[A-Za-z0-9._=-]{1,256}$ ]] || die "the backup's ${from##*/} has no usable ${key}"
    set_env_line "${to}" "${key}" "${value}"
  done
}
restore_keys "${TMP}/.env" "${DIR}/.env" "${SECRET_ENV_KEYS[@]}"
restore_keys "${TMP}/backend.env" "${DIR}/backend.env" "${SECRET_BACKEND_KEYS[@]}"
if [[ -d "${TMP}/tls" ]]; then
  mkdir -p "${DIR}/tls"
  chmod 700 "${DIR}/tls"
  find "${DIR}/tls" -mindepth 1 -delete
  for f in "${TMP}"/tls/*; do
    [[ -f "${f}" ]] || continue
    case "${f##*/}" in
      *.key | privkey.pem) put_file "${f}" "${DIR}/tls/${f##*/}" 600 ;;
      *) put_file "${f}" "${DIR}/tls/${f##*/}" 644 ;;
    esac
  done
  tls_renew_if_due "${DIR}/tls" "$(env_get "${DIR}/.env" FRONTEND_HOST)" "$(env_get "${DIR}/.env" API_HOST)"
fi
log "restored the backup's secret keys and tls/"

# 6. the data
log "starting postgres and mongo"
wait_healthy postgres mongo >&2
log "postgres (pg_restore)"
# shellcheck disable=SC2016 # expanded by the shell inside the container
dss_compose exec -T postgres sh -c 'exec pg_restore --no-owner --role="$POSTGRES_USER" --exit-on-error \
  --single-transaction -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <"${BACKUP}/postgres.dump" || die "pg_restore failed (output above)"
log "mongo (mongorestore --drop)"
# shellcheck disable=SC2016 # expanded by the shell inside the container
dss_compose exec -T mongo sh -c 'umask 077; f="$(mktemp)"; printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD" >"$f";
  mongorestore --quiet --host 127.0.0.1 --username "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin \
    --config "$f" --archive --gzip --drop; rc=$?; rm -f "$f"; exit $rc' <"${BACKUP}/mongo.archive.gz" ||
  die "mongorestore failed (output above)"
log "MinIO objects (as the MinIO image's user)"
dss_compose run --rm --no-deps -T --entrypoint tar minio -C /data -xzf - <"${BACKUP}/objects.tar.gz" >&2 ||
  die "restoring the MinIO objects failed (output above)"
log "the backend's data"
dss_compose run --rm --no-deps -T --entrypoint tar backend -C /backend/data -xzf - <"${BACKUP}/backend-data.tar.gz" >&2 ||
  die "restoring the backend's data failed (output above)"

# 7. everything
log "starting the stack (compose up --wait)"
wait_healthy >&2 || die "the stack did not become healthy after the restore (output above); see bin/dss.sh status"
history_add "${DIR}" "restore ${BACKUP##*/}"
log "restored ${BACKUP##*/} into ${DIR}"
