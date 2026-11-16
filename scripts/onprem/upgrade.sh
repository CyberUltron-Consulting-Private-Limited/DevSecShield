#!/usr/bin/env bash
# upgrade.sh - upgrade a DevSecShield on-prem install to the release of this extracted bundle (docs/onprem/INSTALL.md
# "Upgrade"). Run it from the NEW bundle:  <new bundle>/upgrade.sh --dir <install dir> [--reapply] [--yes]
#
#  1. the bundle check (as install.sh) and the host check
#  2. docker load and the per-image check
#  3. one Alembic head, and the database's revision must be known to the new backend image (else the database is newer
#     than this bundle: refused)
#  4. backup.sh --offline (the upgrade stops if it fails)
#  5. the install's current files -> releases/<old version>/files.tar.gz
#  6. the new compose files, nginx, overlay, node downloads and host scripts; in .env only the DSS_IMAGE_* and
#     DSS_BUNDLE_VERSION lines change, and keys a newer template adds are appended (secrets are never touched)
#  7. compose up -d --wait --remove-orphans (migrate runs the new migrations; volumes are kept)
#  8. the CBOM estate backfill and agility heal (a failure only warns)
#  9. state/ and history.log
# On a failure after step 4 it prints how to go back (restore.sh with the backup); there is no automatic rollback.
set -euo pipefail
umask 077
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC2034 # read by lib/common.sh (log, die)
DSS_LOG_TAG=upgrade
# shellcheck source=lib/common.sh
. "${HERE}/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: <new bundle>/upgrade.sh --dir <install dir> [--reapply] [--yes]

  --dir <dir>   the install to upgrade (default /opt/devsecshield)
  --reapply     install this bundle again although the install already runs its version
  --yes         do not ask for confirmation
  -h, --help    this help
EOF
}

DIR=/opt/devsecshield
REAPPLY=0
YES=0
# shellcheck disable=SC2034 # YES is read by lib/common.sh (confirm)
while (($#)); do
  case "$1" in
    --dir) [[ -n "${2:-}" ]] || die "--dir needs a value"; DIR=$2; shift 2 ;;
    --reapply) REAPPLY=1; shift ;;
    --yes) YES=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
DIR="$(realpath -m -- "${DIR}")"
[[ ! -f "${HERE}/../.env" || "$(realpath -m -- "${HERE}/..")" != "${DIR}" ]] ||
  die "run upgrade.sh from the extracted NEW bundle (<bundle>/upgrade.sh --dir ${DIR}), not from the install's bin/"

# 1. the bundle and the host
require_bundle_root "${HERE}"
verify_bundle "${HERE}"
[[ -f "${DIR}/.env" && -f "${DIR}/backend.env" ]] || die "${DIR} holds no install (no .env / backend.env)"
BUNDLE_ENV="${HERE}/bundle.env"
NEW="$(env_get "${BUNDLE_ENV}" DSS_BUNDLE_VERSION)"
OLD="$(cat "${DIR}/state/VERSION" 2>/dev/null || true)"
[[ "${OLD}" =~ ${VERSION_RE} ]] || die "${DIR}/state/VERSION is missing or malformed"
[[ "${OLD}" != "${NEW}" || "${REAPPLY}" == 1 ]] ||
  die "${DIR} already runs ${NEW}; --reapply installs the same bundle again"
API_URL="$(env_get "${BUNDLE_ENV}" DSS_API_URL)"
hp="$(url_host_port "${API_URL}")"
[[ "${hp% *}" == "$(env_get "${DIR}/.env" API_HOST)" && "${hp#* }" == "$(env_get "${DIR}/.env" HTTPS_PORT)" ]] ||
  die "this bundle was built for ${API_URL}, but the install serves https://$(env_get "${DIR}/.env" API_HOST):$(env_get "${DIR}/.env" HTTPS_PORT): build a bundle for the install's API URL"
preflight "${HERE}/images/devsecshield-images-${NEW}.tar.gz"
confirm "Upgrade ${DIR} from ${OLD} to ${NEW}? The application is stopped during the backup and the switch." yes

# 2. images
load_and_verify_images "${HERE}"
KIND="$(image_store_kind)"
NEW_BACKEND="$(image_ref_for "${BUNDLE_ENV}" BACKEND "${KIND}")"

# 3. migrations
HEAD="$(alembic_heads "${NEW_BACKEND}")"
[[ "${HEAD}" == "$(env_get "${BUNDLE_ENV}" DSS_ALEMBIC_HEAD)" ]] ||
  die "the backend image's Alembic head ${HEAD} is not the one the bundle records"
DB="$(db_revision)" || die "cannot read the database's Alembic revision (postgres; output above)"
for rev in ${DB}; do
  knows_revision "${NEW_BACKEND}" "${rev}" ||
    die "the database is at Alembic revision ${rev}, which ${NEW} does not know: the database is newer than this" \
      "bundle. Nothing was changed (the bundle's images were loaded)"
done
log "database at ${DB:-no revision}; ${NEW} migrates it to ${HEAD}"

# 4. backup
BACKUP_DIR="$(bash "${HERE}/backup.sh" --dir "${DIR}" --offline)" || die "the backup failed (output above); nothing was changed"
[[ -d "${BACKUP_DIR}" ]] || die "the backup did not say where it is; nothing was changed"
SWITCHED=0
failed() { # EXIT trap after the switch began
  local rc=$?
  if ((rc != 0 && SWITCHED)); then
    log "the upgrade to ${NEW} FAILED (output above). The backup taken before the switch: ${BACKUP_DIR}"
    log "to go back to ${OLD}: tar -xzf ${DIR}/releases/${OLD}/files.tar.gz -C ${DIR} && ${DIR}/bin/restore.sh ${BACKUP_DIR} --yes"
  fi
}
trap failed EXIT

# 5. the files the old release runs with
mkdir -p "${DIR}/releases/${OLD}"
chmod 700 "${DIR}/releases" "${DIR}/releases/${OLD}"
saved=()
for f in .env backend.env docker-compose.yml docker-compose.intranet.yml env.template backend.env.template nginx \
  aibom-config-overlay bin state; do
  if [[ -e "${DIR}/${f}" ]]; then saved+=("${f}"); fi
done
tar -C "${DIR}" -czf "${DIR}/releases/${OLD}/files.tar.gz.part" "${saved[@]}"
mv -f "${DIR}/releases/${OLD}/files.tar.gz.part" "${DIR}/releases/${OLD}/files.tar.gz"
log "saved the files of ${OLD} in ${DIR}/releases/${OLD}/files.tar.gz"

# 6. the new files
SWITCHED=1
install_release_files "${HERE}" "${DIR}"
for key in "${IMAGE_KEYS[@]}"; do
  set_env_line "${DIR}/.env" "DSS_IMAGE_${key}" "$(image_ref_for "${BUNDLE_ENV}" "${key}" "${KIND}")"
done
set_env_line "${DIR}/.env" DSS_BUNDLE_VERSION "${NEW}"
append_missing_keys "${HERE}/compose/env.template" "${DIR}/.env"
append_missing_keys "${HERE}/compose/backend.env.template" "${DIR}/backend.env"
tls_renew_if_due "${DIR}/tls" "$(env_get "${DIR}/.env" FRONTEND_HOST)" "$(env_get "${DIR}/.env" API_HOST)"

# 7. start
log "starting ${NEW} (compose up --wait, up to ${DSS_WAIT_TIMEOUT:-900} s)"
wait_healthy --remove-orphans >&2 || die "the stack did not become healthy (output above)"

# 8., 9.
estate_backfill_and_heal
record_state "${HERE}" "${DIR}" "${HEAD}" "upgrade ${OLD} ->"
trap - EXIT
log "done"
printf 'DevSecShield %s runs in %s (was %s). Backup taken before the upgrade: %s\n' "${NEW}" "${DIR}" "${OLD}" \
  "${BACKUP_DIR}"
